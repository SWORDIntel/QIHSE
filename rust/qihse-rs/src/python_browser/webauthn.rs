//! WebAuthn relying party for the browser bridge
//! (`python/qihse/browser/webauthn.py`).
//!
//! Design points, unchanged from the Python module:
//!
//! * RP ID is `localhost` — browsers reject IP-literal RP IDs, and the bridge
//!   is loopback-only, so `http://localhost:<port>` (directly or via SSH -L)
//!   is a secure context without TLS certificates.
//! * UV (PIN + touch) is REQUIRED on every ceremony; UP implied.
//! * Only cross-platform authenticators may enroll (no synced/platform
//!   passkeys); AAGUID is recorded and can be pinned via allow-list.
//! * sign_count is persisted and must increase — clone detection.
//! * The credential store holds PUBLIC key material only; writing it is the
//!   sensitive operation, so enrollment requires an authenticated session and
//!   is restricted (self-enroll, or system principal).
//! * A username with NO enrolled credential FAILS login — "no credential" is
//!   not a single-factor mode. Deleting the store bricks logins (fail-closed
//!   DoS), it does not downgrade them.
//! * Every challenge is single-use, short-TTL, and bound server-side to its
//!   purpose (login session / exact action command / enrollment).
//!
//! The RP enrolls ES256 only (COSE EC2 / P-256, alg -7), exactly like Python.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::{EncodedPoint, FieldBytes};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::unix_now;

pub const CHALLENGE_TTL_S: f64 = 60.0;
pub const ACTION_CHALLENGE_TTL_S: f64 = 30.0;

/// Yubico FIPS-series AAGUIDs; empty list = record-only (no pinning) so a
/// firmware update cannot lock operators out. Populate to enforce.
pub const AAGUID_ALLOWLIST: &[&str] = &[];

// Bounds on untrusted ceremony input after base64url decoding. Authenticators
// never come near these; they keep every parser below small.
const MAX_CLIENT_DATA: usize = 16 * 1024;
const MAX_AUTH_DATA: usize = 64 * 1024;
const MAX_ATTESTATION: usize = 256 * 1024;
const MAX_SIGNATURE: usize = 1024;
const MAX_CREDENTIAL_ID: usize = 1024;
const MAX_COSE_KEY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnError {
    pub code: &'static str,
    pub message: String,
}

impl WebAuthnError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WebAuthnError {}

pub fn b64u(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn b64u_decode(text: &str) -> Result<Vec<u8>, WebAuthnError> {
    if text.len() > 4 * MAX_ATTESTATION {
        return Err(WebAuthnError::new(
            "BAD_ENCODING",
            "base64url input too large",
        ));
    }
    let trimmed = text.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| WebAuthnError::new("BAD_ENCODING", "invalid base64url"))
}

fn random_bytes(len: usize) -> Result<Vec<u8>, WebAuthnError> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf)
        .map_err(|e| WebAuthnError::new("ENTROPY", format!("OS randomness unavailable: {e}")))?;
    Ok(buf)
}

/// `secrets.token_urlsafe(n)` equivalent: n random bytes, base64url.
pub fn token_urlsafe(bytes: usize) -> Result<String, WebAuthnError> {
    Ok(b64u(&random_bytes(bytes)?))
}

// ── credential store (public material only, 0600) ──────────────────────────

/// Field order is alphabetical so a rewritten store is byte-compatible with
/// Python's `json.dumps(..., sort_keys=True)` layout.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub aaguid: String,
    /// b64url of the COSE CBOR key (public).
    pub cose: String,
    pub created_at: f64,
    /// b64url.
    pub credential_id: String,
    pub label: String,
    pub sign_count: u32,
    pub username: String,
}

/// `browser-credentials.json` — PUBLIC keys + usernames only. Not a secret
/// store; its integrity protects login, so it is 0600.
pub struct CredentialStore {
    path: PathBuf,
    creds: BTreeMap<String, Credential>,
}
fn credstore(path: &Path, error: impl fmt::Display) -> WebAuthnError {
    WebAuthnError::new(
        "CREDSTORE",
        format!("credential store {:?} unreadable: {error}", path.display()),
    )
}

impl CredentialStore {
    pub fn load(path: &Path) -> Result<Self, WebAuthnError> {
        let mut store = Self {
            path: path.to_owned(),
            creds: BTreeMap::new(),
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(credstore(path, e)),
        };
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| credstore(path, e))?;
        let items = match parsed.get("credentials") {
            None => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => return Err(credstore(path, "credentials is not a list")),
        };
        for item in items {
            // As strict as Python's `Credential(**item)`: a missing or unknown
            // field is a load error, never a silent default.
            let cred: Credential = serde_json::from_value(item).map_err(|e| credstore(path, e))?;
            store.creds.insert(cred.credential_id.clone(), cred);
        }
        Ok(store)
    }

    pub fn save(&self) -> Result<(), WebAuthnError> {
        let payload = json!({
            "version": 1,
            "credentials": self.creds.values().collect::<Vec<_>>(),
        });
        let body = serde_json::to_string_pretty(&payload).map_err(|e| credstore(&self.path, e))?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| credstore(&self.path, e))?;
        std::io::Write::write_all(&mut file, body.as_bytes())
            .map_err(|e| credstore(&self.path, e))?;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.creds.is_empty()
    }

    pub fn usernames(&self) -> Vec<String> {
        let mut names: Vec<String> = self.creds.values().map(|c| c.username.clone()).collect();
        names.sort();
        names.dedup();
        names
    }

    pub fn for_username(&self, username: &str) -> Vec<&Credential> {
        self.creds
            .values()
            .filter(|c| c.username == username)
            .collect()
    }

    pub fn get(&self, credential_id: &str) -> Option<&Credential> {
        self.creds.get(credential_id)
    }

    pub fn put(&mut self, cred: Credential) -> Result<(), WebAuthnError> {
        self.creds.insert(cred.credential_id.clone(), cred);
        self.save()
    }

    pub fn update_sign_count(
        &mut self,
        credential_id: &str,
        count: u32,
    ) -> Result<(), WebAuthnError> {
        if let Some(cred) = self.creds.get_mut(credential_id) {
            cred.sign_count = count;
            self.save()?;
        }
        Ok(())
    }
}

// ── challenge registry (single-use, purpose-bound, TTL) ────────────────────

#[derive(Debug, Clone)]
pub struct Challenge {
    /// b64url, sent to the browser.
    pub value: String,
    /// login | action | enroll
    pub purpose: String,
    pub username: String,
    pub session_id: String,
    /// actions: exact canonical command.
    pub bound_command: Option<String>,
    pub expires: f64,
    pub used: bool,
    pub sign_count: u32,
}

pub struct ChallengeRegistry {
    ttl: f64,
    by_value: HashMap<String, Challenge>,
}

impl ChallengeRegistry {
    pub fn new(ttl: f64) -> Self {
        Self {
            ttl,
            by_value: HashMap::new(),
        }
    }

    pub fn issue(
        &mut self,
        purpose: &str,
        username: &str,
        session_id: &str,
        bound_command: Option<&str>,
        ttl: Option<f64>,
    ) -> Result<String, WebAuthnError> {
        let now = unix_now();
        // GC expired entries (bounded registry).
        self.by_value
            .retain(|_, challenge| challenge.expires >= now);
        let value = b64u(&random_bytes(32)?);
        let challenge = Challenge {
            value: value.clone(),
            purpose: purpose.into(),
            username: username.into(),
            session_id: session_id.into(),
            bound_command: bound_command.map(str::to_owned),
            expires: now + ttl.unwrap_or(self.ttl),
            used: false,
            sign_count: 0,
        };
        self.by_value.insert(value.clone(), challenge);
        Ok(value)
    }

    pub fn consume(&mut self, value: &str) -> Result<Challenge, WebAuthnError> {
        let bad = |message: &str| WebAuthnError::new("BAD_CHALLENGE", message);
        let challenge = self
            .by_value
            .get_mut(value)
            .ok_or_else(|| bad("unknown or already-used challenge"))?;
        if challenge.used {
            return Err(bad("challenge already used"));
        }
        if unix_now() > challenge.expires {
            return Err(bad("challenge expired"));
        }
        challenge.used = true;
        Ok(challenge.clone())
    }

    pub fn len(&self) -> usize {
        self.by_value.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_value.is_empty()
    }
}

// ── COSE key (EC2 / ES256 / P-256) ──────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ec2Key {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

fn cbor_int(value: &ciborium::Value, key: i64) -> Option<&ciborium::Value> {
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(i128::from(key)))
        .map(|(_, v)| v)
}

fn cose_int_is(value: &ciborium::Value, key: i64, expected: i64) -> bool {
    cbor_int(value, key)
        .and_then(ciborium::Value::as_integer)
        .map(i128::from)
        == Some(i128::from(expected))
}

fn cose_coordinate(value: &ciborium::Value, key: i64) -> Option<[u8; 32]> {
    let bytes = cbor_int(value, key)?.as_bytes()?;
    bytes.as_slice().try_into().ok()
}

const NOT_ES256: &str = "stored key is not a P-256 ES256 COSE key";

/// Parse a COSE CBOR key into a verify-capable P-256 point. Only EC2 keys
/// with alg -7 on P-256 are accepted (that is all the RP enrolls).
pub fn cose_from_cbor(data: &[u8]) -> Result<Ec2Key, WebAuthnError> {
    if data.len() > MAX_COSE_KEY {
        return Err(WebAuthnError::new("COSE", NOT_ES256));
    }
    let parsed: ciborium::Value =
        ciborium::from_reader(data).map_err(|_| WebAuthnError::new("COSE", NOT_ES256))?;
    cose_ec2(&parsed).ok_or_else(|| WebAuthnError::new("COSE", NOT_ES256))
}

fn cose_ec2(key: &ciborium::Value) -> Option<Ec2Key> {
    if !(cose_int_is(key, 1, 2) && cose_int_is(key, 3, -7) && cose_int_is(key, -1, 1)) {
        return None;
    }
    Some(Ec2Key {
        x: cose_coordinate(key, -2)?,
        y: cose_coordinate(key, -3)?,
    })
}

fn cbor_encode(value: &ciborium::Value) -> Result<Vec<u8>, WebAuthnError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)
        .map_err(|e| WebAuthnError::new("BAD_KEY", format!("cannot serialise COSE key: {e}")))?;
    Ok(out)
}

fn verify_es256(key: &Ec2Key, signature: &[u8], message: &[u8]) -> bool {
    if signature.is_empty() || signature.len() > MAX_SIGNATURE {
        return false;
    }
    let point = EncodedPoint::from_affine_coordinates(
        &FieldBytes::from(key.x),
        &FieldBytes::from(key.y),
        false,
    );
    let Ok(verifying) = VerifyingKey::from_encoded_point(&point) else {
        return false;
    };
    // WebAuthn ES256 signatures are DER-encoded.
    let Ok(signature) = Signature::from_der(signature) else {
        return false;
    };
    verifying.verify(message, &signature).is_ok()
}

// ── authenticator data ──────────────────────────────────────────────────────

pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// The attested COSE key (CBOR value).
    pub public_key: ciborium::Value,
}

pub struct AuthenticatorData<'a> {
    pub rp_id_hash: &'a [u8],
    pub flags: u8,
    pub counter: u32,
    pub attested: Option<AttestedCredentialData>,
}

impl<'a> AuthenticatorData<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() > MAX_AUTH_DATA {
            return Err("authenticator data too large".into());
        }
        if bytes.len() < 37 {
            return Err("authenticator data shorter than 37 bytes".into());
        }
        let rp_id_hash = &bytes[..32];
        let flags = bytes[32];
        let counter = u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
        let mut offset = 37;
        let attested = if flags & 0x40 != 0 {
            if bytes.len() < offset + 18 {
                return Err("truncated attested credential data".into());
            }
            let mut aaguid = [0u8; 16];
            aaguid.copy_from_slice(&bytes[offset..offset + 16]);
            let len = usize::from(u16::from_be_bytes([bytes[offset + 16], bytes[offset + 17]]));
            offset += 18;
            if len > MAX_CREDENTIAL_ID {
                return Err("credential id too long".into());
            }
            let Some(rest) = bytes.get(offset..offset + len) else {
                return Err("truncated credential id".into());
            };
            let credential_id = rest.to_vec();
            offset += len;
            let remainder = &bytes[offset..];
            if remainder.len() > MAX_COSE_KEY {
                return Err("credential public key too large".into());
            }
            let public_key: ciborium::Value = ciborium::from_reader(remainder)
                .map_err(|e| format!("credential public key unparsable: {e}"))?;
            Some(AttestedCredentialData {
                aaguid,
                credential_id,
                public_key,
            })
        } else {
            None
        };
        Ok(Self {
            rp_id_hash,
            flags,
            counter,
            attested,
        })
    }
}

fn aaguid_string(aaguid: &[u8; 16]) -> String {
    let hex: Vec<String> = aaguid.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].concat(),
        hex[4..6].concat(),
        hex[6..8].concat(),
        hex[8..10].concat(),
        hex[10..16].concat()
    )
}

// ── client data ─────────────────────────────────────────────────────────────

fn parse_client_data(raw: &[u8]) -> Result<Value, WebAuthnError> {
    if raw.len() > MAX_CLIENT_DATA {
        return Err(WebAuthnError::new(
            "BAD_CLIENT_DATA",
            "clientDataJSON too large",
        ));
    }
    let data: Value = serde_json::from_slice(raw).map_err(|e| {
        WebAuthnError::new("BAD_CLIENT_DATA", format!("clientDataJSON unparsable: {e}"))
    })?;
    if !data.is_object() {
        return Err(WebAuthnError::new(
            "BAD_CLIENT_DATA",
            "clientDataJSON is not an object",
        ));
    }
    Ok(data)
}

fn check_client_data(
    data: &Value,
    expected_type: &str,
    challenge: &str,
) -> Result<(), WebAuthnError> {
    if data.get("type").and_then(Value::as_str) != Some(expected_type) {
        return Err(WebAuthnError::new(
            "BAD_CLIENT_DATA",
            format!(
                "client data type {:?} != {:?}",
                data.get("type"),
                expected_type
            ),
        ));
    }
    if data.get("challenge").and_then(Value::as_str) != Some(challenge) {
        return Err(WebAuthnError::new(
            "BAD_CHALLENGE",
            "client data challenge mismatch",
        ));
    }
    if data.get("origin").is_none() {
        return Err(WebAuthnError::new(
            "BAD_CLIENT_DATA",
            "client data has no origin",
        ));
    }
    Ok(())
}

fn check_origin(origins: &[String], data: &Value) -> Result<(), WebAuthnError> {
    let origin = data.get("origin").and_then(Value::as_str);
    if !origin.is_some_and(|origin| origins.iter().any(|allowed| allowed == origin)) {
        return Err(WebAuthnError::new(
            "BAD_ORIGIN",
            format!("origin {origin:?} is not an allowed bridge origin"),
        ));
    }
    Ok(())
}

fn response_field<'a>(credential: &'a Value, name: &str) -> Result<&'a str, WebAuthnError> {
    credential
        .get("response")
        .and_then(|response| response.get(name))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebAuthnError::new(
                "BAD_ASSERTION",
                format!("credential response has no {name} string"),
            )
        })
}

// ── relying party ───────────────────────────────────────────────────────────

pub struct RelyingParty {
    pub rp_id: String,
    pub rp_id_hash: [u8; 32],
    pub origins: Vec<String>,
    pub challenges: ChallengeRegistry,
}

impl RelyingParty {
    pub fn new(port: u16, rp_id: &str) -> Self {
        Self {
            rp_id: rp_id.to_owned(),
            rp_id_hash: Sha256::digest(rp_id.as_bytes()).into(),
            origins: vec![
                format!("http://{rp_id}:{port}"),
                // vite dev server, deliberate
                format!("http://{rp_id}:5173"),
            ],
            challenges: ChallengeRegistry::new(CHALLENGE_TTL_S),
        }
    }

    fn check_auth_data(&self, auth: &AuthenticatorData<'_>) -> Result<(), WebAuthnError> {
        if auth.rp_id_hash != self.rp_id_hash {
            return Err(WebAuthnError::new(
                "BAD_RP",
                "assertion RP ID hash mismatch",
            ));
        }
        if auth.flags & 0x01 == 0 {
            return Err(WebAuthnError::new("NO_UP", "user presence flag not set"));
        }
        if auth.flags & 0x04 == 0 {
            return Err(WebAuthnError::new(
                "NO_UV",
                "user verification (PIN) flag not set",
            ));
        }
        Ok(())
    }

    pub fn begin_login(
        &mut self,
        store: &CredentialStore,
        username: &str,
        session_id: &str,
    ) -> Result<Value, WebAuthnError> {
        let creds = store.for_username(username);
        if creds.is_empty() {
            return Err(WebAuthnError::new(
                "NO_CREDENTIAL",
                format!("no WebAuthn credential enrolled for {username:?}"),
            ));
        }
        let challenge = self
            .challenges
            .issue("login", username, session_id, None, None)?;
        Ok(json!({
            "publicKey": {
                "challenge": challenge,
                "rpId": self.rp_id,
                "allowCredentials": creds
                    .iter()
                    .map(|c| json!({"type": "public-key", "id": c.credential_id}))
                    .collect::<Vec<_>>(),
                "userVerification": "required",
                "timeout": (CHALLENGE_TTL_S * 1000.0) as u64,
            }
        }))
    }

    /// Verify a `navigator.credentials.get()` assertion for login. The
    /// credential MUST belong to the step-1 username.
    pub fn verify_login(
        &mut self,
        store: &mut CredentialStore,
        username: &str,
        session_id: &str,
        credential: &Value,
    ) -> Result<Credential, WebAuthnError> {
        let challenge =
            self.verify_assertion_common(store, "login", username, session_id, credential, None)?;
        let credential_id = credential.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(cred) = store.creds.get(credential_id) else {
            return Err(WebAuthnError::new(
                "WRONG_CREDENTIAL",
                "assertion credential is not enrolled for this user",
            ));
        };
        if cred.username != username {
            return Err(WebAuthnError::new(
                "WRONG_CREDENTIAL",
                "assertion credential is not enrolled for this user",
            ));
        }
        let credential_id = credential_id.to_owned();
        store.update_sign_count(&credential_id, challenge.sign_count)?;
        Ok(store.get(&credential_id).cloned().expect("just updated"))
    }

    /// Per-action UV challenge BOUND to the exact canonical command — the
    /// dialog's command and the dispatched command cannot diverge.
    pub fn begin_action(
        &mut self,
        username: &str,
        session_id: &str,
        canonical_command: &str,
    ) -> Result<Value, WebAuthnError> {
        let challenge = self.challenges.issue(
            "action",
            username,
            session_id,
            Some(canonical_command),
            Some(ACTION_CHALLENGE_TTL_S),
        )?;
        Ok(json!({
            "publicKey": {
                "challenge": challenge,
                "rpId": self.rp_id,
                "userVerification": "required",
                "timeout": (ACTION_CHALLENGE_TTL_S * 1000.0) as u64,
            }
        }))
    }

    pub fn verify_action(
        &mut self,
        store: &mut CredentialStore,
        username: &str,
        session_id: &str,
        canonical_command: &str,
        credential: &Value,
    ) -> Result<(), WebAuthnError> {
        let challenge = self.verify_assertion_common(
            store,
            "action",
            username,
            session_id,
            credential,
            Some(canonical_command),
        )?;
        let credential_id = credential.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(cred) = store.creds.get(credential_id) else {
            return Err(WebAuthnError::new(
                "WRONG_CREDENTIAL",
                "assertion credential is not enrolled for this user",
            ));
        };
        if cred.username != username {
            return Err(WebAuthnError::new(
                "WRONG_CREDENTIAL",
                "assertion credential is not enrolled for this user",
            ));
        }
        let credential_id = credential_id.to_owned();
        store.update_sign_count(&credential_id, challenge.sign_count)
    }

    pub fn begin_enroll(
        &mut self,
        username: &str,
        session_id: &str,
    ) -> Result<Value, WebAuthnError> {
        let challenge = self
            .challenges
            .issue("enroll", username, session_id, None, None)?;
        Ok(json!({
            "publicKey": {
                "challenge": challenge,
                "rp": {"id": self.rp_id, "name": "QIHSE Browser"},
                "user": {
                    "id": b64u(username.as_bytes()),
                    "name": username,
                    "displayName": username,
                },
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "authenticatorSelection": {
                    "authenticatorAttachment": "cross-platform",
                    "residentKey": "discouraged",
                    "userVerification": "required",
                },
                "attestation": "none",
                "timeout": (CHALLENGE_TTL_S * 1000.0) as u64,
            }
        }))
    }

    /// Verify a `navigator.credentials.create()` result and return the
    /// (unsaved) credential for the store.
    pub fn verify_enroll(
        &mut self,
        username: &str,
        session_id: &str,
        credential: &Value,
    ) -> Result<Credential, WebAuthnError> {
        let challenge_value = credential
            .get("_challenge")
            .and_then(Value::as_str)
            .unwrap_or("");
        let challenge = self.challenges.consume(challenge_value)?;
        if challenge.purpose != "enroll"
            || challenge.username != username
            || challenge.session_id != session_id
        {
            return Err(WebAuthnError::new(
                "BAD_CHALLENGE",
                "challenge/session mismatch",
            ));
        }
        let client_raw = b64u_decode(response_field(credential, "clientDataJSON")?)?;
        let client_data = parse_client_data(&client_raw)?;
        check_client_data(&client_data, "webauthn.create", &challenge.value)?;
        check_origin(&self.origins, &client_data)?;

        let attestation = b64u_decode(response_field(credential, "attestationObject")?)?;
        if attestation.len() > MAX_ATTESTATION {
            return Err(WebAuthnError::new(
                "BAD_ATTESTATION",
                "attestation object too large",
            ));
        }
        let att_obj: ciborium::Value =
            ciborium::from_reader(attestation.as_slice()).map_err(|e| {
                WebAuthnError::new(
                    "BAD_ATTESTATION",
                    format!("attestation object unparsable: {e}"),
                )
            })?;
        let auth_bytes = att_obj
            .as_map()
            .and_then(|map| map.iter().find(|(k, _)| k.as_text() == Some("authData")))
            .and_then(|(_, v)| v.as_bytes())
            .ok_or_else(|| {
                WebAuthnError::new(
                    "BAD_ATTESTATION",
                    "attestation object has no authData bytes",
                )
            })?;
        let auth = AuthenticatorData::parse(auth_bytes).map_err(|e| {
            WebAuthnError::new(
                "BAD_ATTESTATION",
                format!("attestation object unparsable: {e}"),
            )
        })?;
        self.check_auth_data(&auth)?;
        let attested = auth
            .attested
            .ok_or_else(|| WebAuthnError::new("BAD_ATTESTATION", "no attested credential data"))?;
        let aaguid = aaguid_string(&attested.aaguid);
        if !AAGUID_ALLOWLIST.is_empty() && !AAGUID_ALLOWLIST.contains(&aaguid.as_str()) {
            return Err(WebAuthnError::new(
                "BAD_AAGUID",
                format!("authenticator {aaguid} is not in the allow-list"),
            ));
        }
        // WebAuthn registration step: the returned credential id must equal
        // the attested credential data's id.
        let presented = credential
            .get("rawId")
            .or_else(|| credential.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if b64u_decode(presented)? != attested.credential_id {
            return Err(WebAuthnError::new(
                "BAD_ATTESTATION",
                "credential id does not match attested credential data",
            ));
        }
        // Only ES256 is offered at creation; anything else is refused here
        // rather than stored and rejected at first use.
        cose_ec2(&attested.public_key).ok_or_else(|| WebAuthnError::new("BAD_KEY", NOT_ES256))?;
        let cose_bytes = cbor_encode(&attested.public_key)?;
        Ok(Credential {
            aaguid,
            cose: b64u(&cose_bytes),
            created_at: unix_now(),
            credential_id: b64u(&attested.credential_id),
            label: String::new(),
            sign_count: auth.counter,
            username: username.to_owned(),
        })
    }

    fn verify_assertion_common(
        &mut self,
        store: &CredentialStore,
        purpose: &str,
        username: &str,
        session_id: &str,
        credential: &Value,
        bound_command: Option<&str>,
    ) -> Result<Challenge, WebAuthnError> {
        let challenge_value = credential
            .get("_challenge")
            .and_then(Value::as_str)
            .unwrap_or("");
        let challenge = self.challenges.consume(challenge_value)?;
        if challenge.purpose != purpose
            || challenge.username != username
            || challenge.session_id != session_id
        {
            return Err(WebAuthnError::new(
                "BAD_CHALLENGE",
                "challenge/session mismatch",
            ));
        }
        if purpose == "action" && challenge.bound_command.as_deref() != bound_command {
            return Err(WebAuthnError::new(
                "COMMAND_MISMATCH",
                "assertion is bound to a different command than the one being dispatched",
            ));
        }
        let client_raw = b64u_decode(response_field(credential, "clientDataJSON")?)?;
        let client_data = parse_client_data(&client_raw)?;
        check_client_data(&client_data, "webauthn.get", &challenge.value)?;
        check_origin(&self.origins, &client_data)?;
        let auth_bytes = b64u_decode(response_field(credential, "authenticatorData")?)?;
        let auth = AuthenticatorData::parse(&auth_bytes).map_err(|e| {
            WebAuthnError::new(
                "BAD_ASSERTION",
                format!("authenticator data unparsable: {e}"),
            )
        })?;
        self.check_auth_data(&auth)?;
        if auth.counter == 0 {
            return Err(WebAuthnError::new(
                "BAD_SIGN_COUNT",
                "authenticator reported sign_count 0 with UV",
            ));
        }
        let credential_id = credential.get("id").and_then(Value::as_str).unwrap_or("");
        let cred = store.get(credential_id);
        if let Some(cred) = cred {
            if auth.counter <= cred.sign_count {
                return Err(WebAuthnError::new(
                    "CLONE_SUSPECTED",
                    format!(
                        "sign_count did not increase ({} <= {}); possible cloned authenticator",
                        auth.counter, cred.sign_count
                    ),
                ));
            }
        }
        let signature = b64u_decode(response_field(credential, "signature")?)?;
        let message: Vec<u8> = [
            auth_bytes.as_slice(),
            Sha256::digest(&client_raw).as_slice(),
        ]
        .concat();
        let key = match cred {
            Some(cred) => Some(cose_from_cbor(&b64u_decode(&cred.cose)?)?),
            None => None,
        };
        if !key.is_some_and(|key| verify_es256(&key, &signature, &message)) {
            return Err(WebAuthnError::new(
                "BAD_SIGNATURE",
                "assertion signature verification failed",
            ));
        }
        let mut challenge = challenge;
        challenge.sign_count = auth.counter;
        Ok(challenge)
    }
}

#![cfg(feature = "python-port")]
//! WebAuthn relying party against synthetic wire-exact ceremonies (real ES256
//! over constructed authenticator data). Mirrors `python/tests/test_browser_unit.py`:
//! tampered signatures, foreign origins, replayed sign counts, no-UV,
//! cross-user assertions and swapped-command action bindings are all refused
//! with the same codes the Python RP produces.
#[path = "browser_support/ceremony.rs"]
mod ceremony;

use ceremony::{b64u, SyntheticAuthenticator, UP, UV};
use qihse_rs::python_browser::webauthn::{
    cose_from_cbor, ChallengeRegistry, CredentialStore, RelyingParty, WebAuthnError,
    CHALLENGE_TTL_S,
};
use sha2::Digest;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qihse-browser-webauthn-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Rig {
    rp: RelyingParty,
    store: CredentialStore,
    auth: SyntheticAuthenticator,
    cred_id: Vec<u8>,
}

fn enrolled(dir: &std::path::Path) -> Rig {
    let mut rig = Rig {
        rp: RelyingParty::new(8090, "localhost"),
        store: CredentialStore::load(&dir.join("creds.json")).unwrap(),
        auth: SyntheticAuthenticator::new(8090),
        cred_id: b"\x01 synthetic-yubikey \x02".to_vec(),
    };
    let options = rig.rp.begin_enroll("GODMODE_OP", "sess1").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let attestation = rig
        .auth
        .attestation(&challenge, &rig.cred_id, 5, None, None);
    let credential = rig
        .rp
        .verify_enroll("GODMODE_OP", "sess1", &attestation)
        .unwrap();
    assert_eq!(credential.sign_count, 5, "enroll sign_count captured");
    assert_eq!(
        credential.aaguid, "00000000-0000-0000-0000-000000000000",
        "enroll records aaguid"
    );
    rig.store.put(credential).unwrap();
    assert!(rig.store.get(&b64u(&rig.cred_id)).is_some(), "enroll ok");
    // Replayed enrollment challenge must fail (single-use).
    assert_eq!(
        rig.rp
            .verify_enroll("GODMODE_OP", "sess1", &attestation)
            .unwrap_err()
            .code,
        "BAD_CHALLENGE"
    );
    rig
}

fn login_challenge(rig: &mut Rig, session: &str) -> String {
    let options = rig
        .rp
        .begin_login(&rig.store, "GODMODE_OP", session)
        .unwrap();
    assert_eq!(
        options["publicKey"]["timeout"],
        (CHALLENGE_TTL_S * 1000.0) as u64
    );
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(
        options["publicKey"]["allowCredentials"][0]["id"],
        b64u(&rig.cred_id)
    );
    options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn refused<T: std::fmt::Debug>(result: Result<T, WebAuthnError>, code: &str, what: &str) {
    let error = result.expect_err(what);
    assert_eq!(error.code, code, "{what}: {error}");
}

#[test]
fn rp_ceremonies_match_the_python_unit_contract() {
    let dir = scratch("ceremonies");
    let mut rig = enrolled(&dir);

    // ── login assertion verifies and advances the stored sign count ──
    let ch2 = login_challenge(&mut rig, "sess2");
    let assertion = rig.auth.assertion(&ch2, &rig.cred_id, 6, None, None, false);
    rig.rp
        .verify_login(&mut rig.store, "GODMODE_OP", "sess2", &assertion)
        .unwrap();
    assert_eq!(
        rig.store.get(&b64u(&rig.cred_id)).unwrap().sign_count,
        6,
        "login assertion verifies"
    );

    // tampered signature
    let ch3 = login_challenge(&mut rig, "sess3");
    let tampered = rig.auth.assertion(&ch3, &rig.cred_id, 7, None, None, true);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess3", &tampered),
        "BAD_SIGNATURE",
        "tampered signature refused",
    );

    // wrong-origin client data
    let ch4 = login_challenge(&mut rig, "sess4");
    let foreign = rig.auth.assertion(
        &ch4,
        &rig.cred_id,
        8,
        Some("https://evil.example"),
        None,
        false,
    );
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess4", &foreign),
        "BAD_ORIGIN",
        "foreign origin refused",
    );

    // non-increasing sign_count (clone detection)
    let ch5 = login_challenge(&mut rig, "sess5");
    let replayed = rig.auth.assertion(&ch5, &rig.cred_id, 6, None, None, false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess5", &replayed),
        "CLONE_SUSPECTED",
        "non-increasing sign_count refused",
    );

    // no UV flag
    let ch6 = login_challenge(&mut rig, "sess6");
    let no_uv = rig
        .auth
        .assertion(&ch6, &rig.cred_id, 9, None, Some(UP), false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess6", &no_uv),
        "NO_UV",
        "no-UV assertion refused",
    );

    // no UP flag either
    let ch6b = login_challenge(&mut rig, "sess6b");
    let no_up = rig
        .auth
        .assertion(&ch6b, &rig.cred_id, 9, None, Some(UV), false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess6b", &no_up),
        "NO_UP",
        "no-UP assertion refused",
    );

    // assertion from a credential enrolled for ANOTHER user (step-2 binds to step-1's identity)
    let ch7 = login_challenge(&mut rig, "sess7");
    let cross = rig
        .auth
        .assertion(&ch7, &rig.cred_id, 10, None, None, false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "someone_else", "sess7", &cross),
        "BAD_CHALLENGE",
        "cross-user assertion refused",
    );

    // the vite dev origin is deliberately allowed
    let ch7b = login_challenge(&mut rig, "sess7b");
    let vite = rig.auth.assertion(
        &ch7b,
        &rig.cred_id,
        10,
        Some("http://localhost:5173"),
        None,
        false,
    );
    rig.rp
        .verify_login(&mut rig.store, "GODMODE_OP", "sess7b", &vite)
        .unwrap();

    // unknown credential id: nothing to verify against
    let ch7c = login_challenge(&mut rig, "sess7c");
    let unknown = rig
        .auth
        .assertion(&ch7c, b"not-enrolled", 11, None, None, false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess7c", &unknown),
        "BAD_SIGNATURE",
        "unknown credential refused",
    );

    // ── action challenge binding: verified for the SAME command, refused for a DIFFERENT one ──
    let options = rig
        .rp
        .begin_action("GODMODE_OP", "sess8", "FEDERATION STATE MAINTENANCE")
        .unwrap();
    let ch_a = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = rig
        .auth
        .assertion(&ch_a, &rig.cred_id, 12, None, None, false);
    rig.rp
        .verify_action(
            &mut rig.store,
            "GODMODE_OP",
            "sess8",
            "FEDERATION STATE MAINTENANCE",
            &assertion,
        )
        .unwrap();
    assert_eq!(
        rig.store.get(&b64u(&rig.cred_id)).unwrap().sign_count,
        12,
        "command-bound action assertion verifies"
    );

    let options = rig
        .rp
        .begin_action(
            "GODMODE_OP",
            "sess9",
            "CLUSTER MOVESLOTS 0-100 10.0.0.5:7101",
        )
        .unwrap();
    let ch_b = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let swapped = rig
        .auth
        .assertion(&ch_b, &rig.cred_id, 13, None, None, false);
    refused(
        rig.rp.verify_action(
            &mut rig.store,
            "GODMODE_OP",
            "sess9",
            "FEDERATION STATE CONNECTED",
            &swapped,
        ),
        "COMMAND_MISMATCH",
        "swapped-command assertion refused",
    );

    // ── store integrity: 0600 on save ──
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.join("creds.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "credential store is 0600");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enrollment_refuses_mismatched_ids_and_non_es256_keys() {
    let dir = scratch("enroll");
    let mut rp = RelyingParty::new(8090, "localhost");
    let auth = SyntheticAuthenticator::new(8090);

    // credential id in the response must equal the attested credential data
    let options = rp.begin_enroll("GODMODE_OP", "s1").unwrap();
    let challenge = options["publicKey"]["challenge"].as_str().unwrap();
    let mismatched = auth.attestation(challenge, b"attested-id", 1, None, Some(b"other-id"));
    refused(
        rp.verify_enroll("GODMODE_OP", "s1", &mismatched),
        "BAD_ATTESTATION",
        "id/rawId mismatch refused",
    );

    // A non-ES256 COSE key (RS256, alg -257) is refused at enrollment, not stored.
    let options = rp.begin_enroll("GODMODE_OP", "s2").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let cose = {
        let key = auth.cose_key();
        let ciborium::Value::Map(mut entries) = key else {
            unreachable!()
        };
        for (k, v) in &mut entries {
            if k.as_integer().map(i128::from) == Some(3) {
                *v = (-257i64).into();
            }
        }
        ciborium::Value::Map(entries)
    };
    let cred_id = b"rs256-key".to_vec();
    let auth_data = auth.auth_data(1, Some((&cred_id, &cose)), None);
    let attestation = ciborium::Value::Map(vec![
        ("fmt".into(), ciborium::Value::Text("none".into())),
        ("attStmt".into(), ciborium::Value::Map(Vec::new())),
        ("authData".into(), ciborium::Value::Bytes(auth_data)),
    ]);
    let mut encoded = Vec::new();
    ciborium::into_writer(&attestation, &mut encoded).unwrap();
    let credential = serde_json::json!({
        "id": b64u(&cred_id), "rawId": b64u(&cred_id), "_challenge": challenge,
        "response": {"clientDataJSON": b64u(&auth.client_data("webauthn.create", &challenge, None)), "attestationObject": b64u(&encoded)},
    });
    refused(
        rp.verify_enroll("GODMODE_OP", "s2", &credential),
        "BAD_KEY",
        "non-ES256 key refused",
    );

    // Attestation for another RP (rpIdHash mismatch).
    let options = rp.begin_enroll("GODMODE_OP", "s3").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut foreign = SyntheticAuthenticator::new(8090);
    foreign.rp_id_hash =
        <[u8; 32]>::try_from(sha2::Sha256::digest(b"evil.example").as_slice()).unwrap();
    let credential = foreign.attestation(&challenge, b"x", 1, None, None);
    refused(
        rp.verify_enroll("GODMODE_OP", "s3", &credential),
        "BAD_RP",
        "foreign RP refused",
    );

    // Enroll challenge is bound to its session and user.
    let options = rp.begin_enroll("GODMODE_OP", "s4").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let credential = auth.attestation(&challenge, b"y", 1, None, None);
    refused(
        rp.verify_enroll("GODMODE_OP", "other-session", &credential),
        "BAD_CHALLENGE",
        "session mismatch refused",
    );
    refused(
        rp.verify_enroll("someone_else", "s4", &credential),
        "BAD_CHALLENGE",
        "user mismatch refused",
    );

    // Missing/garbage inputs are typed errors, never panics.
    refused(
        rp.verify_enroll("GODMODE_OP", "s5", &serde_json::json!({})),
        "BAD_CHALLENGE",
        "missing challenge",
    );
    let options = rp.begin_enroll("GODMODE_OP", "s6").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    refused(
        rp.verify_enroll(
            "GODMODE_OP",
            "s6",
            &serde_json::json!({"rawId": "eW", "_challenge": challenge,
                "response": {"clientDataJSON": "!!!", "attestationObject": "AAAA"}}),
        ),
        "BAD_ENCODING",
        "invalid base64url",
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn credential_belongs_to_the_step_one_user() {
    let dir = scratch("ownership");
    let mut rig = enrolled(&dir);
    // A second user enrolls a credential with the same authenticator key.
    let options = rig.rp.begin_enroll("other", "sess10").unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let cred2 = b"\x02 other-key \x03".to_vec();
    let credential = rig
        .rp
        .verify_enroll(
            "other",
            "sess10",
            &rig.auth.attestation(&challenge, &cred2, 1, None, None),
        )
        .unwrap();
    rig.store.put(credential).unwrap();
    // Step 1 asked for GODMODE_OP: an assertion with other's credential is
    // refused even though its signature verifies.
    let ch = login_challenge(&mut rig, "sess11");
    let assertion = rig.auth.assertion(&ch, &cred2, 2, None, None, false);
    refused(
        rig.rp
            .verify_login(&mut rig.store, "GODMODE_OP", "sess11", &assertion),
        "WRONG_CREDENTIAL",
        "cross-user credential refused",
    );
    let options = rig
        .rp
        .begin_action("GODMODE_OP", "sess12", "BGSAVE")
        .unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = rig.auth.assertion(&challenge, &cred2, 3, None, None, false);
    refused(
        rig.rp
            .verify_action(&mut rig.store, "GODMODE_OP", "sess12", "BGSAVE", &assertion),
        "WRONG_CREDENTIAL",
        "cross-user action credential refused",
    );
    // A login for a user with no credential fails closed.
    refused(
        rig.rp
            .begin_login(&rig.store, "nobody", "sess13")
            .map(|_| ()),
        "NO_CREDENTIAL",
        "no credential is not a single-factor mode",
    );
    assert_eq!(rig.store.usernames(), ["GODMODE_OP", "other"]);
    assert_eq!(rig.store.for_username("other").len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn challenge_registry_is_single_use_and_ttl_bound() {
    let mut registry = ChallengeRegistry::new(60.0);
    let value = registry.issue("login", "u", "s", None, None).unwrap();
    assert_eq!(registry.len(), 1);
    let challenge = registry.consume(&value).unwrap();
    assert!(
        challenge.purpose == "login"
            && challenge.username == "u"
            && challenge.session_id == "s"
            && challenge.bound_command.is_none()
    );
    refused(
        registry.consume(&value).map(|_| ()),
        "BAD_CHALLENGE",
        "already used",
    );
    refused(
        registry.consume("never-issued").map(|_| ()),
        "BAD_CHALLENGE",
        "unknown",
    );
    // Expired entries are refused and garbage-collected on the next issue.
    let expired = registry
        .issue("enroll", "u", "s", None, Some(-1.0))
        .unwrap();
    refused(
        registry.consume(&expired).map(|_| ()),
        "BAD_CHALLENGE",
        "expired",
    );
    let before = registry.len();
    registry.issue("login", "u", "s", None, None).unwrap();
    assert_eq!(
        registry.len(),
        before,
        "expired entries are swept (one removed, one added)"
    );
    let values: Vec<String> = (0..64)
        .map(|_| registry.issue("login", "u", "s", None, None).unwrap())
        .collect();
    assert_eq!(
        values
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        64,
        "challenges are unique"
    );
    assert!(
        values.iter().all(|v| v.len() == 43),
        "32 random bytes, base64url"
    );
    // Bound command is kept verbatim.
    let bound = registry
        .issue("action", "u", "s", Some("BGSAVE"), None)
        .unwrap();
    assert_eq!(
        registry.consume(&bound).unwrap().bound_command.as_deref(),
        Some("BGSAVE")
    );
}

#[test]
fn credential_store_is_strict_and_round_trips() {
    let dir = scratch("store");
    let path = dir.join("creds.json");
    // Missing file → empty store.
    let mut store = CredentialStore::load(&path).unwrap();
    assert!(store.is_empty() && store.usernames().is_empty());
    store
        .put(qihse_rs::python_browser::webauthn::Credential {
            aaguid: "00000000-0000-0000-0000-000000000000".into(),
            cose: b64u(&[1, 2, 3]),
            created_at: 1_700_000_000.5,
            credential_id: "Y3JlZC1pZA".into(),
            label: String::new(),
            sign_count: 7,
            username: "GODMODE_OP".into(),
        })
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    // Alphabetical field order, 2-space indent: byte-compatible with the
    // Python store layout (json.dumps(..., indent=2, sort_keys=True)).
    assert!(
        text.starts_with("{\n  \"credentials\": [\n    {\n      \"aaguid\":"),
        "{text}"
    );
    assert!(text.contains("\"version\": 1"));
    let reloaded = CredentialStore::load(&path).unwrap();
    let cred = reloaded.get("Y3JlZC1pZA").unwrap();
    assert_eq!((cred.sign_count, cred.created_at), (7, 1_700_000_000.5));
    assert_eq!(reloaded.usernames(), ["GODMODE_OP"]);
    // Python-written layout loads too (unordered keys, trailing newline).
    std::fs::write(&path, "{\n  \"credentials\": [\n    {\"username\": \"u2\", \"sign_count\": 3, \"label\": \"\", \"credential_id\": \"aWQ\", \"created_at\": 1.0, \"cose\": \"AQI\", \"aaguid\": \"\"}\n  ],\n  \"version\": 1\n}\n").unwrap();
    let mut reloaded = CredentialStore::load(&path).unwrap();
    assert_eq!(reloaded.get("aWQ").unwrap().username, "u2");
    reloaded.update_sign_count("missing", 9).unwrap(); // unknown id: no-op, no write
    assert_eq!(reloaded.get("aWQ").unwrap().sign_count, 3);
    // Unknown or missing fields, bad JSON and non-list credentials are load errors.
    for (name, body) in [
        ("unknown", "{\"version\": 1, \"credentials\": [{\"aaguid\": \"\", \"cose\": \"AQI\", \"created_at\": 1.0, \"credential_id\": \"aWQ\", \"label\": \"\", \"sign_count\": 1, \"username\": \"u\", \"extra\": 1}]}"),
        ("missing", "{\"version\": 1, \"credentials\": [{\"username\": \"u\"}]}"),
        ("bad json", "{"),
        ("not a list", "{\"credentials\": 5}"),
    ] {
        std::fs::write(&path, body).unwrap();
        let error = CredentialStore::load(&path).err().unwrap_or_else(|| panic!("{name} must fail"));
        assert_eq!(error.code, "CREDSTORE", "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cose_keys_round_trip_and_only_es256_is_accepted() {
    let dir = scratch("cose");
    let rig = enrolled(&dir);
    let stored = rig.store.get(&b64u(&rig.cred_id)).unwrap().clone();
    let key =
        cose_from_cbor(&qihse_rs::python_browser::webauthn::b64u_decode(&stored.cose).unwrap())
            .unwrap();
    assert_eq!(key.x.len(), 32);
    let cases: &[&[u8]] = &[
        &b""[..],
        b"\xa1\x01\x02", // {1: 2} only
        &[
            0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x01, 0x21, 0x41, 0x00, 0x22, 0x41, 0x00,
        ][..], // x/y one byte
    ];
    for bad in cases {
        let error = cose_from_cbor(bad)
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must fail"));
        assert_eq!(error.code, "COSE");
    }
    // base64url helpers tolerate Python's padded output and reject garbage.
    assert_eq!(
        qihse_rs::python_browser::webauthn::b64u_decode(b64u(b"hello").as_str()).unwrap(),
        b"hello"
    );
    assert_eq!(
        qihse_rs::python_browser::webauthn::b64u_decode("aGVsbG8=").unwrap(),
        b"hello"
    );
    assert!(qihse_rs::python_browser::webauthn::b64u_decode("not base64!!").is_err());
    assert_eq!(
        qihse_rs::python_browser::webauthn::token_urlsafe(24)
            .unwrap()
            .len(),
        32
    );
    let _ = std::fs::remove_dir_all(&dir);
}

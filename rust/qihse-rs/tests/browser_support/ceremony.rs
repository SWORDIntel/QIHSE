//! Synthetic WebAuthn ceremonies for tests and runners: wire-exact authenticator
//! data and real ES256 (P-256) signatures over constructed inputs — the Rust
//! counterpart of `python/tests/test_browser_unit.py`'s `synth_auth_data` /
//! `synth_cose_key`. The signing key never leaves the test process.
//!
//! Shared via `#[path]` with `src/bin/qihse_browser_negative.rs`. Not every
//! consumer uses every helper.
#![allow(dead_code)]

use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const AT: u8 = 0x40;

pub fn b64u(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub struct SyntheticAuthenticator {
    signing: SigningKey,
    pub rp_id_hash: [u8; 32],
    pub origin: String,
}

impl SyntheticAuthenticator {
    /// RP ID is `localhost`; the origin is the bridge's own URL.
    pub fn new(port: u16) -> Self {
        Self {
            signing: SigningKey::from_slice(&[0x42u8; 32]).expect("valid P-256 scalar"),
            rp_id_hash: Sha256::digest(b"localhost").into(),
            origin: format!("http://localhost:{port}"),
        }
    }

    /// EC2 / ES256 / P-256 COSE key for this authenticator's public key.
    pub fn cose_key(&self) -> ciborium::Value {
        let (x, y) = self.public_coordinates();
        ciborium::Value::Map(vec![
            (1i64.into(), 2i64.into()),
            (3i64.into(), (-7i64).into()),
            ((-1i64).into(), 1i64.into()),
            ((-2i64).into(), ciborium::Value::Bytes(x.to_vec())),
            ((-3i64).into(), ciborium::Value::Bytes(y.to_vec())),
        ])
    }

    fn public_coordinates(&self) -> (Vec<u8>, Vec<u8>) {
        let encoded = self.signing.verifying_key().to_encoded_point(false);
        (
            encoded.x().expect("uncompressed").to_vec(),
            encoded.y().expect("uncompressed").to_vec(),
        )
    }

    /// Wire-exact authenticator data. The AT flag is set only when attested
    /// credential data is carried.
    pub fn auth_data(
        &self,
        sign_count: u32,
        attested: Option<(&[u8], &ciborium::Value)>,
        flags: Option<u8>,
    ) -> Vec<u8> {
        let mut out = self.rp_id_hash.to_vec();
        let mut bits = flags.unwrap_or(UP | UV);
        if attested.is_some() {
            bits |= AT;
        }
        out.push(bits);
        out.extend_from_slice(&sign_count.to_be_bytes());
        if let Some((credential_id, cose)) = attested {
            out.extend_from_slice(&[0u8; 16]); // zero AAGUID
            out.extend_from_slice(&u16::to_be_bytes(
                u16::try_from(credential_id.len()).expect("credential id fits"),
            ));
            out.extend_from_slice(credential_id);
            let mut encoded = Vec::new();
            ciborium::into_writer(cose, &mut encoded).expect("encode COSE key");
            out.extend_from_slice(&encoded);
        }
        out
    }

    pub fn client_data(&self, kind: &str, challenge: &str, origin: Option<&str>) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": challenge,
            "origin": origin.unwrap_or(&self.origin),
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: DerSignature = self.signing.sign(message);
        signature.as_bytes().to_vec()
    }

    /// `navigator.credentials.create()` result for an enrollment challenge.
    pub fn attestation(
        &self,
        challenge: &str,
        credential_id: &[u8],
        sign_count: u32,
        origin: Option<&str>,
        raw_id: Option<&[u8]>,
    ) -> Value {
        let cose = self.cose_key();
        let auth = self.auth_data(sign_count, Some((credential_id, &cose)), None);
        let attestation = ciborium::Value::Map(vec![
            ("fmt".into(), ciborium::Value::Text("none".into())),
            ("attStmt".into(), ciborium::Value::Map(Vec::new())),
            ("authData".into(), ciborium::Value::Bytes(auth)),
        ]);
        let mut encoded = Vec::new();
        ciborium::into_writer(&attestation, &mut encoded).expect("encode attestation");
        json!({
            "id": b64u(credential_id),
            "rawId": b64u(raw_id.unwrap_or(credential_id)),
            "_challenge": challenge,
            "response": {
                "clientDataJSON": b64u(&self.client_data("webauthn.create", challenge, origin)),
                "attestationObject": b64u(&encoded),
            },
        })
    }

    /// `navigator.credentials.get()` result for an assertion challenge.
    pub fn assertion(
        &self,
        challenge: &str,
        credential_id: &[u8],
        sign_count: u32,
        origin: Option<&str>,
        flags: Option<u8>,
        tamper_signature: bool,
    ) -> Value {
        let auth = self.auth_data(sign_count, None, flags);
        let client = self.client_data("webauthn.get", challenge, origin);
        let message: Vec<u8> = [auth.as_slice(), Sha256::digest(&client).as_slice()].concat();
        let mut signature = self.sign(&message);
        if tamper_signature {
            let index = signature.len() / 2;
            signature[index] ^= 0xff;
        }
        json!({
            "id": b64u(credential_id),
            "_challenge": challenge,
            "response": {
                "clientDataJSON": b64u(&client),
                "authenticatorData": b64u(&auth),
                "signature": b64u(&signature),
                "userHandle": null,
            },
        })
    }
}

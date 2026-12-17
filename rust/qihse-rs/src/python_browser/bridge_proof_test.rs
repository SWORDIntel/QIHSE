//! Test-only candidate statement encoder. Not exported, signed, served over HTTP,
//! or accepted as a KEYSTONE authorization/liveness verdict.
use super::*;
use sha2::{Digest, Sha256};

const LEN: usize = 277;
const DOMAIN: &[u8; 16] = b"KST-QIHSE-PROOF1";

struct TestChallenge {
    daemon: [u8; 16],
    connection: [u8; 16],
    nonce: [u8; 32],
    operation: u32,
    request_digest: [u8; 32],
}

struct TestIssuer {
    issuer: [u8; 16],
    key_id: [u8; 32],
    authority: [u8; 16],
}

fn nonzero(value: &[u8]) -> bool {
    value.iter().any(|byte| *byte != 0)
}

impl State {
    // No public entry point: only a local fixture can request a candidate. A
    // future issuer must authenticate the challenge, key and online callback.
    fn test_candidate_statement(
        &self,
        sid: &str,
        node: usize,
        expected_generation: u64,
        challenge: &TestChallenge,
        issuer: &TestIssuer,
        verify_native_username: impl FnOnce(&str, &super::super::fleet::NativeAuthContext) -> bool,
    ) -> Result<[u8; LEN], BrowserError> {
        if self.mode != BridgeMode::Login || !self.require_webauthn {
            return Err(BrowserError::BadArg(
                "factor-complete login required".into(),
            ));
        }
        if expected_generation == 0
            || !nonzero(&challenge.daemon)
            || !nonzero(&challenge.connection)
            || !nonzero(&challenge.nonce)
            || challenge.operation == 0
            || !nonzero(&challenge.request_digest)
            || !nonzero(&issuer.issuer)
            || !nonzero(&issuer.key_id)
            || !nonzero(&issuer.authority)
        {
            return Err(BrowserError::BadArg(
                "missing test challenge or issuer".into(),
            ));
        }
        let sessions = lock(&self.sessions);
        let session = sessions
            .get(sid)
            .filter(|s| {
                s.factor >= 2
                    && !s.awaiting_2fa
                    && unix_now() - s.last_seen <= IDLE_TIMEOUT_S as f64
            })
            .ok_or_else(|| BrowserError::BadArg("live factor-complete SID required".into()))?;
        let completed = session
            .factor_completed_ms
            .filter(|ms| *ms > 0)
            .ok_or_else(|| BrowserError::BadArg("verified WebAuthn timestamp required".into()))?;
        // Keep the SID lock while fetching the native tuple: logout and factor
        // revocation cannot race the original login socket's AUTHCTX snapshot.
        let native = lock(&session.fleet).auth_context(node, &session.username)?;
        if native.generation == 0 || native.generation != expected_generation {
            return Err(BrowserError::BadArg(
                "stale native principal generation".into(),
            ));
        }
        // AUTHCTX has no username. A live native user-id/generation -> username
        // lookup is mandatory; no production verifier exists in this slice.
        if !verify_native_username(&session.username, &native) {
            return Err(BrowserError::BadArg(
                "native username binding unverified".into(),
            ));
        }
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
            .ok_or_else(|| BrowserError::BadArg("clock unavailable".into()))?;
        if completed > issued || issued > u64::MAX - 30_000 {
            return Err(BrowserError::BadArg(
                "invalid factor completion time".into(),
            ));
        }
        let mut proof_id = [0u8; 16];
        getrandom::getrandom(&mut proof_id)
            .map_err(|_| BrowserError::BadArg("proof randomness unavailable".into()))?;
        if !nonzero(&proof_id) {
            return Err(BrowserError::BadArg("empty proof ID".into()));
        }
        let mut out = [0u8; LEN];
        out[..16].copy_from_slice(DOMAIN);
        out[16..18].copy_from_slice(&1u16.to_be_bytes());
        out[18..34].copy_from_slice(&issuer.issuer);
        out[34..66].copy_from_slice(&issuer.key_id);
        out[66..82].copy_from_slice(&issuer.authority);
        out[82..98].copy_from_slice(&challenge.daemon);
        out[98..114].copy_from_slice(&challenge.connection);
        out[114..146].copy_from_slice(&challenge.nonce);
        out[146..150].copy_from_slice(&challenge.operation.to_be_bytes());
        out[150..182].copy_from_slice(&challenge.request_digest);
        out[182..214].copy_from_slice(&Sha256::digest(sid.as_bytes()));
        out[214] = 2;
        out[215..223].copy_from_slice(&completed.to_be_bytes());
        out[223..227].copy_from_slice(&native.user_id.to_be_bytes());
        out[227..231].copy_from_slice(&native.tenant_id.to_be_bytes());
        out[231..233].copy_from_slice(&native.role.to_be_bytes());
        out[233..235].copy_from_slice(&native.classification.to_be_bytes());
        out[235..237].copy_from_slice(&native.sci.to_be_bytes());
        out[237..245].copy_from_slice(&native.generation.to_be_bytes());
        out[245..253].copy_from_slice(&issued.to_be_bytes());
        out[253..261].copy_from_slice(&(issued + 30_000).to_be_bytes());
        out[261..277].copy_from_slice(&proof_id);
        Ok(out)
    }
}

// This authority exists only in unit-test builds; no HTTP handler or production
// binary can reach it. Registration must happen on the original login socket
// before the verified WebAuthn transition, never from callback input.
impl State {
    fn test_register_login(&self, sid: &str, node: usize) -> Result<(), BrowserError> {
        if self.mode != BridgeMode::Login || !self.require_webauthn {
            return Err(BrowserError::BadArg("login/WebAuthn mode required".into()));
        }
        let mut sessions = lock(&self.sessions);
        let s = sessions
            .get_mut(sid)
            .ok_or_else(|| BrowserError::BadArg("unknown SID".into()))?;
        if s.factor != 1
            || !s.awaiting_2fa
            || s.factor_completed_ms.is_some()
            || s.proof_login.is_some()
            || unix_now() - s.last_seen > IDLE_TIMEOUT_S as f64
        {
            return Err(BrowserError::BadArg(
                "registration must precede factor completion".into(),
            ));
        }
        let native = lock(&s.fleet).auth_context(node, &s.username)?;
        if native.generation == 0 {
            return Err(BrowserError::BadArg("missing principal generation".into()));
        }
        s.proof_login = Some((node, native));
        Ok(())
    }

    fn test_live_response(&self, request: &[u8; 325]) -> Result<[u8; 105], BrowserError> {
        const CALLBACK: &[u8; 16] = b"KST-QIHSE-LV-V2!";
        const AUDIENCE: &[u8; 16] = b"KST-QIHSE-RD-V2!";
        let statement = &request[48..];
        if &request[..16] != CALLBACK
            || !nonzero(&request[16..48])
            || &statement[..16] != AUDIENCE
            || statement[16..18] != 2u16.to_be_bytes()
            || [
                18..34,
                34..66,
                66..82,
                82..98,
                98..114,
                114..146,
                150..182,
                182..214,
                261..277,
            ]
            .iter()
            .any(|range| !nonzero(&statement[range.clone()]))
            || statement[146..150] != 80u32.to_be_bytes()
            || statement[214] != 2
        {
            return Err(BrowserError::BadArg("invalid v2 callback statement".into()));
        }
        let read64 = |at: usize| u64::from_be_bytes(statement[at..at + 8].try_into().unwrap());
        let issued = read64(245);
        let expires = read64(253);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .ok_or_else(|| BrowserError::BadArg("clock unavailable".into()))?;
        if issued > now || expires < now || expires <= issued || expires - issued > 30_000 {
            return Err(BrowserError::BadArg("expired or invalid proof".into()));
        }
        let sessions = lock(&self.sessions);
        if sessions.len() > MAX_V1_SESSIONS
            || self.mode != BridgeMode::Login
            || !self.require_webauthn
        {
            return Err(BrowserError::BadArg("authority unavailable".into()));
        }
        let s = sessions
            .iter()
            .find_map(|(sid, session)| {
                (Sha256::digest(sid.as_bytes()).as_slice() == &statement[182..214])
                    .then_some(session)
            })
            .ok_or_else(|| BrowserError::BadArg("SID not live".into()))?;
        let completed = s
            .factor_completed_ms
            .ok_or_else(|| BrowserError::BadArg("factor missing".into()))?;
        if s.factor < 2
            || s.awaiting_2fa
            || completed != read64(215)
            || completed > issued
            || unix_now() - s.last_seen > IDLE_TIMEOUT_S as f64
        {
            return Err(BrowserError::BadArg("factor or SID revoked".into()));
        }
        let (node, pinned) = s
            .proof_login
            .as_ref()
            .ok_or_else(|| BrowserError::BadArg("unregistered native login".into()))?;
        // AUTH installed the native handle for the supplied username on the
        // original socket; fleet.auth_context refuses reconnect and name drift.
        let native = lock(&s.fleet).auth_context(*node, &s.username)?;
        if &native != pinned
            || native.generation != read64(237)
            || native.user_id.to_be_bytes() != statement[223..227]
            || native.tenant_id.to_be_bytes() != statement[227..231]
            || native.role.to_be_bytes() != statement[231..233]
            || native.classification.to_be_bytes() != statement[233..235]
            || native.sci.to_be_bytes() != statement[235..237]
        {
            return Err(BrowserError::BadArg("native principal changed".into()));
        }
        let mut out = [0u8; 105];
        out[..16].copy_from_slice(CALLBACK);
        out[16..48].copy_from_slice(&request[16..48]);
        out[48..80].copy_from_slice(&Sha256::digest(statement));
        out[80..88].copy_from_slice(&now.to_be_bytes());
        out[88..96].copy_from_slice(&(now + 1000).to_be_bytes());
        out[96..104].copy_from_slice(&native.generation.to_be_bytes());
        out[104] = 1;
        Ok(out)
    }
}

// A single accepted connection per call: the fixture runner owns lifetime and
// must explicitly supply socket path, peer UID and an isolated test private key.
fn test_serve_callback_once(
    listener: &std::os::unix::net::UnixListener,
    state: &State,
    peer_uid: u32,
    private_key: &std::path::Path,
) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut cred_len,
        )
    };
    if rc != 0 || cred_len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != peer_uid {
        return Err("callback peer UID refused".into());
    }
    let mut request = [0u8; 325];
    stream.read_exact(&mut request).map_err(|e| e.to_string())?;
    // A write-half-close is required: without EOF a stream cannot distinguish
    // a complete fixed request from delayed trailing bytes.
    let mut extra = [0u8; 1];
    if stream.read(&mut extra).map_err(|e| e.to_string())? != 0 {
        return Err("callback trailing bytes".into());
    }
    let response = state
        .test_live_response(&request)
        .map_err(|e| e.to_string())?;
    let key = std::ffi::CString::new(private_key.as_os_str().as_bytes())
        .map_err(|_| "invalid explicit key path".to_string())?;
    let mut signature = [0u8; 4627];
    unsafe extern "C" {
        fn qihse_pqc_sign_path(
            data: *const u8,
            len: usize,
            sig: *mut u8,
            path: *const libc::c_char,
        ) -> bool;
    }
    if !unsafe {
        qihse_pqc_sign_path(
            response.as_ptr(),
            response.len(),
            signature.as_mut_ptr(),
            key.as_ptr(),
        )
    } {
        return Err("test signing failed".into());
    }
    stream.write_all(&response).map_err(|e| e.to_string())?;
    stream.write_all(&signature).map_err(|e| e.to_string())?;
    Ok(())
}

#[path = "../../tests/browser_support/ceremony.rs"]
mod ceremony;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::python_browser::fleet::AuthenticatedFleet;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn callback_socket_rejects_unpinned_peer_before_read_or_sign() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let config = super::super::tests::test_config();
        let state = Bridge::bind(config).unwrap().state;
        let path = std::env::temp_dir().join(format!(
            "qihse-v2-callback-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let wrong_uid = unsafe { libc::geteuid() }.wrapping_add(1);
        assert!(test_serve_callback_once(
            &listener,
            &state,
            wrong_uid,
            std::path::Path::new("nonexistent-test-key.pem")
        )
        .unwrap_err()
        .contains("peer UID"));
        drop(client);
        for count in [324, 326] {
            let mut client = UnixStream::connect(&path).unwrap();
            client.write_all(&vec![0u8; count]).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(
                test_serve_callback_once(
                    &listener,
                    &state,
                    unsafe { libc::geteuid() },
                    std::path::Path::new("nonexistent-test-key.pem")
                )
                .is_err(),
                "invalid length {count}"
            );
        }
        drop(listener);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn callback_checks_factor_sid_native_tuple_and_request_binding() {
        use std::os::unix::fs::PermissionsExt;
        unsafe extern "C" {
            fn qihse_pqc_keygen(dir: *const libc::c_char) -> bool;
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build")
            .join(format!(
                "qihse-v2-callback-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        for dir in [root.join("signer"), root.join("wrong")] {
            std::fs::create_dir(&dir).unwrap();
            let path = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
            assert!(unsafe { qihse_pqc_keygen(path.as_ptr()) });
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let good = b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n".as_slice();
            let replies = [
                b"+OK\r\n".as_slice(),
                good,
                good,
                good,
                b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:8\r\n".as_slice(),
            ];
            for reply in replies {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let n: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                for _ in 0..n {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut buf = vec![0; len + 2];
                    reader.read_exact(&mut buf).unwrap();
                }
                stream.write_all(reply).unwrap();
            }
        });
        let mut config = super::super::tests::test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        config.seeds = vec![NodeSpec::parse(&addr.to_string()).unwrap()];
        let state = Bridge::bind(config).unwrap().state;
        let mut fleet =
            SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into()).unwrap();
        fleet.connect_seed().unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
        let mut request = [0u8; 325];
        request[..16].copy_from_slice(b"KST-QIHSE-LV-V2!");
        request[16..48].fill(3);
        let statement = &mut request[48..];
        statement[..16].copy_from_slice(b"KST-QIHSE-RD-V2!");
        statement[16..18].copy_from_slice(&2u16.to_be_bytes());
        statement[18..214].fill(1);
        statement[146..150].copy_from_slice(&80u32.to_be_bytes());
        statement[182..214].copy_from_slice(&Sha256::digest(sid.as_bytes()));
        statement[214] = 2;
        statement[223..227].copy_from_slice(&0u32.to_be_bytes());
        statement[227..231].copy_from_slice(&0u32.to_be_bytes());
        statement[231..233].copy_from_slice(&2u16.to_be_bytes());
        statement[233..235].copy_from_slice(&u16::MAX.to_be_bytes());
        statement[235..237].copy_from_slice(&u16::MAX.to_be_bytes());
        statement[237..245].copy_from_slice(&7u64.to_be_bytes());
        statement[261..277].fill(7);
        let now = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        statement[215..223].copy_from_slice(&(now - 1).to_be_bytes());
        statement[245..253].copy_from_slice(&(now - 1).to_be_bytes());
        statement[253..261].copy_from_slice(&(now + 29_999).to_be_bytes());
        assert!(state.test_live_response(&request).is_err(), "password-only");
        state.test_register_login(&sid, 0).unwrap();
        state.update_session(&sid, |s| {
            s.factor = 2;
            s.awaiting_2fa = false;
        });
        assert!(
            state.test_live_response(&request).is_err(),
            "manual factor without verified timestamp"
        );
        state.update_session(&sid, |s| s.factor_completed_ms = Some(now - 1));
        let response = state.test_live_response(&request).unwrap();
        assert_eq!(&response[..48], &request[..48]);
        assert_eq!(&response[48..80], Sha256::digest(&request[48..]).as_slice());
        assert_eq!(&response[96..104], &7u64.to_be_bytes());
        assert_eq!(response[104], 1);
        use std::os::unix::net::{UnixListener, UnixStream};
        let path = root.join("callback.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client.write_all(&request).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        test_serve_callback_once(
            &listener,
            &state,
            unsafe { libc::geteuid() },
            &root.join("signer/qihse_dsa_key.pem"),
        )
        .unwrap();
        let mut signed = [0u8; 105 + 4627];
        client.read_exact(&mut signed).unwrap();
        assert_eq!(&signed[..80], &response[..80]);
        assert_eq!(signed[104], 1);
        unsafe extern "C" {
            fn qihse_pqc_verify_path(
                data: *const u8,
                len: usize,
                sig: *const u8,
                path: *const libc::c_char,
            ) -> bool;
        }
        for (key, valid) in [
            ("signer/qihse_dsa_pub.pem", true),
            ("wrong/qihse_dsa_pub.pem", false),
        ] {
            let key = std::ffi::CString::new(root.join(key).to_str().unwrap()).unwrap();
            assert_eq!(
                unsafe {
                    qihse_pqc_verify_path(
                        signed.as_ptr(),
                        105,
                        signed[105..].as_ptr(),
                        key.as_ptr(),
                    )
                },
                valid
            );
        }
        drop(client);
        drop(listener);
        std::fs::remove_file(path).unwrap();
        let mut invalid = request;
        invalid[48] ^= 1;
        assert!(state.test_live_response(&invalid).is_err(), "audience");
        invalid = request;
        invalid[48 + 146..48 + 150].copy_from_slice(&81u32.to_be_bytes());
        assert!(state.test_live_response(&invalid).is_err(), "operation");
        invalid = request;
        invalid[48 + 182] ^= 1;
        assert!(state.test_live_response(&invalid).is_err(), "SID");
        invalid = request;
        invalid[48 + 233] ^= 1;
        assert!(state.test_live_response(&invalid).is_err(), "principal");
        invalid = request;
        invalid[48 + 237] ^= 1;
        assert!(state.test_live_response(&invalid).is_err(), "generation");
        invalid = request;
        invalid[16..48].fill(0);
        assert!(state.test_live_response(&invalid).is_err(), "nonce");
        invalid = request;
        invalid[48 + 253..48 + 261].copy_from_slice(&(now - 1).to_be_bytes());
        assert!(state.test_live_response(&invalid).is_err(), "expiry");
        invalid = request;
        invalid[48 + 150..48 + 182].fill(0);
        assert!(
            state.test_live_response(&invalid).is_err(),
            "request digest"
        );
        state.update_session(&sid, |s| s.factor = 1);
        assert!(
            state.test_live_response(&request).is_err(),
            "revoked factor"
        );
        state.update_session(&sid, |s| {
            s.factor = 2;
            s.username = "forged".into();
        });
        assert!(
            state.test_live_response(&request).is_err(),
            "login username drift"
        );
        state.update_session(&sid, |s| s.username = "analyst".into());
        assert!(
            state.test_live_response(&request).is_err(),
            "native generation changed"
        );
        state.update_session(&sid, |s| s.last_seen -= IDLE_TIMEOUT_S as f64 + 1.0);
        assert!(state.test_live_response(&request).is_err(), "expired SID");
        state.drop_session(&sid);
        assert!(state.test_live_response(&request).is_err(), "logout");
        peer.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn candidate_requires_live_factor_original_socket_and_current_generation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            for reply in [
                b"+OK\r\n".as_slice(),
                b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n",
                b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n",
                b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n",
                b"-NOAUTH revoked\r\n",
            ] {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let n: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                for _ in 0..n {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut buf = vec![0; len + 2];
                    reader.read_exact(&mut buf).unwrap();
                }
                stream.write_all(reply).unwrap();
            }
        });
        let mut config = super::super::tests::test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        config.seeds = vec![NodeSpec::parse(&addr.to_string()).unwrap()];
        let state = Bridge::bind(config).unwrap().state;
        let mut fleet =
            SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into()).unwrap();
        fleet.connect_seed().unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
        let challenge = TestChallenge {
            daemon: [1; 16],
            connection: [2; 16],
            nonce: [3; 32],
            operation: 4,
            request_digest: [5; 32],
        };
        let issuer = TestIssuer {
            issuer: [6; 16],
            key_id: [7; 32],
            authority: [8; 16],
        };
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        state.update_session(&sid, |s| {
            s.factor = 2;
            s.awaiting_2fa = false;
            s.factor_completed_ms = Some(1);
        });
        assert!(state
            .test_candidate_statement("forged", 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        assert!(state
            .test_candidate_statement(&sid, 0, 0, &challenge, &issuer, |_, _| false)
            .is_err());
        assert!(state
            .test_candidate_statement(&sid, 1, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        state.update_session(&sid, |s| s.username = "other".into());
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        state.update_session(&sid, |s| s.username = "analyst".into());
        let missing_nonce = TestChallenge {
            nonce: [0; 32],
            ..challenge
        };
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &missing_nonce, &issuer, |_, _| false)
            .is_err());
        assert!(state
            .test_candidate_statement(&sid, 0, 8, &challenge, &issuer, |_, _| false)
            .is_err());
        assert!(
            state
                .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
                .is_err(),
            "unverified current username cannot mint a candidate"
        );
        let candidate = state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |name, native| {
                name == "analyst" && native.user_id == 0 && native.generation == 7
            })
            .unwrap();
        assert_eq!(candidate.len(), LEN);
        assert_eq!(&candidate[..16], DOMAIN);
        assert_eq!(&candidate[82..98], &challenge.daemon);
        assert_eq!(&candidate[98..114], &challenge.connection);
        assert_eq!(&candidate[114..146], &challenge.nonce);
        assert_eq!(&candidate[146..150], &challenge.operation.to_be_bytes());
        assert_eq!(&candidate[150..182], &challenge.request_digest);
        assert_eq!(&candidate[182..214], &Sha256::digest(sid.as_bytes())[..]);
        assert_eq!(candidate[214], 2);
        assert_eq!(
            &candidate[223..231],
            &[0; 8],
            "system Operator IDs must remain zero"
        );
        assert_eq!(
            &candidate[233..237],
            &[255; 4],
            "native clearance/SCI are unsigned u16"
        );
        assert_eq!(&candidate[237..245], &7u64.to_be_bytes());
        // The previous AUTHCTX reply is never cached: the next read sees revocation.
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        state.update_session(&sid, |s| s.last_seen -= IDLE_TIMEOUT_S as f64 + 1.0);
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        state.drop_session(&sid);
        assert!(state
            .test_candidate_statement(&sid, 0, 7, &challenge, &issuer, |_, _| false)
            .is_err());
        peer.join().unwrap();
    }

    #[test]
    fn verified_ceremonies_cannot_complete_after_sid_logout() {
        use crate::python_browser::webauthn::b64u;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build")
            .join(format!(
                "qihse-logout-race-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = super::super::tests::test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        config.credentials_path = root.join("credentials.json");
        let state = Bridge::bind_v1(config).unwrap().state;
        let fleet =
            SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into()).unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
        let authenticator = ceremony::SyntheticAuthenticator::new(state.port);
        let credential_id = b"revoked-sid-credential";
        let enroll = lock(&state.rp).begin_enroll("analyst", &sid).unwrap();
        let attestation = authenticator.attestation(
            enroll["publicKey"]["challenge"].as_str().unwrap(),
            credential_id,
            0,
            None,
            None,
        );
        let credential = lock(&state.rp)
            .verify_enroll("analyst", &sid, &attestation)
            .unwrap();
        lock(&state.cred_store).put(credential).unwrap();
        let request = |body: Value| Request {
            method: "POST".into(),
            path: "/api/webauthn/complete".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![("Cookie".into(), format!("qihse_browse={sid}"))],
            body: serde_json::to_vec(&body).unwrap(),
            keep_alive: false,
        };
        let begin = request(json!({"purpose": "login"}));
        let session = state.get_session(&begin).unwrap();
        let options = webauthn_begin(&state, &begin, Some(&session), false)
            .unwrap_or_else(|_| panic!("login challenge failed"));
        let options: Value = serde_json::from_slice(&options.body).unwrap();
        let assertion = authenticator.assertion(
            options["publicKey"]["challenge"].as_str().unwrap(),
            credential_id,
            1,
            None,
            None,
            false,
        );
        let complete = request(json!({"purpose": "login", "credential": assertion}));
        state.drop_session(&sid);
        let response = webauthn_complete(&state, &complete, Some(&session))
            .unwrap_or_else(|_| panic!("valid assertion must reach live-SID check"));
        assert_eq!(response.status, 401);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
            "NOAUTH"
        );
        assert_eq!(
            lock(&state.cred_store)
                .get(&b64u(credential_id))
                .unwrap()
                .sign_count,
            1,
            "signature verified, then the revoked SID was rejected"
        );
        assert!(!lock(&state.sessions).contains_key(&sid));

        let request_for = |sid: &str, body: Value| Request {
            method: "POST".into(),
            path: "/api/webauthn/complete".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![("Cookie".into(), format!("qihse_browse={sid}"))],
            body: serde_json::to_vec(&body).unwrap(),
            keep_alive: false,
        };
        let stale_session = || {
            let fleet = SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into())
                .unwrap();
            let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
            state.update_session(&sid, |s| {
                s.factor = 2;
                s.awaiting_2fa = false;
                s.factor_completed_ms = Some(1);
            });
            let handle = state.get_session(&request_for(&sid, json!({}))).unwrap();
            (sid, handle)
        };
        let (action_sid, action_session) = stale_session();
        let action = lock(&state.rp)
            .begin_action("analyst", &action_sid, "BGSAVE")
            .unwrap();
        let assertion = authenticator.assertion(
            action["publicKey"]["challenge"].as_str().unwrap(),
            credential_id,
            2,
            None,
            None,
            false,
        );
        let complete = request_for(
            &action_sid,
            json!({"purpose": "action", "command": "BGSAVE", "credential": assertion}),
        );
        state.drop_session(&action_sid);
        let response = webauthn_complete(&state, &complete, Some(&action_session))
            .unwrap_or_else(|_| panic!("valid action proof must reach live-SID check"));
        assert_eq!(response.status, 401);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
            "NOAUTH"
        );
        assert_eq!(
            lock(&state.cred_store)
                .get(&b64u(credential_id))
                .unwrap()
                .sign_count,
            2,
            "action signature verified, but no token can be issued after logout"
        );

        let (enroll_sid, enroll_session) = stale_session();
        let new_credential_id = b"revoked-enrollment-credential";
        let enroll = lock(&state.rp)
            .begin_enroll("analyst", &enroll_sid)
            .unwrap();
        let attestation = authenticator.attestation(
            enroll["publicKey"]["challenge"].as_str().unwrap(),
            new_credential_id,
            0,
            None,
            None,
        );
        let complete = request_for(
            &enroll_sid,
            json!({"purpose": "enroll", "credential": attestation}),
        );
        state.drop_session(&enroll_sid);
        let response = webauthn_complete(&state, &complete, Some(&enroll_session))
            .unwrap_or_else(|_| panic!("valid enrollment must reach live-SID check"));
        assert_eq!(response.status, 401);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
            "NOAUTH"
        );
        assert!(
            lock(&state.cred_store)
                .get(&b64u(new_credential_id))
                .is_none(),
            "revoked session must not persist a new credential"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    // Optional C fixture uses real RESP AUTHCTX; standalone mode keeps the mock.
    #[test]
    #[ignore = "requires the KEYSTONE test-only v2 executable from the sibling checkout"]
    fn external_keystone_v2_callback_uses_live_qihse_state() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::time::Instant;
        unsafe extern "C" {
            fn qihse_pqc_keygen(dir: *const libc::c_char) -> bool;
        }
        let binary = std::env::var_os("KEYSTONE_V2_TEST_BIN")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../KEYSTONE/bin/test_keystoned_proof_v2_ipc")
            });
        assert!(
            binary.is_file(),
            "KEYSTONE v2 executable missing: {}",
            binary.display()
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build")
            .join(format!(
                "qihse-v2-xprocess-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let keys = root.join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key_dir = std::ffi::CString::new(keys.to_str().unwrap()).unwrap();
        assert!(unsafe { qihse_pqc_keygen(key_dir.as_ptr()) });

        let real_port = std::env::var("QIHSE_PROOF_RESP_PORT")
            .ok()
            .map(|text| text.parse::<std::num::NonZeroU16>().expect("fixture port"));
        let (address, peer) = if let Some(port) = real_port {
            (
                std::net::SocketAddr::from(([127, 0, 0, 1], port.get())),
                None,
            )
        } else {
            let mock = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = mock.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = mock.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                for reply in [
                    b"+OK\r\n".as_slice(),
                    b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n",
                    b"*6\r\n:0\r\n:0\r\n:2\r\n:65535\r\n:65535\r\n:7\r\n",
                ] {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    let n: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                    for _ in 0..n {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                        let mut buf = vec![0; len + 2];
                        reader.read_exact(&mut buf).unwrap();
                    }
                    stream.write_all(reply).unwrap();
                }
            });
            (address, Some(peer))
        };
        let mut config = super::super::tests::test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        config.seeds = vec![NodeSpec::parse(&address.to_string()).unwrap()];
        config.credentials_path = root.join("credentials.json");
        let state = Bridge::bind(config).unwrap().state;
        let (username, password) = if real_port.is_some() {
            ("fixture_analyst", "AnalystPass123!")
        } else {
            ("analyst", "password")
        };
        let mut fleet =
            SessionFleet::new(state.seeds.clone(), username.into(), password.into()).unwrap();
        fleet.connect_seed().unwrap();
        let (sid, _) = state.install_session(username.into(), fleet).unwrap();
        state.test_register_login(&sid, 0).unwrap();
        let native = lock(&state.sessions)[&sid]
            .proof_login
            .as_ref()
            .unwrap()
            .1
            .clone();
        if real_port.is_some() {
            let fleet = lock(&state.sessions)[&sid].fleet.clone();
            let mut fleet = lock(&fleet);
            assert!(matches!(fleet.call(0, &[b"GET", b"pub:welcome"]),
                Ok(Reply::Bulk(value)) if value == b"hello analyst"));
            for key in [b"sec:natsec-brief".as_slice(), b"sec:sci-only"] {
                assert!(
                    matches!(fleet.call(0, &[b"GET", key]), Ok(Reply::Nil)),
                    "low-clearance login must not read protected data"
                );
            }
        }
        let authenticator = ceremony::SyntheticAuthenticator::new(state.port);
        let credential_id = b"test-only-keystone-browser-credential";
        let enroll = lock(&state.rp).begin_enroll(username, &sid).unwrap();
        let enroll_challenge = enroll["publicKey"]["challenge"].as_str().unwrap();
        let attestation = authenticator.attestation(enroll_challenge, credential_id, 0, None, None);
        let credential = lock(&state.rp)
            .verify_enroll(username, &sid, &attestation)
            .unwrap();
        lock(&state.cred_store).put(credential).unwrap();
        let request = |body: Value| Request {
            method: "POST".into(),
            path: "/api/webauthn/complete".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![("Cookie".into(), format!("qihse_browse={sid}"))],
            body: serde_json::to_vec(&body).unwrap(),
            keep_alive: false,
        };
        let begin = request(json!({"purpose": "login"}));
        let challenge = |state: &Arc<State>| {
            let result = webauthn_begin(state, &begin, state.get_session(&begin).as_ref(), false)
                .unwrap_or_else(|_| panic!("WebAuthn login challenge failed"));
            assert_eq!(result.status, 200);
            let options: Value = serde_json::from_slice(&result.body).unwrap();
            options["publicKey"]["challenge"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let bad = authenticator.assertion(&challenge(&state), credential_id, 1, None, None, true);
        let bad = request(json!({"purpose": "login", "credential": bad}));
        assert!(matches!(
            webauthn_complete(&state, &bad, state.get_session(&bad).as_ref()),
            Err(PostError::WebAuthn(error)) if error.code == "BAD_SIGNATURE"
        ));
        let sessions = lock(&state.sessions);
        let session = &sessions[&sid];
        assert!(session.awaiting_2fa && session.factor == 1);
        assert!(session.factor_completed_ms.is_none());
        drop(sessions);
        let good = authenticator.assertion(&challenge(&state), credential_id, 1, None, None, false);
        let good = request(json!({"purpose": "login", "credential": good}));
        let result = webauthn_complete(&state, &good, state.get_session(&good).as_ref())
            .unwrap_or_else(|_| panic!("valid WebAuthn login assertion failed"));
        assert_eq!(result.status, 200);
        let completed = lock(&state.sessions)[&sid].factor_completed_ms.unwrap();
        assert!(completed > 0);
        let sid_hex = Sha256::digest(sid.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(sid_hex.len(), 64);
        let callback_path = root.join("callback.sock");
        let daemon_path = root.join("daemon.sock");
        let listener = UnixListener::bind(&callback_path).unwrap();
        let mut command = std::process::Command::new(&binary);
        command
            .arg("--external")
            .arg(&daemon_path)
            .arg(&callback_path)
            .arg(keys.join("qihse_dsa_pub.pem"))
            .arg(&sid_hex)
            .arg(completed.to_string());
        for field in [
            native.user_id.to_string(),
            native.tenant_id.to_string(),
            native.role.to_string(),
            native.classification.to_string(),
            native.sci.to_string(),
            native.generation.to_string(),
        ] {
            command.arg(field);
        }
        let mut child = command.spawn().unwrap();
        let (status, callback) = std::thread::scope(|scope| {
            let callback = scope.spawn(|| {
                test_serve_callback_once(
                    &listener,
                    &state,
                    unsafe { libc::geteuid() },
                    &keys.join("qihse_dsa_key.pem"),
                )
            });
            let deadline = Instant::now() + Duration::from_secs(8);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            // Unblock accept if the external process failed before connecting.
            if !status.as_ref().is_some_and(|s| s.success()) {
                if let Ok(client) = UnixStream::connect(&callback_path) {
                    client.shutdown(std::net::Shutdown::Write).unwrap();
                }
            }
            (status, callback.join().unwrap())
        });
        drop(listener);
        state.drop_session(&sid);
        if let Some(peer) = peer {
            peer.join().unwrap();
        }
        std::fs::remove_file(callback_path).unwrap();
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            status.is_some_and(|s| s.success()),
            "KEYSTONE external v2 failed or timed out: {status:?}"
        );
        callback.expect("QIHSE callback did not sign an accepted live response");
    }
}

//! Live authorization negative run only inside tests/test_qkp_admin.c's loopback fixture.
use qihse_rust::admin::{AdminConfig, AdminCredentials, AdminError, AdminSession, AdminValue};

const HIGH_KEY: &[u8] = b"admin-test:secret";
const SCI_KEY: &[u8] = b"admin-test:wrong-sci";
const HIGH_VALUE: &[u8] = b"CLASSIFIED-ADMIN-TEST";
const SCI_VALUE: &[u8] = b"WRONG-SCI-ADMIN-TEST";

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

fn safe_reply(reply: &[u8]) {
    for forbidden in [HIGH_KEY, SCI_KEY, HIGH_VALUE, SCI_VALUE] {
        assert!(!contains(reply, forbidden), "classified key or value disclosed");
    }
}

fn checked(session: &mut AdminSession, args: &[&[u8]]) -> Vec<u8> {
    let reply = session.command(args).expect("expected authorized RESP reply");
    safe_reply(&reply);
    reply
}

fn safe_value(value: &AdminValue) {
    match value {
        AdminValue::Bytes(bytes) => safe_reply(bytes),
        AdminValue::Array(values) => values.iter().for_each(safe_value),
        AdminValue::Integer(_) | AdminValue::Null => (),
    }
}

fn typed(session: &mut AdminSession, args: &[&[u8]]) -> Result<AdminValue, AdminError> {
    let result = session.execute(args);
    if let Ok(value) = &result { safe_value(value); }
    result
}

fn denied_or_null(result: Result<AdminValue, AdminError>) {
    assert!(matches!(result, Ok(AdminValue::Null) | Err(AdminError::Denied)),
            "protected direct GET must be denied or null");
}

fn safe_optional(value: &Option<Vec<u8>>) {
    if let Some(bytes) = value { safe_reply(bytes); }
}

fn helper_get(session: &mut AdminSession, key: &[u8]) -> Result<Option<Vec<u8>>, AdminError> {
    let result = session.get(key);
    if let Ok(value) = &result { safe_optional(value); }
    result
}

fn helper_mget(session: &mut AdminSession, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, AdminError> {
    let result = session.mget(keys);
    if let Ok(values) = &result { values.iter().for_each(safe_optional); }
    result
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 9, "usage: binary PORT CLIENT_KEYS TRUSTED_SERVER_KEY SIGNED_SERVER_LABEL PINNED_SERVER_KEY WRONG_PIN LOW_USER LOW_PASSWORD");
    let port: u16 = args[1].parse().expect("test port");
    let cfg = AdminConfig {
        host: "127.0.0.1", port, client_node_id: "admin-test-client",
        identity_dir: &args[2], trusted_pub_path: &args[3],
        expected_server_node_id: &args[4], expected_server_dsa_pub_path: &args[5],
        timeout_ms: 30000,
    };
    let creds = || AdminCredentials { user: &args[7], password: args[8].as_bytes() };
    let mut session = AdminSession::connect(cfg, creds()).expect("low user strict-pinned AUTH");
    assert!(checked(&mut session, &[b"GET", b"admin-test:public"]) == b"$17\r\nPUBLIC-ADMIN-TEST\r\n", "raw public GET mismatch");
    assert!(checked(&mut session, &[b"GET", HIGH_KEY]) == b"$-1\r\n", "raw high GET must be null");
    assert!(checked(&mut session, &[b"GET", SCI_KEY]) == b"$-1\r\n", "raw wrong-SCI GET must be null");
    assert!(checked(&mut session, &[b"MGET", HIGH_KEY, SCI_KEY, b"admin-test:public"]) ==
            b"*3\r\n$-1\r\n$-1\r\n$17\r\nPUBLIC-ADMIN-TEST\r\n", "raw MGET mismatch");
    assert!(matches!(typed(&mut session, &[b"GET", b"admin-test:public"]),
                     Ok(AdminValue::Bytes(bytes)) if bytes == b"PUBLIC-ADMIN-TEST"),
            "typed public GET mismatch");
    denied_or_null(typed(&mut session, &[b"GET", HIGH_KEY]));
    denied_or_null(typed(&mut session, &[b"GET", SCI_KEY]));
    match typed(&mut session, &[b"MGET", HIGH_KEY, SCI_KEY, b"admin-test:public"]) {
        Err(AdminError::Denied) => (),
        Ok(AdminValue::Array(values)) => {
            assert!(matches!(values.as_slice(),
                [AdminValue::Null, AdminValue::Null, AdminValue::Bytes(public)]
                    if public == b"PUBLIC-ADMIN-TEST"), "typed MGET mismatch");
        }
        _ => panic!("typed MGET must deny protected entries and retain public entry"),
    }
    assert!(matches!(helper_get(&mut session, b"admin-test:public"),
        Ok(Some(bytes)) if bytes == b"PUBLIC-ADMIN-TEST"), "helper public GET mismatch");
    assert!(matches!(helper_get(&mut session, HIGH_KEY), Ok(None) | Err(AdminError::Denied)),
        "helper high GET must deny or return null");
    assert!(matches!(helper_get(&mut session, SCI_KEY), Ok(None) | Err(AdminError::Denied)),
        "helper wrong-SCI GET must deny or return null");
    match helper_mget(&mut session, &[HIGH_KEY, SCI_KEY, b"admin-test:public"]) {
        Err(AdminError::Denied) => (),
        Ok(values) => assert!(matches!(values.as_slice(), [None, None, Some(public)]
            if public == b"PUBLIC-ADMIN-TEST"), "helper MGET mismatch"),
        _ => panic!("helper MGET must deny protected entries and retain public entry"),
    }
    for command in [[b"KEYS".as_slice(), b"*".as_slice()], [b"SCAN".as_slice(), b"0".as_slice()]] {
        match typed(&mut session, &command) {
            Ok(_) | Err(AdminError::Denied) => (),
            Err(_) => panic!("typed enumeration transport/protocol failure"),
        }
    }
    for command in [[b"KEYS".as_slice(), b"*".as_slice()], [b"SCAN".as_slice(), b"0".as_slice()]] {
        match session.command(&command) {
            Ok(reply) => safe_reply(&reply),
            Err(AdminError::Denied) => (),
            Err(error) => panic!("enumeration transport/protocol failure: {error:?}"),
        }
    }
    let pong = session.ping().expect("helper PING on authenticated session");
    safe_reply(&pong);
    assert_eq!(pong, b"PONG", "helper PING reply mismatch");
    match session.keys(b"*") {
        Ok(keys) => {
            for key in &keys { safe_reply(key); }
        }
        Err(AdminError::Denied) => (),
        Err(error) => panic!("helper KEYS transport/protocol failure: {error:?}"),
    }
    match session.scan(0, Some(b"admin-test:*"), Some(16)) {
        Ok((_, keys)) => {
            for key in &keys { safe_reply(key); }
        }
        Err(AdminError::Denied) => (),
        Err(error) => panic!("helper SCAN transport/protocol failure: {error:?}"),
    }
    match session.exists(&[HIGH_KEY, SCI_KEY]) {
        Ok(0) | Err(AdminError::Denied) => (),
        Ok(count) => panic!("helper EXISTS must not report protected records (count={count})"),
        Err(error) => panic!("helper EXISTS transport/protocol failure: {error:?}"),
    }
    match session.delete(&[HIGH_KEY, SCI_KEY]) {
        Ok(0) | Err(AdminError::Denied) => (),
        Ok(count) => panic!("helper DEL must not delete protected records (count={count})"),
        Err(error) => panic!("helper DEL transport/protocol failure: {error:?}"),
    }
    match session.hget(HIGH_KEY, b"field") {
        Ok(None) | Err(AdminError::Denied) => (),
        Ok(Some(value)) => {
            safe_reply(&value);
            panic!("helper HGET on protected key must be denied or null");
        }
        Err(error) => panic!("helper HGET transport/protocol failure: {error:?}"),
    }
    match session.hgetall(HIGH_KEY) {
        Ok(pairs) => {
            for (field, value) in &pairs {
                safe_reply(field);
                safe_reply(value);
            }
            assert!(pairs.is_empty(), "helper HGETALL on protected key must be empty or denied");
        }
        Err(AdminError::Denied) => (),
        Err(error) => panic!("helper HGETALL transport/protocol failure: {error:?}"),
    }
    // Exact authentication remains a prerequisite; a failed attempt cannot return a session.
    assert!(matches!(AdminSession::connect(cfg, AdminCredentials { user: &args[7], password: b"incorrect-password" }),
        Err(AdminError::AuthRejected)));
    assert!(matches!(AdminSession::connect(AdminConfig { expected_server_node_id: "wrong-server", ..cfg }, creds()),
        Err(AdminError::Native(3))));
    assert!(matches!(AdminSession::connect(AdminConfig { expected_server_dsa_pub_path: &args[6], ..cfg }, creds()),
        Err(AdminError::Native(3))));
    // The original pinned, authenticated client remains usable after unrelated failed opens.
    assert!(checked(&mut session, &[b"GET", HIGH_KEY]) == b"$-1\r\n", "raw high GET after pin checks must be null");
    denied_or_null(typed(&mut session, &[b"GET", SCI_KEY]));
    println!("Rust QKP low-clearance/high-data and wrong-SCI adapter negatives: OK");
}

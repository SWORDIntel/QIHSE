#![cfg(feature = "qkp-admin-auth-preview")]
use qihse_rust::admin::{AdminConfig, AdminCredentials, AdminError, AdminSession, AdminValue};

fn config() -> AdminConfig<'static> {
    AdminConfig {
        host: "127.0.0.1", port: 1, client_node_id: "client",
        identity_dir: "keys", trusted_pub_path: "anchor",
        expected_server_node_id: "server", expected_server_dsa_pub_path: "server-key",
        timeout_ms: 1,
    }
}

#[test]
fn typed_execute_api_is_available_only_with_preview_feature() {
    let _: fn(&mut AdminSession, &[&[u8]]) -> Result<AdminValue, AdminError> =
        AdminSession::execute;
    let _: fn(&mut AdminSession, &[u8]) -> Result<Option<Vec<u8>>, AdminError> =
        AdminSession::get;
    let _: fn(&mut AdminSession, &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, AdminError> =
        AdminSession::mget;
    let _: fn(&mut AdminSession) -> Result<Vec<u8>, AdminError> = AdminSession::ping;
    let _: fn(&mut AdminSession, &[u8], &[u8]) -> Result<(), AdminError> = AdminSession::set;
    let _: fn(&mut AdminSession, &[u8], &[u8], u64) -> Result<(), AdminError> =
        AdminSession::set_px;
    let _: fn(&mut AdminSession, &[&[u8]]) -> Result<i64, AdminError> = AdminSession::delete;
    let _: fn(&mut AdminSession, &[&[u8]]) -> Result<i64, AdminError> = AdminSession::exists;
    let _: fn(&mut AdminSession, &[u8]) -> Result<i64, AdminError> = AdminSession::pttl;
    let _: fn(&mut AdminSession, &[u8]) -> Result<i64, AdminError> = AdminSession::ttl;
    let _: fn(&mut AdminSession) -> Result<i64, AdminError> = AdminSession::dbsize;
    let _: fn(&mut AdminSession, &[u8]) -> Result<Vec<Vec<u8>>, AdminError> = AdminSession::keys;
    let _: fn(&mut AdminSession, u64, Option<&[u8]>, Option<usize>) -> Result<(u64, Vec<Vec<u8>>), AdminError> =
        AdminSession::scan;
    let _: fn(&mut AdminSession, &[u8], &[u8], &[u8]) -> Result<i64, AdminError> =
        AdminSession::hset;
    let _: fn(&mut AdminSession, &[u8], &[u8]) -> Result<Option<Vec<u8>>, AdminError> =
        AdminSession::hget;
    let _: fn(&mut AdminSession, &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, AdminError> =
        AdminSession::hgetall;
    let _ = AdminError::InvalidInput;
}

#[test]
fn configuration_and_principal_rejected_before_network() {
    let credentials = || AdminCredentials { user: "low", password: b"secret" };
    let mut cfg = config();
    cfg.port = 0;
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    cfg = config();
    cfg.timeout_ms = i32::MAX as u32 + 1;
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    cfg = config();
    cfg.expected_server_node_id = "wrong\0pin";
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    cfg = config();
    cfg.host = "";
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    cfg = config();
    cfg.client_node_id = "x\0y";
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    let too_long = "x".repeat(65);
    cfg = AdminConfig { client_node_id: &too_long, ..config() };
    assert!(matches!(AdminSession::connect(cfg, credentials()), Err(AdminError::Invalid(_))));
    assert!(matches!(AdminSession::connect(config(), AdminCredentials { user: "", password: b"pw" }), Err(AdminError::Invalid(_))));
    assert!(matches!(AdminSession::connect(config(), AdminCredentials { user: "low", password: b"" }), Err(AdminError::Invalid(_))));
    assert!(matches!(AdminSession::connect(config(), AdminCredentials { user: "lo\0w", password: b"pw" }), Err(AdminError::Invalid(_))));
}

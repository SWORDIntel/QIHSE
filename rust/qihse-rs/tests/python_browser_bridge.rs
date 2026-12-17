#![cfg(feature = "python-port")]
//! Loopback HTTP bridge against an in-process RESP mock (no engine, no keys,
//! no data dir): both operating modes, the WebAuthn-gated action path with
//! real ES256 assertions, CSRF, login rate limiting, fail-closed login, static
//! serving and the HTTP limits. The real engine's clearance/SCI enforcement
//! through this bridge is gated by `qihse_browser_negative` + the C fixture.
#[path = "browser_support/ceremony.rs"]
mod ceremony;
#[path = "browser_support/httpc.rs"]
mod httpc;
#[path = "browser_support/mock_resp.rs"]
mod mock_resp;

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use ceremony::SyntheticAuthenticator;
use httpc::Http;
use mock_resp::{array, bulk, error, int, simple, text, MockNode};
use qihse_rs::python_browser::bridge::{
    Bridge, BridgeConfig, BridgeError, BridgeMode, MAX_THREADS,
};
use qihse_rs::python_browser::fleet::NodeSpec;
use qihse_rs::python_browser::http::KEEP_ALIVE_IDLE;
use qihse_rs::python_browser::webauthn::{b64u, Credential, CredentialStore};

const OPERATOR: (&str, &str) = ("GODMODE_OP", "FixtureOpPass1!");
const ANALYST: (&str, &str) = ("fixture_analyst", "AnalystPass123!");
const TENANT: (&str, &str) = ("fixture_tenant", "TenantPass1234!");
const SENTINELS: [&str; 2] = ["SENTINEL-VALUE-9174", "SENTINEL-VALUE-5309"];

/// The mock data plane: the authenticated principal decides visibility, as
/// the engine does. `GODMODE_OP` sees everything; a system-domain analyst sees
/// `pub:*` only; the tenant principal additionally gets NOPERM on
/// `FEDERATION.*`.
struct World {
    port: u16,
    mutations: Mutex<Vec<String>>,
    auth_failures: Mutex<u32>,
    large_lists: Mutex<bool>,
    slot_reads: Mutex<usize>,
}

fn keys_for(user: &str) -> Vec<(String, String)> {
    let public = [
        ("pub:welcome".to_owned(), "hello analyst".to_owned()),
        ("pub:status".to_owned(), "all systems nominal".to_owned()),
    ];
    let classified = [
        (
            "sec:natsec-brief".to_owned(),
            format!("TOP SECRET payload {}", SENTINELS[0]),
        ),
        (
            "sec:codeword-roster".to_owned(),
            format!("SECRET roster {}", SENTINELS[1]),
        ),
    ];
    match user {
        "GODMODE_OP" => [public, classified].concat(),
        _ => public.to_vec(),
    }
}

fn start_node() -> (MockNode, Arc<World>) {
    let world_slot: Arc<std::sync::OnceLock<Arc<World>>> = Arc::default();
    let slot = world_slot.clone();
    let node = MockNode::start_with(move |port| {
        let handler_world = Arc::new(World {
            port,
            mutations: Mutex::new(Vec::new()),
            auth_failures: Mutex::new(0),
            large_lists: Mutex::new(false),
            slot_reads: Mutex::new(0),
        });
        let _ = slot.set(handler_world.clone());
        Box::new(move |args: &[Vec<u8>], session: &mut Option<String>| {
            let cmd = text(args, 0).to_uppercase();
            let user = || session.clone().unwrap_or_default();
            let is_tenant = || user() == TENANT.0;
            match cmd.as_str() {
                "AUTH" => {
                    let (name, password) = (text(args, 1), text(args, 2));
                    if [
                        (OPERATOR.0, OPERATOR.1),
                        (ANALYST.0, ANALYST.1),
                        (TENANT.0, TENANT.1),
                    ]
                    .contains(&(name.as_str(), password.as_str()))
                    {
                        *session = Some(name);
                        Some(simple("OK"))
                    } else {
                        *handler_world.auth_failures.lock().unwrap() += 1;
                        Some(error(
                            "WRONGPASS",
                            "invalid username-password pair or user is disabled.",
                        ))
                    }
                }
                "PING" => Some(simple("PONG")),
                "ROLE" => Some(simple("master")),
                "DBSIZE" => Some(int(keys_for(&user()).len() as i64)),
                "INFO" => Some(bulk(
                    "# Server\r\nredis_version:7.0.0\r\nconnected_clients:1\r\n",
                )),
                "SCAN" => {
                    // Scripted RESP adapter, not an engine authorization test.
                    let pattern = text(args, 3);
                    let keys: Vec<String> =
                        if *handler_world.large_lists.lock().unwrap() && pattern == "fedlease:*" {
                            (0..30).map(|n| format!("fedlease:{n:032x}")).collect()
                        } else {
                            keys_for(&user()).into_iter().map(|(k, _)| k).collect()
                        };
                    let items: Vec<_> = keys
                        .into_iter()
                        .filter(|key| {
                            pattern == "*"
                                || pattern
                                    .strip_suffix('*')
                                    .is_some_and(|prefix| key.starts_with(prefix))
                                || key == &pattern
                        })
                        .map(|key| bulk(&key))
                        .collect();
                    Some(array(&[bulk("0"), array(&items)]))
                }
                "TYPE" => {
                    let key = text(args, 1);
                    let visible = keys_for(&user()).iter().any(|(k, _)| *k == key);
                    Some(simple(if visible { "string" } else { "none" }))
                }
                "TTL" => Some(int(-1)),
                "STRLEN" => {
                    let key = text(args, 1);
                    Some(int(keys_for(&user())
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.len())
                        .unwrap_or(0) as i64))
                }
                "GET" => {
                    let key = text(args, 1);
                    if key == "citadel/thermal/nodes/t420/observed" {
                        // A high-classification row: engine GET returns the same nil
                        // for low clearance and absence, never protected bytes.
                        return Some(if user() == OPERATOR.0 {
                            bulk(SENTINELS[0])
                        } else {
                            "$-1\r\n".into()
                        });
                    }
                    if key == "citadel/thermal/nodes/t320/observed" {
                        return Some(if user() == OPERATOR.0 {
                            bulk(SENTINELS[1])
                        } else {
                            "$-1\r\n".into()
                        });
                    }
                    if key == "citadel/thermal/nodes/730xd/observed" {
                        if is_tenant() {
                            return Some(error("NOPERM", "outside tenant namespace"));
                        }
                        return Some(bulk(json!({"node":"730xd", "ts":qihse_rs::python_browser::unix_now() as i64,
                        "tier":"T2", "cpu_temps":[60], "cpu_max":60, "cpu_avg":60,
                        "inlet_temp":25, "exhaust_temp":null, "fan_rpms":{"Fan1":1200},
                        "fan_avg":1200, "thermal_headroom_milli":600,
                        "profile":"balanced"}).to_string()));
                    }
                    Some("$-1\r\n".into())
                }
                "GETRANGE" => {
                    let key = text(args, 1);
                    let end: usize = text(args, 3).parse().unwrap_or(0);
                    let value = keys_for(&user())
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    Some(bulk(value.chars().take(end + 1).collect::<String>()))
                }
                "CLUSTER" => match text(args, 1).to_uppercase().as_str() {
                    "MYID" => Some(bulk("id0")),
                    "SLOTS" => {
                        *handler_world.slot_reads.lock().unwrap() += 1;
                        Some(array(&[array(&[
                            int(0),
                            int(16383),
                            array(&[
                                bulk("127.0.0.1"),
                                int(i64::from(handler_world.port)),
                                bulk("id0"),
                            ]),
                        ])]))
                    }
                    "NODES" => Some(bulk(format!(
                        "id0 127.0.0.1:{} myself,master - 0 0 1 connected 0-16383\n",
                        handler_world.port
                    ))),
                    "INFO" => Some(bulk("cluster_state:ok\r\ncluster_slots_assigned:16384\r\n")),
                    _ => Some(error("ERR", "unknown CLUSTER subcommand")),
                },
                "INTROSPECTION" => {
                    if is_tenant() {
                        return Some(error("NOPERM", "INTROSPECTION is system-domain"));
                    }
                    match text(args, 1).to_uppercase().as_str() {
                        "RECORD.META" => {
                            let key = text(args, 2);
                            let visible = keys_for(&user()).iter().any(|(k, _)| *k == key);
                            let items: Vec<String> = if visible {
                                (0..4).map(|_| int(0)).collect()
                            } else {
                                vec![String::from("$-1\r\n")]
                            };
                            Some(array(&items))
                        }
                        "QKP" => {
                            let counters: Vec<String> = (0..10).map(int).collect();
                            Some(array(&counters))
                        }
                        "CRL" => Some(array(&[int(0), int(0), int(0)])),
                        "BUS" => {
                            let counters: Vec<String> = (0..12).map(int).collect();
                            Some(array(&counters))
                        }
                        other => Some(error("ERR", format!("unknown INTROSPECTION {other}"))),
                    }
                }
                "FEDERATION" => {
                    let sub = text(args, 1).to_uppercase();
                    if is_tenant() && sub != "STATE" {
                        return Some(error("NOPERM", "system domain required"));
                    }
                    match sub.as_str() {
                        "STATUS" => Some(bulk(r#"{"federation_state":"CONNECTED","nodes":1}"#)),
                        "NS.LIST" => Some(array(&[bulk("ns1")])),
                        "CONFLICT.LIST" => Some(array(&[])),
                        "REJOIN.STATUS" => Some(bulk("idle")),
                        "REJOIN.STEPS" if user() == ANALYST.0 => {
                            Some(error("NOPERM", "steps unavailable"))
                        }
                        "REJOIN.STEPS" => Some(array(&[])),
                        "GROUP.LIST" if *handler_world.large_lists.lock().unwrap() => Some(array(
                            &(0..51)
                                .map(|n| bulk(format!("grp:{n}")))
                                .collect::<Vec<_>>(),
                        )),
                        "GROUP.LIST" => Some(array(&[bulk("grp:a")])),
                        "GROUP.SHOW" if text(args, 2) == "grp:0" => {
                            Some(error("NOPERM", "group unavailable"))
                        }
                        "GROUP.SHOW" => Some(bulk("members: n0")),
                        "EPOCH.CURRENT" => Some(int(7)),
                        "GOSSIP.STATUS" => Some(bulk("gossip: quiet")),
                        "EVENT.LENGTH" => Some(int(2)),
                        "EVENT.REPLAY" => Some(array(&[bulk(r#"{"type":"QHBO_PUT","slot":3}"#)])),
                        "LEASE.READ" => Some(bulk("holder: n0")),
                        "NODE.LIST" if *handler_world.large_lists.lock().unwrap() => Some(array(
                            &(0..101)
                                .map(|n| array(&[bulk(format!("{n:032x}"))]))
                                .collect::<Vec<_>>(),
                        )),
                        "NODE.LIST" => Some(array(&[array(&[
                            bulk("ab".repeat(16)),
                            bulk("approved"),
                            bulk("pqc"),
                        ])])),
                        "NODE.SHOW" if text(args, 2) == "00000000000000000000000000000000" => {
                            Some(error("NOPERM", "node unavailable"))
                        }
                        "NODE.SHOW" => Some(bulk("trust: approved")),
                        "STATE" => {
                            handler_world.mutations.lock().unwrap().push(text(args, 2));
                            Some(simple("OK"))
                        }
                        "METRICS" => Some(bulk("# federation\r\n")),
                        _ => Some(error("ERR", "unknown FEDERATION subcommand")),
                    }
                }
                "GROUP.LIST" if *handler_world.large_lists.lock().unwrap() => Some(array(
                    &(0..51)
                        .map(|n| bulk(format!("grp:{n}")))
                        .collect::<Vec<_>>(),
                )),
                "GROUP.LIST" => Some(array(&[bulk("grp:a")])),
                "GROUP.STATUS" if text(args, 1) == "grp:0" => {
                    Some(error("NOPERM", "group unavailable"))
                }
                "GROUP.STATUS" => Some(bulk("state: stable")),
                "FABRIC.CAPS" => Some(array(&[bulk("fabric:cpu")])),
                "TASK.STATS" | "TASK.QUEUE" | "TASK.WORKERS" => Some(bulk("tasks: none")),
                "SCHEDULE.LIST" => Some(array(&[])),
                "PUBSUB" => Some(array(&[])),
                "REPL.STATUS" => Some(bulk("repl: idle")),
                "METRICS.RENDER" => Some(bulk("# metrics\r\n")),
                "BGSAVE" => {
                    handler_world
                        .mutations
                        .lock()
                        .unwrap()
                        .push("BGSAVE".into());
                    Some(simple("Background saving started"))
                }
                _ => Some(error("ERR", format!("unknown command {cmd}"))),
            }
        })
    });
    let world = world_slot.get().expect("world installed").clone();
    (node, world)
}

struct Harness {
    port: u16,
    _node: MockNode,
    world: Arc<World>,
    scratch: PathBuf,
    creds: PathBuf,
}

fn harness(
    mode: BridgeMode,
    require_webauthn: bool,
    allow_password_only: bool,
    dist: bool,
) -> Harness {
    let (node, world) = start_node();
    let scratch = std::env::temp_dir().join(format!(
        "qihse-browser-bridge-{}-{}",
        std::process::id(),
        node.port
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let dist_dir = scratch.join("dist");
    if dist {
        std::fs::create_dir_all(dist_dir.join("assets")).unwrap();
        std::fs::write(
            dist_dir.join("index.html"),
            "<!doctype html><title>qihse</title>",
        )
        .unwrap();
        std::fs::write(dist_dir.join("assets/app.js"), "console.log('app')").unwrap();
    }
    let creds = scratch.join("creds.json");
    let port = start_bridge(
        &node,
        mode,
        require_webauthn,
        allow_password_only,
        &creds,
        &dist_dir,
        None,
    );
    Harness {
        port,
        _node: node,
        world,
        scratch,
        creds,
    }
}

fn start_bridge(
    node: &MockNode,
    mode: BridgeMode,
    require_webauthn: bool,
    allow_password_only: bool,
    creds: &std::path::Path,
    dist: &std::path::Path,
    extra: Option<&std::path::Path>,
) -> u16 {
    let bridge = Bridge::bind(BridgeConfig {
        seeds: vec![NodeSpec::parse(&node.addr()).unwrap()],
        thermal_nodes: vec![],
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn,
        allow_password_only,
        credentials_path: creds.to_path_buf(),
        mode,
        operator_password: Some(OPERATOR.1.into()),
        extra_actions: extra.map(std::path::Path::to_path_buf),
        dashboard_dist: dist.to_path_buf(),
        rp_id: "localhost".into(),
        timeout_ms: 2_000,
        qkp: None,
    })
    .unwrap_or_else(|error| panic!("bridge bind: {error}"));
    let port = bridge.local_addr().port();
    thread::spawn(move || bridge.serve());
    port
}

fn names(body: &Value) -> HashSet<String> {
    body["keys"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .map(|k| k["key"].as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn login(http: &mut Http, who: (&str, &str)) -> httpc::Reply {
    let reply = http.post(
        "/api/login/password",
        json!({"username": who.0, "password": who.1}),
    );
    http.adopt(&reply);
    reply
}

/// Enroll the first operator credential through the HTTP surface.
fn enroll_operator(http: &Http, port: u16) -> (SyntheticAuthenticator, Vec<u8>) {
    let auth = SyntheticAuthenticator::new(port);
    let cred_id = b"\x01 synthetic-yubikey \x02".to_vec();
    let begin = http.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    assert_eq!(begin.status, 200, "{:?}", begin.body);
    assert_eq!(begin.body["publicKey"]["rp"]["name"], "QIHSE Browser");
    assert_eq!(
        begin.body["publicKey"]["user"]["id"],
        b64u(OPERATOR.0.as_bytes())
    );
    assert_eq!(
        begin.body["publicKey"]["pubKeyCredParams"],
        json!([{"type": "public-key", "alg": -7}])
    );
    assert_eq!(begin.body["purpose"], "enroll");
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let credential = auth.attestation(&challenge, &cred_id, 1, None, None);
    let complete = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "enroll", "credential": credential}),
    );
    assert_eq!(complete.status, 200, "{:?}", complete.body);
    assert_eq!(complete.body["credential_id"], b64u(&cred_id));
    (auth, cred_id)
}

fn touch(
    http: &Http,
    auth: &SyntheticAuthenticator,
    cred_id: &[u8],
    action: &str,
    args: Value,
    count: u32,
) -> (String, httpc::Reply) {
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": action, "args": args}),
    );
    assert_eq!(begin.status, 200, "{:?}", begin.body);
    let canonical = begin.body["bound_command"].as_str().unwrap().to_owned();
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = auth.assertion(&challenge, cred_id, count, None, None, false);
    let complete = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "action", "command": canonical, "credential": assertion}),
    );
    (canonical, complete)
}

#[test]
fn cluster_owners_use_the_same_slots_reply_as_topology() {
    let h = harness(BridgeMode::Operator, true, false, false);
    let http = Http::new(h.port);
    let before = *h.world.slot_reads.lock().unwrap();
    let response = http.get("/api/cluster");
    assert_eq!(response.status, 200);
    assert_eq!(response.body["topology"]["slots"][0]["count"], 16384);
    assert_eq!(
        response.body["owners"][format!("127.0.0.1:{}", h._node.port).as_str()],
        16384
    );
    assert_eq!(*h.world.slot_reads.lock().unwrap() - before, 1);
}

#[test]
fn legacy_group_and_trust_lists_report_bounds_and_item_refusals() {
    let h = harness(BridgeMode::Operator, true, false, false);
    *h.world.large_lists.lock().unwrap() = true;
    let http = Http::new(h.port);
    for (path, field, bound) in [
        ("/api/federation/trust", "nodes", 100),
        ("/api/federation/groups", "groups", 50),
        ("/api/cluster/groups", "groups", 50),
    ] {
        let reply = http.get(path);
        assert_eq!(reply.status, 200, "{path}: {:?}", reply.body);
        assert_eq!(reply.body["truncated"], true, "{path}");
        let entries = reply.body[field].as_array().unwrap();
        assert_eq!(entries.len(), bound, "{path}");
        assert_eq!(
            entries[0][if field == "nodes" {
                "show_error"
            } else if path.starts_with("/api/cluster") {
                "status_error"
            } else {
                "show_error"
            }]["error_class"],
            "NOPERM",
            "{path}"
        );
        assert!(
            entries[1][if field == "nodes" {
                "show"
            } else if path.starts_with("/api/cluster") {
                "status"
            } else {
                "show"
            }]
            .is_string(),
            "{path}"
        );
    }
    let leases = http.get("/api/federation/leases");
    assert_eq!(leases.status, 200);
    assert_eq!(leases.body["node_errors"], json!([]));
    assert_eq!(leases.body["truncated"], false);
}

#[test]
fn lease_list_marks_global_bound_even_when_each_seed_is_below_its_limit() {
    let (node_a, world_a) = start_node();
    let (node_b, world_b) = start_node();
    *world_a.large_lists.lock().unwrap() = true;
    *world_b.large_lists.lock().unwrap() = true;
    let scratch = std::env::temp_dir().join(format!(
        "qihse-browser-lease-{}-{}",
        std::process::id(),
        node_a.port
    ));
    std::fs::create_dir_all(&scratch).unwrap();
    let bridge = Bridge::bind(BridgeConfig {
        seeds: [&node_a, &node_b]
            .map(|node| NodeSpec::parse(&node.addr()).unwrap())
            .to_vec(),
        thermal_nodes: vec![],
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn: true,
        allow_password_only: false,
        credentials_path: scratch.join("credentials.json"),
        mode: BridgeMode::Operator,
        operator_password: Some(OPERATOR.1.into()),
        extra_actions: None,
        dashboard_dist: scratch.join("dist"),
        rp_id: "localhost".into(),
        timeout_ms: 2_000,
        qkp: None,
    })
    .unwrap();
    let port = bridge.local_addr().port();
    thread::spawn(move || bridge.serve());
    let reply = Http::new(port).get("/api/federation/leases");
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["leases"].as_array().unwrap().len(), 50);
    assert_eq!(reply.body["truncated"], true);
    assert_eq!(reply.body["node_errors"], json!([]));
    std::fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn thermal_reads_only_the_login_principal_with_explicit_partial_coverage() {
    let (first, _) = start_node();
    let (second, _) = start_node();
    let scratch = std::env::temp_dir().join(format!(
        "qihse-thermal-{}-{}",
        std::process::id(),
        first.port
    ));
    std::fs::create_dir_all(&scratch).unwrap();
    let config = BridgeConfig {
        seeds: vec![
            NodeSpec::parse(&first.addr()).unwrap(),
            NodeSpec::parse(&second.addr()).unwrap(),
            NodeSpec::parse("127.0.0.1:1").unwrap(),
        ],
        thermal_nodes: vec![("t420".into(), 0), ("730xd".into(), 1), ("t320".into(), 2)],
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn: true,
        allow_password_only: true,
        credentials_path: scratch.join("credentials.json"),
        mode: BridgeMode::Login,
        operator_password: None,
        extra_actions: None,
        dashboard_dist: scratch.join("dist"),
        rp_id: "localhost".into(),
        timeout_ms: 200,
        qkp: None,
    };
    let bridge = Bridge::bind(config.clone()).unwrap();
    let port = bridge.local_addr().port();
    thread::spawn(move || bridge.serve());
    let mut analyst = Http::new(port);
    assert_eq!(analyst.get("/api/thermal").status, 401);
    login(&mut analyst, ANALYST);
    for path in ["/api/thermal", "/api/fleet/thermal"] {
        let result = analyst.get(path);
        assert_eq!(result.status, 200);
        assert_eq!(result.body["t420"]["status"], "MISSING_OR_DENIED");
        assert_eq!(result.body["730xd"]["status"], "OK");
        assert_eq!(result.body["730xd"]["cpu_max"], 60);
        assert_eq!(result.body["t320"]["status"], "UNREACHABLE");
        assert!(!result.body.to_string().contains(SENTINELS[0]));
        assert!(!result.body.to_string().contains(SENTINELS[1]));
    }
    let mut tenant = Http::new(port);
    login(&mut tenant, TENANT);
    let denied = tenant.get("/api/thermal");
    assert_eq!(denied.body["730xd"]["status"], "DENIED");
    assert_eq!(denied.body["730xd"]["error_class"], "NOPERM");
    assert!(denied.body["730xd"].get("cpu_max").is_none());
    assert_eq!(analyst.get("/api/thermal?node=t420").status, 400);
    let invalid = BridgeConfig {
        thermal_nodes: vec![("t420".into(), 4)],
        ..config
    };
    assert!(matches!(Bridge::bind(invalid), Err(BridgeError::Config(_))));
    std::fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn legacy_keys_reject_invalid_nodes_before_scanning() {
    let h = harness(BridgeMode::Operator, true, false, false);
    let http = Http::new(h.port);
    let before = h._node.commands();
    for node in ["bogus", "1", "18446744073709551616", "+0"] {
        let reply = http.get(&format!("/api/keys?node={node}"));
        assert_eq!(reply.status, 400, "node={node}: {}", reply.body);
        assert_eq!(reply.body["error_class"], "BAD_ARG");
        assert_eq!(
            h._node.commands(),
            before,
            "invalid node {node} triggered a read"
        );
    }
    let scoped = http.get("/api/keys?node=0&pattern=pub:*");
    assert_eq!(scoped.status, 200, "{}", scoped.body);
    assert!(names(&scoped.body).contains("pub:welcome"));
    assert_eq!(scoped.body["keys"][0]["node"], 0);
    let empty = http.get("/api/keys?node=&pattern=");
    assert_eq!(empty.status, 200, "{}", empty.body);
    assert!(names(&empty.body).contains("pub:welcome"));
    let scans: Vec<_> = h
        ._node
        .commands()
        .into_iter()
        .filter(|cmd| cmd[0] == "SCAN")
        .collect();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[1][3], "*");
}

#[test]
fn operator_context_reads_as_the_operator_and_gates_mutations_on_a_touch() {
    let h = harness(BridgeMode::Operator, true, false, false);
    let http = Http::new(h.port);

    let who = http.get("/api/whoami");
    assert_eq!(
        (
            who.status,
            who.body["mode"].clone(),
            who.body["username"].clone()
        ),
        (200, json!("operator-context"), json!(OPERATOR.0))
    );
    assert_eq!(who.body["csrf"], "");
    assert_eq!(who.body["factor"], 0);
    assert_eq!(who.body["system_principal"], true);
    assert_eq!(who.body["enrolled"], false);

    let overview = http.get("/api/overview");
    assert_eq!(overview.status, 200);
    let node = &overview.body["nodes"][0];
    assert_eq!(node["up"], true);
    assert_eq!(node["addr"], format!("127.0.0.1:{}", h.world.port));
    assert_eq!(node["slots"], 16384);
    assert_eq!(overview.body["topology"]["slots"][0]["owner_id"], "id0");
    assert_eq!(overview.body["cluster"]["cluster_state"], "ok");

    let cluster = http.get("/api/cluster");
    assert_eq!(
        cluster.body["owners"][format!("127.0.0.1:{}", h.world.port)],
        16384
    );
    assert_eq!(cluster.body["topology"]["nodes_text"][0]["myself"], true);

    let keys = http.get("/api/keys?pattern=*");
    let visible = names(&keys.body);
    assert!(
        visible.contains("sec:natsec-brief") && visible.contains("pub:welcome"),
        "operator-context reads run AS the operator: {visible:?}"
    );

    let detail = http.get("/api/key?name=sec:natsec-brief");
    assert_eq!(detail.status, 200);
    assert!(detail.body["preview"]
        .as_str()
        .unwrap()
        .contains(SENTINELS[0]));
    assert_eq!(detail.body["meta"]["exists"], true);
    assert_eq!(detail.body["record_meta"], json!([0, 0, 0, 0]));
    // A DNS-rebound Host must not turn loopback operator-context into a web origin.
    let mut rebound = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    write!(rebound, "GET /api/key?name=sec:natsec-brief HTTP/1.1\r\nHost: attacker.example:{}\r\nConnection: close\r\n\r\n", h.port).unwrap();
    let mut raw = String::new();
    rebound.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "{raw}");
    assert!(!raw.contains(SENTINELS[0]));
    let mut rebound = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    let body = r#"{"purpose":"enroll"}"#;
    write!(rebound, "POST /api/webauthn/begin HTTP/1.1\r\nHost: attacker.example:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", h.port, body.len()).unwrap();
    raw.clear();
    rebound.read_to_string(&mut raw).unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "{raw}");
    // Raw hex of the first 256 bytes makes binary records inspectable.
    let value = format!("TOP SECRET payload {}", SENTINELS[0]);
    let hex: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        (detail.body["hex"].clone(), detail.body["hex_len"].clone()),
        (json!(hex), json!(value.len()))
    );

    for (path, pointer) in [
        ("/api/federation/status", "/status/federation_state"),
        ("/api/federation/trust", "/nodes/0/uuid"),
        ("/api/federation/namespaces", "/namespaces/0"),
        ("/api/federation/conflicts", "/conflicts"),
        ("/api/federation/rejoin", "/steps"),
        ("/api/federation/repl", "/repl"),
        ("/api/federation/gossip?node=ab&boot=cd", "/gossip"),
        ("/api/federation/epoch", "/current"),
        ("/api/federation/groups", "/groups/0/show"),
        ("/api/cluster/groups", "/groups/0/status"),
        ("/api/fabric", "/caps/0"),
        ("/api/tasks", "/workers"),
        ("/api/pubsub", "/channels"),
        ("/api/journal", "/entries/0"),
        ("/api/records/census", "/families/0/prefix"),
        ("/api/introspection/qkp", "/values"),
        ("/api/introspection/bus", "/values"),
        ("/api/introspection/crl", "/values"),
        ("/api/metrics", "/federation"),
        ("/api/actions", "/actions/0/name"),
        ("/api/log", "/log"),
    ] {
        let reply = http.get(path);
        assert_eq!(reply.status, 200, "{path}: {:?}", reply.body);
        assert!(
            reply.body.pointer(pointer).is_some(),
            "{path} lacks {pointer}: {:?}",
            reply.body
        );
    }
    assert_eq!(
        http.get("/api/federation/status")
            .body
            .pointer("/status/federation_state"),
        Some(&json!("CONNECTED"))
    );
    let rejoin = http.get("/api/federation/rejoin");
    assert_eq!(rejoin.body, json!({ "status": "idle", "steps": [] }));
    assert_eq!(http.get("/api/federation/epoch").body["current"], 7);
    // Journal entries are rendered verbatim (the engine emits JSON-text
    // strings; the QHBO/QHBD marker only applies to object entries, as in the
    // Python bridge).
    assert_eq!(
        http.get("/api/journal").body["entries"][0],
        json!(r#"{"type":"QHBO_PUT","slot":3}"#)
    );
    assert_eq!(
        http.get("/api/federation/gossip?node=zz&boot=cd").status,
        400
    );
    assert_eq!(
        http.get("/api/federation/gossip?node=zz&boot=cd").body["error_class"],
        "BAD_ARG"
    );
    assert_eq!(
        http.get(&format!("/api/keys?pattern={}", "%2A".repeat(257)))
            .status,
        400
    );
    assert_eq!(http.get("/api/key").status, 400);
    assert_eq!(http.get("/api/thermal").body["error_class"], "NOPERM");
    assert_eq!(http.get("/api/logout").body["error_class"], "BAD_METHOD");
    assert_eq!(http.get("/api/nope").body["error_class"], "NOT_FOUND");
    let root = http.get("/");
    assert_eq!(
        (root.status, root.body["app"].clone()),
        (200, json!("qihse-browser"))
    );

    // Password login surface is disabled in operator mode.
    let reply = http.post(
        "/api/login/password",
        json!({"username": OPERATOR.0, "password": OPERATOR.1}),
    );
    assert_eq!(
        (reply.status, reply.body["error_class"].clone()),
        (403, json!("LOGIN_DISABLED"))
    );
    // No touch → no dispatch, and never a command proxy.
    let reply = http.post("/api/action", json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": "forged"}));
    assert_eq!(
        (reply.status, reply.body["error_class"].clone()),
        (403, json!("NO_DISPATCH_TOKEN"))
    );
    assert_eq!(
        http.post("/api/exec", json!({"args": ["GET", "sec:natsec-brief"]}))
            .body["error_class"],
        "NOPERM"
    );
    assert_eq!(
        http.post("/api/keys/delete", json!({"key": "pub:welcome"}))
            .body["error_class"],
        "NOPERM"
    );
    assert!(h.world.mutations.lock().unwrap().is_empty());

    // Enroll the first key, then a command-bound touch dispatches exactly the
    // confirmed command.
    let (auth, cred_id) = enroll_operator(&http, h.port);
    let mode = std::fs::metadata(&h.creds).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        CredentialStore::load(&h.creds).unwrap().usernames(),
        ["GODMODE_OP"]
    );
    assert_eq!(http.get("/api/whoami").body["enrolled"], true);
    let again = http.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    assert_eq!(again.body["error_class"], "ALREADY_ENROLLED");
    assert_eq!(
        http.post("/api/webauthn/begin", json!({"purpose": "login"}))
            .body["error_class"],
        "BAD_ARG"
    );

    let (canonical, complete) = touch(&http, &auth, &cred_id, "bgsave", json!({}), 2);
    assert_eq!(canonical, "BGSAVE");
    assert_eq!(complete.status, 200, "{:?}", complete.body);
    let token = complete.body["dispatch_token"].as_str().unwrap().to_owned();
    let dispatched = http.post(
        "/api/action",
        json!({"action": "bgsave", "args": {}, "dispatch_token": token}),
    );
    assert_eq!(dispatched.status, 200, "{:?}", dispatched.body);
    assert_eq!(dispatched.body["ok"], true);
    assert_eq!(dispatched.body["reply"], "Background saving started");
    assert_eq!(dispatched.body["command"], "BGSAVE");
    assert_eq!(*h.world.mutations.lock().unwrap(), ["BGSAVE"]);
    // The token is single-use.
    let replay = http.post(
        "/api/action",
        json!({"action": "bgsave", "args": {}, "dispatch_token": token}),
    );
    assert_eq!(replay.body["error_class"], "NO_DISPATCH_TOKEN");

    // A touch for one command cannot dispatch another (swapped binding).
    let (_, complete) = touch(
        &http,
        &auth,
        &cred_id,
        "fed_state",
        json!({"state": "MAINTENANCE"}),
        3,
    );
    let token = complete.body["dispatch_token"].as_str().unwrap().to_owned();
    let swapped = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "CONNECTED"}, "dispatch_token": token}),
    );
    assert_eq!(swapped.body["error_class"], "COMMAND_MISMATCH");
    assert!(h
        .world
        .mutations
        .lock()
        .unwrap()
        .iter()
        .all(|command| command != "CONNECTED"));
    let corrected = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": token}),
    );
    assert_eq!(corrected.body["ok"], true, "{:?}", corrected.body);
    assert_eq!(http.post("/api/action", json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": token})).body["error_class"], "NO_DISPATCH_TOKEN");
    // Unseeded targets are refused before any ceremony is issued.
    let bad = http.post("/api/webauthn/begin", json!({"purpose": "action", "action": "moveslots", "args": {"first": 0, "last": 5, "target": "evil.example:7000"}}));
    assert_eq!(
        (bad.status, bad.body["error_class"].clone()),
        (400, json!("BAD_ARG"))
    );
    // Tampered assertions never mint a token.
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let tampered = auth.assertion(&challenge, &cred_id, 4, None, None, true);
    let refused = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "action", "command": "BGSAVE", "credential": tampered}),
    );
    assert_eq!(
        (refused.status, refused.body["error_class"].clone()),
        (403, json!("BAD_SIGNATURE"))
    );
    // A replayed sign count is a cloned authenticator.
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let replayed = auth.assertion(&challenge, &cred_id, 3, None, None, false);
    let refused = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "action", "command": "BGSAVE", "credential": replayed}),
    );
    assert_eq!(refused.body["error_class"], "CLONE_SUSPECTED");
    // The challenge the browser cannot echo is bound to the LAST one issued:
    // an assertion that omits `_challenge` is bound to the newest challenge,
    // so one signed for a superseded challenge is refused. (A client that
    // echoes `_challenge` explicitly is held to that exact single-use value.)
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    let stale = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    let mut stale_assertion = auth.assertion(&stale, &cred_id, 5, None, None, false);
    stale_assertion
        .as_object_mut()
        .unwrap()
        .remove("_challenge");
    let refused = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "action", "command": "BGSAVE", "credential": stale_assertion}),
    );
    assert_eq!(refused.body["error_class"], "BAD_CHALLENGE");
    // An echoed challenge is consumed exactly once.
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = auth.assertion(&challenge, &cred_id, 5, None, None, false);
    let body = json!({"purpose": "action", "command": "BGSAVE", "credential": assertion});
    assert_eq!(
        http.post("/api/webauthn/complete", body.clone()).status,
        200
    );
    assert_eq!(
        http.post("/api/webauthn/complete", body).body["error_class"],
        "BAD_CHALLENGE"
    );
    for malformed in [
        json!(null),
        json!([]),
        json!({"ignored": []}),
        json!({"ignored": null}),
    ] {
        let refused = http.post(
            "/api/webauthn/begin",
            json!({"purpose": "action", "action": "bgsave", "args": malformed}),
        );
        assert_eq!(
            (refused.status, refused.body["error_class"].clone()),
            (400, json!("BAD_ARG"))
        );
    }
    let (canonical, complete) = touch(
        &http,
        &auth,
        &cred_id,
        "fed_state",
        json!({"state": "mAiNtEnAnCe"}),
        6,
    );
    assert_eq!(canonical, "FEDERATION STATE MAINTENANCE");
    let token = complete.body["dispatch_token"].as_str().unwrap();
    let dispatched = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "mAiNtEnAnCe"}, "dispatch_token": token}),
    );
    assert_eq!(dispatched.body["ok"], true, "{:?}", dispatched.body);
    assert_eq!(
        *h.world.mutations.lock().unwrap(),
        ["BGSAVE", "MAINTENANCE", "MAINTENANCE"]
    );
    let _ = std::fs::remove_dir_all(&h.scratch);
}

#[test]
fn login_mode_is_fail_closed_csrf_protected_rate_limited_and_two_factored() {
    // Mandatory WebAuthn: a login with no enrolled credential fails closed.
    let h = harness(BridgeMode::Login, true, false, false);
    let mut http = Http::new(h.port);
    let reply = login(&mut http, OPERATOR);
    assert_eq!(
        (reply.status, reply.body["error_class"].clone()),
        (403, json!("NO_CREDENTIAL"))
    );
    assert!(http.cookie.is_none(), "no session cookie on refusal");
    let _ = std::fs::remove_dir_all(&h.scratch);

    // Break-glass mode: single-factor logins for users without a credential.
    let h = harness(BridgeMode::Login, true, true, false);
    let mut http = Http::new(h.port);
    for path in [
        "/api/overview",
        "/api/keys?pattern=*",
        "/api/journal",
        "/api/thermal",
        "/api/fleet/thermal",
    ] {
        assert_eq!(http.get(path).status, 401, "unauthenticated {path}");
    }
    assert_eq!(http.post("/api/logout", json!({})).status, 401);
    let reply = login(&mut http, ANALYST);
    assert_eq!(
        (
            reply.status,
            reply.body["factor"].clone(),
            reply.body["status"].clone()
        ),
        (200, json!(1), json!("ok"))
    );
    assert!(reply
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("set-cookie")
            && v.starts_with("qihse_browse=")
            && v.contains("HttpOnly")
            && v.contains("SameSite=Strict")));
    let who = http.get("/api/whoami");
    assert_eq!(
        (
            who.body["mode"].clone(),
            who.body["username"].clone(),
            who.body["factor"].clone()
        ),
        (json!("login"), json!(ANALYST.0), json!(1))
    );
    let mut ambiguous = Http::new(h.port);
    ambiguous.cookie = Some(format!(
        "{}; qihse_browse=attacker",
        http.cookie.as_deref().unwrap()
    ));
    assert_eq!(
        ambiguous.get("/api/whoami").status,
        401,
        "duplicate SID cookies cannot select the first authenticated session"
    );
    ambiguous.cookie = Some(format!("{}; qihse_browse", http.cookie.as_deref().unwrap()));
    assert_eq!(ambiguous.get("/api/whoami").status, 401);
    ambiguous.cookie = Some(format!("other=ok; {}", http.cookie.as_deref().unwrap()));
    assert_eq!(ambiguous.get("/api/whoami").status, 200);
    // No operator-credential fallback or fabricated OFFLINE records for a
    // low-clearance session while the engine lacks a thermal coverage contract.
    for path in ["/api/thermal", "/api/fleet/thermal"] {
        let response = http.get(path);
        assert_eq!(response.status, 503);
        assert_eq!(response.body["t420"]["status"], "UNCONFIGURED");
        assert!(!response.body.to_string().contains(SENTINELS[0]));
    }
    let rejoin = http.get("/api/federation/rejoin");
    assert_eq!(
        rejoin.body,
        json!({"status": "idle", "steps_error": {"error_class": "NOPERM", "message": "steps unavailable"}})
    );
    let visible = names(&http.get("/api/keys?pattern=*").body);
    assert!(
        visible.contains("pub:welcome") && !visible.contains("sec:natsec-brief"),
        "analyst sees only public keys: {visible:?}"
    );
    let detail = http.get("/api/key?name=sec:natsec-brief");
    assert_eq!(detail.status, 200);
    assert!(detail.body["exists"] == false || detail.body["exists"].is_null());
    assert!(!detail.body.to_string().contains(SENTINELS[0]));
    // Single-factor sessions cannot reach guarded actions, and there is no
    // command proxy at all.
    let reply = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": "x"}),
    );
    assert_eq!(reply.body["error_class"], "TWO_FACTOR_REQUIRED");
    assert_eq!(
        http.post("/api/exec", json!({"args": ["GET", "sec:natsec-brief"]}))
            .body["error_class"],
        "NOPERM"
    );
    assert_eq!(
        http.post(
            "/api/webauthn/begin",
            json!({"purpose": "action", "action": "bgsave", "args": {}})
        )
        .body["error_class"],
        "TWO_FACTOR_REQUIRED"
    );
    assert_eq!(
        http.post("/api/webauthn/begin", json!({"purpose": "enroll"}))
            .body["error_class"],
        "TWO_FACTOR_REQUIRED"
    );
    // CSRF: POST without the header.
    let reply = http.post_no_csrf("/api/logout", json!({}));
    assert_eq!(
        (reply.status, reply.body["error_class"].clone()),
        (403, json!("CSRF"))
    );
    assert_eq!(http.post("/api/logout", json!({})).body["ok"], true);
    assert_eq!(
        http.get("/api/overview").status,
        401,
        "logout tears the session down"
    );
    // Tenant principal: FEDERATION.* renders NOPERM, never fabricated emptiness.
    let mut tenant = Http::new(h.port);
    login(&mut tenant, TENANT);
    for path in [
        "/api/federation/status",
        "/api/federation/trust",
        "/api/federation/namespaces",
        "/api/federation/conflicts",
        "/api/federation/rejoin",
        "/api/federation/gossip?node=ab&boot=cd",
        "/api/federation/epoch",
        "/api/federation/groups",
        "/api/journal",
        "/api/introspection/qkp",
    ] {
        let reply = tenant.get(path);
        assert_eq!(reply.status, 200, "{path}");
        let denial = if path == "/api/federation/epoch" {
            &reply.body["current_error"]
        } else {
            &reply.body["error"]
        };
        assert!(
            denial["error_class"] == "NOPERM" || denial["error_class"] == "NOAUTH",
            "{path}: {:?}",
            reply.body
        );
        assert!(
            reply.body.get("entries").is_none() && reply.body.get("namespaces").is_none(),
            "{path} leaked data"
        );
        if path == "/api/federation/rejoin" {
            assert!(
                reply.body.get("status").is_none()
                    && reply.body.get("steps").is_none()
                    && reply.body.get("steps_error").is_none(),
                "status denial must stop the read: {:?}",
                reply.body
            );
        }
        assert!(
            !reply.body.to_string().contains(SENTINELS[0])
                && !reply.body.to_string().contains(SENTINELS[1]),
            "{path} disclosed classified data"
        );
    }
    assert!(!names(&tenant.get("/api/keys?pattern=*").body).contains("sec:natsec-brief"));
    // Malformed bodies are typed refusals, not crashes.
    let other = Http::new(h.port);
    assert_eq!(
        other
            .post(
                "/api/login/password",
                json!({"username": 5, "password": "x"})
            )
            .body["error_class"],
        "BAD_REQUEST"
    );
    assert_eq!(
        other
            .post("/api/login/password", json!("not an object"))
            .body["error_class"],
        "BAD_REQUEST"
    );
    // Login rate limiting: five counted failures from this address (the
    // malformed-username attempt above is the first), then 429.
    let bad = Http::new(h.port);
    let mut codes = Vec::new();
    for _ in 0..8 {
        codes.push(
            bad.post(
                "/api/login/password",
                json!({"username": ANALYST.0, "password": "wrong-password-x"}),
            )
            .status,
        );
    }
    assert_eq!(&codes[..4], &[401, 401, 401, 401]);
    assert!(codes[4..].iter().all(|code| *code == 429), "{codes:?}");
    // Four bad passwords reached the node; the fifth was shed at the bridge.
    assert_eq!(*h.world.auth_failures.lock().unwrap(), 4);
    let _ = std::fs::remove_dir_all(&h.scratch);
}

#[test]
fn login_with_an_enrolled_credential_requires_and_accepts_the_second_factor() {
    let (node, world) = start_node();
    let scratch = std::env::temp_dir().join(format!(
        "qihse-browser-bridge-2fa-{}-{}",
        std::process::id(),
        node.port
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let creds = scratch.join("creds.json");
    // Pre-enrolled credentials for the analyst and the tenant principal: the
    // store is written BEFORE the bridge loads it.
    let auth = SyntheticAuthenticator::new(0);
    let mut store = CredentialStore::load(&creds).unwrap();
    let analyst_cred = b"\x0a analyst-key \x0b".to_vec();
    let tenant_cred = b"\x0c tenant-key \x0d".to_vec();
    for (user, id, count) in [(ANALYST.0, &analyst_cred, 9), (TENANT.0, &tenant_cred, 9)] {
        let cose = auth.cose_key();
        let mut encoded = Vec::new();
        ciborium::into_writer(&cose, &mut encoded).unwrap();
        store
            .put(Credential {
                aaguid: String::new(),
                cose: b64u(&encoded),
                created_at: 0.0,
                credential_id: b64u(id),
                label: String::new(),
                sign_count: count,
                username: user.into(),
            })
            .unwrap();
    }
    let port = start_bridge(
        &node,
        BridgeMode::Login,
        true,
        false,
        &creds,
        &scratch.join("nodist"),
        None,
    );
    let auth = SyntheticAuthenticator::new(port);
    let mut http = Http::new(port);
    let reply = login(&mut http, ANALYST);
    assert_eq!(
        (reply.status, reply.body["status"].clone()),
        (200, json!("webauthn_required"))
    );
    assert_eq!(
        http.get("/api/overview").body["error_class"],
        "TWO_FACTOR_PENDING"
    );
    let begin = http.post("/api/webauthn/begin", json!({"purpose": "login"}));
    assert_eq!(
        begin.body["publicKey"]["allowCredentials"][0]["id"],
        b64u(&analyst_cred)
    );
    assert_eq!(begin.body["publicKey"]["timeout"], 60000);
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    // The tenant's credential cannot complete the analyst's login.
    let foreign = auth.assertion(&challenge, &tenant_cred, 10, None, None, false);
    let refused = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "login", "credential": foreign}),
    );
    assert_eq!(refused.body["error_class"], "WRONG_CREDENTIAL");
    let begin = http.post("/api/webauthn/begin", json!({"purpose": "login"}));
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = auth.assertion(&challenge, &analyst_cred, 10, None, None, false);
    let complete = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "login", "credential": assertion}),
    );
    assert_eq!(
        (complete.status, complete.body["factor"].clone()),
        (200, json!(2))
    );
    assert_eq!(http.get("/api/whoami").body["factor"], 2);
    assert_eq!(
        http.post("/api/webauthn/begin", json!({"purpose": "login"}))
            .body["error_class"],
        "BAD_STATE"
    );
    assert_eq!(
        CredentialStore::load(&creds)
            .unwrap()
            .get(&b64u(&analyst_cred))
            .unwrap()
            .sign_count,
        10
    );
    // Two-factor session: a command-bound touch dispatches on the analyst's own fleet.
    let (canonical, complete) = touch(
        &http,
        &auth,
        &analyst_cred,
        "fed_state",
        json!({"state": "MAINTENANCE"}),
        11,
    );
    assert_eq!(canonical, "FEDERATION STATE MAINTENANCE");
    let token = complete.body["dispatch_token"].as_str().unwrap().to_owned();
    let dispatched = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": token}),
    );
    assert_eq!(dispatched.body["ok"], true, "{:?}", dispatched.body);
    assert_eq!(*world.mutations.lock().unwrap(), ["MAINTENANCE"]);
    // Self-enrollment works for a two-factor session; enrolling for another
    // user needs the system principal.
    let mut tenant = Http::new(port);
    login(&mut tenant, TENANT);
    let begin = tenant.post("/api/webauthn/begin", json!({"purpose": "login"}));
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let assertion = auth.assertion(&challenge, &tenant_cred, 10, None, None, false);
    assert_eq!(
        tenant
            .post(
                "/api/webauthn/complete",
                json!({"purpose": "login", "credential": assertion})
            )
            .status,
        200
    );
    // A low-clearance session gets its own valid touch but not mutation authority.
    let args =
        json!({"uuid":"0123456789abcdef0123456789abcdef", "state":"approved", "result":"tested"});
    let (canonical, completed) = touch(&tenant, &auth, &tenant_cred, "trust_set", args.clone(), 11);
    assert_eq!(
        canonical,
        "FEDERATION TRUST.SET 0123456789abcdef0123456789abcdef APPROVED tested"
    );
    let token = completed.body["dispatch_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        http.post(
            "/api/action",
            json!({"action":"trust_set", "args":args, "dispatch_token":token})
        )
        .body["error_class"],
        "NO_DISPATCH_TOKEN"
    );
    let denied = tenant.post(
        "/api/action",
        json!({"action":"trust_set", "args":args, "dispatch_token":token}),
    );
    assert_eq!(denied.body["error"]["error_class"], "NOPERM", "{denied:?}");
    assert_eq!(
        tenant
            .post(
                "/api/action",
                json!({"action":"trust_set", "args":args, "dispatch_token":token})
            )
            .body["error_class"],
        "NO_DISPATCH_TOKEN"
    );
    assert_eq!(
        tenant
            .post(
                "/api/webauthn/begin",
                json!({"purpose":"action", "action":"trust_set", "args":{"uuid":false}})
            )
            .body["error_class"],
        "BAD_ARG"
    );
    let begin = tenant.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let fresh = b"\x0e second-tenant-key \x0f".to_vec();
    let attestation = auth.attestation(&challenge, &fresh, 1, None, None);
    let reply = tenant.post(
        "/api/webauthn/complete",
        json!({"purpose": "enroll", "username": "someone_else", "credential": attestation}),
    );
    assert_eq!(
        reply.body["error_class"], "NOPERM",
        "only the system principal may enroll for another user"
    );
    let begin = tenant.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let attestation = auth.attestation(&challenge, &fresh, 1, None, None);
    let reply = tenant.post(
        "/api/webauthn/complete",
        json!({"purpose": "enroll", "credential": attestation}),
    );
    assert_eq!(reply.body["ok"], true, "{:?}", reply.body);
    let store = CredentialStore::load(&creds).unwrap();
    assert_eq!(store.for_username(TENANT.0).len(), 2);
    // A system principal may enroll for another user (the credential is stored
    // under the target; the Python bridge could never complete this path).
    let begin = http.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = b"\x10 other-user-key \x11".to_vec();
    let attestation = auth.attestation(&challenge, &other, 1, None, None);
    let reply = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "enroll", "username": "new_operator", "credential": attestation}),
    );
    assert_eq!(reply.body["ok"], true, "{:?}", reply.body);
    assert_eq!(
        CredentialStore::load(&creds)
            .unwrap()
            .get(&b64u(&other))
            .unwrap()
            .username,
        "new_operator"
    );
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn http_limits_static_serving_and_startup_refusals() {
    let h = harness(BridgeMode::Operator, true, false, true);
    let http = Http::new(h.port);
    let index = http.get("/");
    assert_eq!(
        (index.status, index.body.clone()),
        (200, json!("<!doctype html><title>qihse</title>"))
    );
    assert!(index
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.starts_with("text/html")));
    let app = http.get("/assets/app.js");
    assert_eq!(app.body, "console.log('app')");
    assert!(app
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.starts_with("text/javascript")));
    assert_eq!(
        http.get("/some/client/route").body,
        index.body,
        "SPA fallback"
    );
    for traversal in [
        "/../etc/passwd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/assets/../../etc/passwd",
    ] {
        let reply = http.get(traversal);
        assert_eq!(
            (reply.status, reply.body["error_class"].clone()),
            (403, json!("FORBIDDEN")),
            "{traversal}"
        );
    }
    // A symlink inside the build directory may not lead out of it.
    std::os::unix::fs::symlink("/etc/passwd", h.scratch.join("dist/assets/passwd")).unwrap();
    let reply = http.get("/assets/passwd");
    assert_eq!(
        (reply.status, reply.body["error_class"].clone()),
        (403, json!("FORBIDDEN")),
        "symlink escape"
    );
    // Bodies over 1 MiB are refused before being read and the connection closes.
    let mut stream = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    write!(
        stream,
        "POST /api/action HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2097152\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut raw);
    assert!(raw.starts_with("HTTP/1.1 413"), "{raw}");
    // Unsupported methods and versions are typed refusals.
    let mut stream = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    write!(
        stream,
        "DELETE /api/keys HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut raw);
    assert!(raw.starts_with("HTTP/1.1 501"), "{raw}");
    let mut stream = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    write!(stream, "GET / HTTP/2.0\r\nHost: localhost\r\n\r\n").unwrap();
    let mut raw = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut raw);
    assert!(raw.starts_with("HTTP/1.1 505"), "{raw}");
    // Keep-alive: two requests on one connection.
    let mut stream = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    write!(stream, "GET /api/whoami HTTP/1.1\r\nHost: localhost\r\n\r\nGET /api/logout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut raw);
    assert_eq!(raw.matches("HTTP/1.1 200").count(), 1, "{raw}");
    assert!(
        raw.contains("HTTP/1.1 405") && raw.contains("Connection: keep-alive"),
        "{raw}"
    );
    std::fs::File::create(h.scratch.join("dist/assets/oversized.bin"))
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    let oversized = http.get("/assets/oversized.bin");
    std::fs::write(h.scratch.join("protected.txt"), "PRIVATE-SENTINEL-3491").unwrap();
    let index = h.scratch.join("dist/index.html");
    std::fs::remove_file(&index).unwrap();
    std::os::unix::fs::symlink("../protected.txt", index).unwrap();
    let fallback = http.get("/some/client/route");
    assert_eq!(fallback.status, 403);
    assert!(!fallback.body.to_string().contains("PRIVATE-SENTINEL-3491"));
    assert_eq!(oversized.status, 502);
    let _ = std::fs::remove_dir_all(&h.scratch);

    // Startup refusals.
    let node = MockNode::start(|_, _| None);
    let base = BridgeConfig {
        seeds: vec![NodeSpec::parse(&node.addr()).unwrap()],
        thermal_nodes: vec![],
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn: true,
        allow_password_only: false,
        credentials_path: std::env::temp_dir()
            .join(format!("qihse-refusal-{}.json", std::process::id())),
        mode: BridgeMode::Operator,
        operator_password: Some(OPERATOR.1.into()),
        extra_actions: None,
        dashboard_dist: "dashboard/dist".into(),
        rp_id: "localhost".into(),
        timeout_ms: 2_000,
        qkp: None,
    };
    let public = BridgeConfig {
        bind: "0.0.0.0".into(),
        ..base.clone()
    };
    assert!(
        matches!(Bridge::bind(public), Err(BridgeError::Config(message)) if message.contains("refusing non-loopback bind"))
    );
    let passwordless = BridgeConfig {
        operator_password: None,
        ..base.clone()
    };
    assert!(
        matches!(Bridge::bind(passwordless), Err(BridgeError::Config(message)) if message.contains("operator-context mode needs the operator credential"))
    );
    let scratch =
        std::env::temp_dir().join(format!("qihse-browser-refusal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(scratch.join("extra.json"), r#"[{"command": ["SHUTDOWN"]}]"#).unwrap();
    let forbidden = BridgeConfig {
        extra_actions: Some(scratch.join("extra.json")),
        ..base.clone()
    };
    assert!(
        matches!(Bridge::bind(forbidden), Err(BridgeError::Actions(error)) if error.code == "FORBIDDEN_ACTION")
    );
    for malformed in [
        r#"[{"command":["$verb","SET"],"params":{"verb":{"type":"string"}}}]"#,
        r#"[{"command":["REPL","$mode"],"params":{"mode":{"type":"int","range":[9,2]}}}]"#,
        r#"[{"command":["REPL","$mode"],"params":{"mode":{"type":"raw"}}}]"#,
        r#"[{"command":["REPL","BAD\nTOKEN"]}]"#,
        r#"[{"command":["REPL","SET NOW"]}]"#,
        r#"[{"command":["FEDERATION","lease.release","a","b"]}]"#,
    ] {
        std::fs::write(scratch.join("extra.json"), malformed).unwrap();
        let refused = BridgeConfig {
            extra_actions: Some(scratch.join("extra.json")),
            ..base.clone()
        };
        assert!(
            matches!(Bridge::bind(refused), Err(BridgeError::Actions(error)) if error.code == "BAD_ACTION_FILE"),
            "{malformed}"
        );
    }
    std::fs::write(scratch.join("extra.json"), r#"[{"command": ["REPL", "SET", "$mode"], "params": {"mode": {"type": "enum", "values": ["async"]}}}]"#).unwrap();
    std::fs::write(scratch.join("creds.json"), "{").unwrap();
    let broken_store = BridgeConfig {
        extra_actions: Some(scratch.join("extra.json")),
        credentials_path: scratch.join("creds.json"),
        ..base.clone()
    };
    assert!(
        matches!(Bridge::bind(broken_store), Err(BridgeError::WebAuthn(error)) if error.code == "CREDSTORE")
    );
    let ok = Bridge::bind(BridgeConfig {
        extra_actions: Some(scratch.join("extra.json")),
        ..base.clone()
    })
    .unwrap();
    let port = ok.local_addr().port();
    thread::spawn(move || ok.serve());
    let http = Http::new(port);
    let actions = http.get("/api/actions").body["actions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(actions.len(), 11);
    assert_eq!(actions[10]["name"], "repl_set_$mode");
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn studio_static_is_scoped_and_fails_closed() {
    let h = harness(BridgeMode::Operator, true, false, true);
    let dist = h.scratch.join("dist");
    std::fs::create_dir_all(dist.join("studio/assets")).unwrap();
    std::fs::write(dist.join("studio/index.html"), "<title>studio</title>").unwrap();
    std::fs::write(dist.join("studio/assets/main.js"), "window.studio=1").unwrap();
    let http = Http::new(h.port);
    let dashboard = http.get("/").body;
    let studio = http.get("/studio/").body;
    assert_eq!(studio, "<title>studio</title>");
    assert_ne!(studio, dashboard);
    for path in [
        "/studio",
        "/studio/index.html",
        "/studio/cluster/mesh",
        "/studio/cluster/mesh/",
    ] {
        let reply = http.get(path);
        assert_eq!((reply.status, reply.body), (200, studio.clone()), "{path}");
    }
    assert_eq!(http.get("/studio/assets/main.js").body, "window.studio=1");
    for path in [
        "/studio/assets/missing.js",
        "/studio/favicon.ico",
        "/studio/assets",
        "/studiox/",
    ] {
        let reply = http.get(path);
        if path == "/studiox/" {
            assert_eq!(reply.body, dashboard, "other routes remain the dashboard");
        } else {
            assert_eq!(reply.status, 404, "{path}: {:?}", reply.body);
        }
    }
    for path in [
        "/studio/../index.html",
        "/studio/%2e%2e/index.html",
        "/studio/assets/../../index.html",
    ] {
        let reply = http.get(path);
        assert_eq!(reply.status, 403, "{path}: {:?}", reply.body);
    }
    std::os::unix::fs::symlink(
        dist.join("assets/app.js"),
        dist.join("studio/assets/escape.js"),
    )
    .unwrap();
    assert_eq!(http.get("/studio/assets/escape.js").status, 403);
    std::fs::remove_file(dist.join("studio/index.html")).unwrap();
    assert_eq!(http.get("/studio/").status, 404);
    let _ = std::fs::remove_dir_all(&h.scratch);

    let absent = harness(BridgeMode::Operator, true, false, false);
    assert_eq!(Http::new(absent.port).get("/studio/").status, 404);
    let _ = std::fs::remove_dir_all(&absent.scratch);
}

#[test]
fn legacy_password_only_listener_cannot_enter_v1() {
    let h = harness(BridgeMode::Login, false, true, false);
    let mut http = Http::new(h.port);
    http.origin = true;
    assert_eq!(http.get("/api/v1/whoami").status, 404);
    assert_eq!(
        http.post(
            "/api/v1/login/password",
            json!({"username": ANALYST.0, "password": ANALYST.1})
        )
        .status,
        404
    );
    let _ = std::fs::remove_dir_all(&h.scratch);
}

#[test]
fn v1_only_listener_refuses_legacy_and_anonymous_routes_over_http() {
    let (node, _) = start_node();
    let scratch = std::env::temp_dir().join(format!(
        "qihse-v1-bridge-{}-{}",
        std::process::id(),
        node.port
    ));
    std::fs::create_dir_all(scratch.join("dist/assets")).unwrap();
    std::fs::write(scratch.join("dist/index.html"), "<title>v1</title>").unwrap();
    std::fs::write(scratch.join("dist/assets/app.js"), "window.app=1").unwrap();
    std::fs::create_dir_all(scratch.join("dist/studio/assets")).unwrap();
    std::fs::write(
        scratch.join("dist/studio/index.html"),
        "<title>studio-v1</title>",
    )
    .unwrap();
    std::fs::write(
        scratch.join("dist/studio/assets/main.js"),
        "window.studio=1",
    )
    .unwrap();
    let config = BridgeConfig {
        seeds: vec![NodeSpec::parse(&node.addr()).unwrap()],
        thermal_nodes: vec![],
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn: true,
        allow_password_only: false,
        credentials_path: scratch.join("credentials.json"),
        mode: BridgeMode::Login,
        operator_password: None,
        extra_actions: None,
        dashboard_dist: scratch.join("dist"),
        rp_id: "localhost".into(),
        timeout_ms: 2_000,
        qkp: None,
    };
    let bridge = Bridge::bind_v1(config).unwrap();
    let port = bridge.local_addr().port();
    thread::spawn(move || bridge.serve());
    let http = Http::new(port);
    assert_eq!(http.get("/api/keys").status, 404);
    assert_eq!(http.get("/").status, 200);
    assert_eq!(http.get("/assets/app.js").status, 200);
    for path in ["/studio/", "/studio/index.html", "/studio/cluster/mesh"] {
        let reply = http.get(path);
        assert_eq!(
            (reply.status, reply.body),
            (200, json!("<title>studio-v1</title>")),
            "{path}"
        );
    }
    assert_eq!(http.get("/studio/assets/main.js").body, "window.studio=1");
    assert_eq!(http.get("/studio/assets/missing.js").status, 404);
    assert_eq!(http.get("/studio/%2e%2e/index.html").status, 403);
    assert_eq!(http.get("/%2e%2e/credentials.json").status, 403);
    let denied = http.get("/api/v1/keys");
    assert_eq!(denied.status, 401);
    assert_eq!(denied.body["error_class"], "NOAUTH");
    for (host_headers, status, class) in [
        ("Host: attacker.example\r\n".to_owned(), 403, "ORIGIN"),
        ("Host: localhost\r\n".to_owned(), 403, "ORIGIN"),
        (format!("Host: localhost:{port}\r\n"), 401, "NOAUTH"),
        (format!("Host: [::1]:{port}\r\n"), 401, "NOAUTH"),
        (
            format!("Host: localhost:{port}\r\nHost: attacker.example\r\n"),
            400,
            "BAD_REQUEST",
        ),
        (String::new(), 403, "ORIGIN"),
    ] {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            stream,
            "GET /api/v1/keys HTTP/1.1\r\n{host_headers}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        assert!(
            raw.starts_with(&format!("HTTP/1.1 {status}")),
            "{host_headers:?}: {raw}"
        );
        assert!(
            raw.contains(&format!("\"error_class\":\"{class}\"")),
            "{host_headers:?}: {raw}"
        );
    }
    let no_origin = http.post(
        "/api/v1/login/password",
        json!({"username": ANALYST.0, "password": ANALYST.1}),
    );
    assert_eq!(no_origin.status, 403);
    assert_eq!(no_origin.body["error_class"], "ORIGIN");
    std::fs::File::create(scratch.join("dist/assets/oversized.bin"))
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    let oversized = http.get("/assets/oversized.bin");
    assert_eq!(
        (oversized.status, oversized.body["error_class"].as_str()),
        (502, Some("BRIDGE_CLIENT"))
    );
    std::fs::write(scratch.join("private.txt"), "PRIVATE-V1-SENTINEL").unwrap();
    std::fs::remove_file(scratch.join("dist/index.html")).unwrap();
    std::os::unix::fs::symlink("../private.txt", scratch.join("dist/index.html")).unwrap();
    let fallback = http.get("/client/route");
    assert_eq!(
        (fallback.status, fallback.body["error_class"].as_str()),
        (403, Some("NOPERM"))
    );
    assert!(!fallback.body.to_string().contains("PRIVATE-V1-SENTINEL"));
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn idle_keep_alive_connections_do_not_starve_new_requests() {
    let h = harness(BridgeMode::Operator, true, false, false);
    // Fill every handler slot with a keep-alive connection that served one
    // request and now idles (a dashboard tab keeps several such sockets).
    let mut idle = Vec::new();
    for _ in 0..MAX_THREADS {
        let mut stream = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET /api/whoami HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"));
        let mut content_length = None;
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                content_length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut body = vec![0; content_length.expect("response length")];
        reader.read_exact(&mut body).unwrap();
        idle.push(reader);
    }
    // Admit one waiting request without blocking the sole accept loop; shed
    // further saturated connections promptly while preserving the first burst.
    let started = Instant::now();
    let mut pending = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    pending
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    write!(
        pending,
        "GET /api/whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let shed_at = Instant::now();
    let shed = Http::new(h.port).get("/api/whoami");
    assert_eq!(shed.status, 503, "saturated bridge must shed excess");
    assert!(shed_at.elapsed() < KEEP_ALIVE_IDLE - Duration::from_millis(500));
    let mut raw = String::new();
    pending.read_to_string(&mut raw).unwrap();
    let waited = started.elapsed();
    assert!(raw.starts_with("HTTP/1.1 200"), "queued request: {raw}");
    assert!(
        waited >= KEEP_ALIVE_IDLE - Duration::from_millis(500),
        "served only once an idle slot was freed: {waited:?}"
    );
    // It was the server that closed the idle sockets.
    let mut closed = 0;
    for mut reader in idle {
        let mut byte = [0u8; 1];
        if matches!(reader.read(&mut byte), Ok(0)) {
            closed += 1;
        }
    }
    assert!(
        closed >= MAX_THREADS / 2,
        "idle keep-alive sockets are closed by the server ({closed})"
    );
    let _ = std::fs::remove_dir_all(&h.scratch);
}

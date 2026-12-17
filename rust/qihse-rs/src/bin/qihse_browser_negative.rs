//! `qihse_browser_negative` — the invariant-3 runner for the Rust browser
//! bridge (AGENTS.md: every new externally reachable data-access surface ships
//! a low-clearance/high-data negative test in CI).
//!
//! Exec'd by `tests/qihse_browser_fixture.c` through
//! `QIHSE_BROWSER_TEST_RUNNER=rust/qihse-rs/target/debug/qihse_browser_negative`,
//! which owns the principals and the classified data. This runner starts the
//! REAL Rust bridge in-process against the fixture node and asserts over HTTP —
//! the same contract `python/tests/test_browser_negative_auth.py` pins for the
//! Python bridge:
//!
//! * unauthenticated requests → 401 on every `/api/*` surface
//! * low-clearance login → classified key NAMES absent from `/api/keys` and
//!   values absent from `/api/key`
//! * FEDERATION surfaces → NOPERM relayed verbatim for the tenant principal,
//!   never faked emptiness
//! * single-factor sessions → guarded actions refused (403)
//! * command-proxy attempts → refused outright (403)
//! * mandatory WebAuthn → login with no enrolled credential FAILS CLOSED
//!   (403 `NO_CREDENTIAL`) unless `--allow-password-only`
//! * login rate limiting → 429 after repeated failures
//! * CSRF → POST without the session header → 403
//!
//! plus a positive control the Python gate does not have: a touch-confirmed
//! dispatch really reaches the engine under the operator principal.

#[path = "../../tests/browser_support/ceremony.rs"]
mod ceremony;
#[path = "../../tests/browser_support/httpc.rs"]
mod httpc;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::thread;

use base64::Engine as _;
use qihse_rs::controller::{ControllerClient, ControllerConfig, Credentials, Reply};

use serde_json::{json, Value};

use ceremony::SyntheticAuthenticator;
use httpc::{Checks, Http};
use qihse_rs::python_browser::bridge::{Bridge, BridgeConfig, BridgeMode};
use qihse_rs::python_browser::fleet::{AuthenticatedFleet, NodeSpec, SessionFleet};
use qihse_rs::python_browser::webauthn::{b64u, Credential, CredentialStore};

const OPERATOR: (&str, &str) = ("GODMODE_OP", "FixtureOpPass1!");
const ANALYST: (&str, &str) = ("fixture_analyst", "AnalystPass123!");
const TENANT: (&str, &str) = ("fixture_tenant", "TenantPass1234!");
const OTHER_TENANT: (&str, &str) = ("fixture_other_tenant", "OtherTenantPass1234!");
const PEER: (&str, &str) = ("fixture_peer_operator", "PeerOperatorPass1!");
const SENTINELS: [&str; 3] = [
    "SENTINEL-VALUE-9174",
    "SENTINEL-VALUE-5309",
    "SENTINEL-VALUE-6248",
];
const CLASSIFIED_KEYS: [&str; 3] = ["sec:natsec-brief", "sec:codeword-roster", "sec:sci-only"];
const PUBLIC_KEYS: [&str; 2] = ["pub:welcome", "pub:status"];

fn main() {
    let fixture_port: u16 = std::env::args()
        .skip_while(|arg| arg != "--port")
        .nth(1)
        .and_then(|port| port.parse().ok())
        .or_else(|| std::env::args().find_map(|a| a.parse().ok()))
        .unwrap_or(7390);
    let scratch =
        std::env::temp_dir().join(format!("qihse_browser_negative_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let mut checks = Checks::new();
    let v1 = std::env::args().any(|arg| arg == "--v1");
    let result = if v1 {
        run_v1(fixture_port, &scratch, &mut checks)
    } else {
        run(fixture_port, &scratch, &mut checks)
    };
    match result {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&scratch);
            println!("\nqihse_browser_negative: {} checks passed", checks.passed);
        }
        Err(failed) => {
            eprintln!("[FAIL] {failed}");
            let _ = std::fs::remove_dir_all(&scratch);
            std::process::exit(1);
        }
    }
}

type Failed = String;

fn start_bridge(
    fixture_port: u16,
    mode: BridgeMode,
    allow_password_only: bool,
    creds: &Path,
    operator_password: Option<&str>,
    v1: bool,
) -> u16 {
    start_bridge_seeds(
        vec![fixture_port],
        mode,
        allow_password_only,
        creds,
        operator_password,
        v1,
    )
}

fn start_bridge_seeds(
    seeds: Vec<u16>,
    mode: BridgeMode,
    allow_password_only: bool,
    creds: &Path,
    operator_password: Option<&str>,
    v1: bool,
) -> u16 {
    let config = BridgeConfig {
        seeds: seeds
            .into_iter()
            .map(|port| NodeSpec::parse(&format!("127.0.0.1:{port}")).expect("seed"))
            .collect(),
        thermal_nodes: if v1 { vec![] } else { vec![("t420".into(), 0)] },
        port: 0,
        bind: "127.0.0.1".into(),
        require_webauthn: true,
        allow_password_only,
        credentials_path: creds.to_path_buf(),
        mode,
        operator_password: operator_password.map(str::to_owned),
        extra_actions: None,
        dashboard_dist: PathBuf::from("dashboard/dist"),
        rp_id: "localhost".into(),
        timeout_ms: 20_000,
        qkp: None,
    };
    let bridge = (if v1 {
        Bridge::bind_v1(config)
    } else {
        Bridge::bind(config)
    })
    .unwrap_or_else(|error| panic!("bridge bind: {error}"));
    let port = bridge.local_addr().port();
    thread::spawn(move || bridge.serve());
    port
}

fn login(http: &mut Http, who: (&str, &str)) -> httpc::Reply {
    let reply = http.post(
        "/api/login/password",
        json!({"username": who.0, "password": who.1}),
    );
    http.adopt(&reply);
    reply
}

fn names(body: &Value) -> Vec<String> {
    body["keys"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .map(|k| k["key"].as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

// The observer has its own authenticated operator connection. A before/after
// snapshot prevents an HTTP refusal from masking an engine-side mutation.
fn federation_snapshot(observer: &mut ControllerClient, node: &str, lease: &str) -> Vec<Reply> {
    let mut state: Vec<_> = [
        b"STATUS".as_slice(),
        b"NS.LIST",
        b"NODE.LIST",
        b"TRUST.STATES",
    ]
    .iter()
    .map(|sub| {
        observer
            .call(&[b"FEDERATION", sub])
            .expect("operator snapshot")
    })
    .collect();
    state.push(
        observer
            .call(&[b"FEDERATION", b"NODE.SHOW", node.as_bytes()])
            .expect("node state"),
    );
    state.push(
        observer
            .call(&[
                b"GET",
                format!("rtrust/state:{}", node.replace('-', "")).as_bytes(),
            ])
            .expect("trust state"),
    );
    state.push(
        observer
            .call(&[b"FEDERATION", b"LEASE.READ", lease.as_bytes()])
            .expect("lease state"),
    );
    state
}

fn confirmed_v1_action(
    http: &Http,
    port: u16,
    credential_id: &[u8],
    counter: &mut u32,
    action: &str,
    args: Value,
    checks: &mut Checks,
) -> httpc::Reply {
    let begin = http.post(
        "/api/v1/webauthn/begin",
        json!({"purpose":"action", "action":action, "args":args}),
    );
    let command = begin.body["bound_command"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        &format!("{action} touch challenge issued"),
        begin.status == 200 && !command.is_empty() && !challenge.is_empty(),
        format!("status={} body={}", begin.status, begin.body),
    );
    *counter += 1;
    let auth = SyntheticAuthenticator::new(port);
    let complete = http.post(
        "/api/v1/webauthn/complete",
        json!({"purpose":"action", "command":command,
        "credential":auth.assertion(&challenge, credential_id, *counter, None, None, false)}),
    );
    let token = complete.body["dispatch_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        &format!("{action} valid touch issues dispatch proof"),
        complete.status == 200 && !token.is_empty(),
        format!("status={} body={}", complete.status, complete.body),
    );
    http.post(
        "/api/v1/action",
        json!({"action":action, "args":args, "dispatch_token":token}),
    )
}

fn login_v1(
    http: &mut Http,
    who: (&str, &str),
    credential_id: &[u8],
    port: u16,
    checks: &mut Checks,
) {
    let pending = http.post(
        "/api/v1/login/password",
        json!({"username": who.0, "password": who.1}),
    );
    http.adopt(&pending);
    checks.ok(
        &format!("v1 {} password accepted, factor pending", who.0),
        pending.status == 200
            && pending.body["status"] == "webauthn_required"
            && http.cookie.is_some(),
        format!("status={} body={}", pending.status, pending.body),
    );
    let read = http.get("/api/v1/whoami");
    checks.ok(
        &format!("v1 {} pending factor cannot read", who.0),
        read.status == 401 && read.body["error_class"] == "TWO_FACTOR_PENDING",
        format!("status={} body={}", read.status, read.body),
    );
    let begin = http.post("/api/v1/webauthn/begin", json!({"purpose":"login"}));
    let challenge = begin.body["publicKey"]["challenge"].as_str().unwrap_or("");
    checks.ok(
        &format!("v1 {} WebAuthn challenge", who.0),
        begin.status == 200 && !challenge.is_empty(),
        format!("status={} body={}", begin.status, begin.body),
    );
    let auth = SyntheticAuthenticator::new(port);
    let complete = http.post("/api/v1/webauthn/complete", json!({"purpose":"login", "credential":auth.assertion(challenge, credential_id, 1, None, None, false)}));
    checks.ok(
        &format!("v1 {} authenticated two-factor", who.0),
        complete.status == 200 && complete.body["factor"] == 2,
        format!("status={} body={}", complete.status, complete.body),
    );
}

// Exercise the new operations/display adapter over HTTP against the real C
// fixture, rather than treating legacy bridge assertions as v1 evidence.
// Deterministic protocol stub for a denied seed; the healthy seed below is the
// real authenticated fixture, not a stubbed success.
fn denied_seed() -> u16 {
    scripted_seed(None)
}

fn scripted_seed(namespace_reply: Option<Vec<u8>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("scripted seed bind");
    let port = listener.local_addr().expect("denied seed address").port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let namespace_reply = namespace_reply.clone();
            thread::spawn(move || {
                let mut writer = stream;
                let Ok(clone) = writer.try_clone() else {
                    return;
                };
                let mut reader = BufReader::new(clone);
                let mut authenticated = false;
                loop {
                    let mut line = String::new();
                    if reader
                        .read_line(&mut line)
                        .ok()
                        .filter(|n| *n > 0)
                        .is_none()
                    {
                        break;
                    }
                    let Some(count) = line
                        .trim_end()
                        .strip_prefix('*')
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| *n <= 8)
                    else {
                        break;
                    };
                    let mut args = Vec::new();
                    for _ in 0..count {
                        line.clear();
                        if reader.read_line(&mut line).is_err() {
                            return;
                        }
                        let Some(size) = line
                            .trim_end()
                            .strip_prefix('$')
                            .and_then(|n| n.parse::<usize>().ok())
                            .filter(|n| *n <= 256)
                        else {
                            return;
                        };
                        let mut bytes = vec![0; size + 2];
                        if reader.read_exact(&mut bytes).is_err() || !bytes.ends_with(b"\r\n") {
                            return;
                        }
                        bytes.truncate(size);
                        args.push(bytes);
                    }
                    let reply = if args.len() == 3 && args[0] == b"AUTH" {
                        authenticated =
                            args[1] == ANALYST.0.as_bytes() && args[2] == ANALYST.1.as_bytes();
                        if authenticated {
                            b"+OK\r\n".as_slice()
                        } else {
                            b"-NOAUTH denied\r\n"
                        }
                    } else if authenticated
                        && args.len() == 2
                        && args[0] == b"FEDERATION"
                        && args[1] == b"STATUS"
                    {
                        b"-NOPERM SENTINEL-VALUE-9174\r\n"
                    } else if authenticated
                        && args.len() == 5
                        && args[0] == b"FEDERATION"
                        && args[1] == b"NS.PAGE"
                    {
                        namespace_reply.as_deref().unwrap_or(b"-NOPERM denied\r\n")
                    } else {
                        b"-NOAUTH denied\r\n"
                    };
                    if writer.write_all(reply).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn namespace_v2_checks(
    fixture_port: u16,
    analyst: &Http,
    tenant: &Http,
    mixed: &Http,
    scratch: &Path,
    checks: &mut Checks,
) -> Result<(), Failed> {
    let mut observer = ControllerClient::connect(&ControllerConfig::new(
        "127.0.0.1",
        fixture_port,
        Credentials::Password {
            username: OPERATOR.0.into(),
            password: OPERATOR.1.into(),
        },
    ))
    .map_err(|e| e.to_string())?;
    let mut native_cursor = b"0".to_vec();
    let mut privileged = Vec::new();
    for _ in 0..4 {
        let reply = observer
            .call(&[b"FEDERATION", b"NS.PAGE", &native_cursor, b"COUNT", b"64"])
            .map_err(|e| e.to_string())?;
        let Reply::Array(mut parts) = reply else {
            return Err(format!("native NS.PAGE: {reply:?}"));
        };
        let Reply::Array(fields) = parts.pop().ok_or("native page records absent")? else {
            return Err("native page records malformed".into());
        };
        let Reply::Bulk(cursor) = parts.pop().ok_or("native page cursor absent")? else {
            return Err("native page cursor malformed".into());
        };
        if fields.len() % 4 != 0 {
            return Err("native namespace fields not quartets".into());
        }
        for row in fields.as_chunks::<4>().0 {
            let Reply::Bulk(name) = &row[0] else {
                return Err("native namespace name malformed".into());
            };
            privileged.push(String::from_utf8(name.clone()).map_err(|e| e.to_string())?);
        }
        native_cursor = cursor;
        if native_cursor == b"0" {
            break;
        }
    }
    checks.ok(
        "operator proves protected classified and SCI namespaces exist on real engine",
        ["secret-classified", "secret-sci"]
            .iter()
            .all(|s| privileged.iter().any(|p| p == s))
            && (0..70).all(|i| privileged.contains(&format!("ns-page-{i:03}"))),
        format!("operator names count={}", privileged.len()),
    );
    let path = "/api/v2/federation/namespaces/page?node=0&count=64";
    let first = analyst.get(path);
    let first_cursor = first.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "analyst NS.PAGE first page is bounded single-seed and incomplete",
        first.status == 200
            && first.body["data"].as_array().is_some_and(|v| v.len() == 64)
            && first.body["coverage"]["state"] == "partial"
            && first.body["coverage"]["answered"] == json!([0])
            && first.body["coverage"]["scope"]
                .as_str()
                .is_some_and(|s| s.contains("NOT a global federation snapshot"))
            && first_cursor.len() == 43,
        format!("status={} body={}", first.status, first.body),
    );
    let protected = |reply: &httpc::Reply| {
        !reply.body.to_string().contains("secret-classified")
            && !reply.body.to_string().contains("secret-sci")
            && !reply.body.to_string().contains("fedns:secret")
    };
    checks.ok(
        "first namespace page excludes protected identifiers",
        protected(&first),
        format!("{}", first.body),
    );
    let foreign = tenant.get(path);
    checks.ok(
        "foreign tenant namespace metadata is denied by engine, not HTTP identity guess",
        foreign.status == 403
            && foreign.body["errors"][0]["error_class"] == "NOPERM"
            && foreign.body["data"].is_null()
            && foreign.body["coverage"]["state"] == "unknown"
            && foreign.body["coverage"]["answered"] == json!([])
            && protected(&foreign),
        format!("status={} body={}", foreign.status, foreign.body),
    );
    let cross_tenant = tenant.get(&format!("{path}&cursor={first_cursor}"));
    let cross_session = mixed.get(&format!(
        "/api/v2/federation/namespaces/page?node=2&count=64&cursor={first_cursor}"
    ));
    for (name, reply) in [
        ("foreign principal", cross_tenant),
        ("fresh login", cross_session),
    ] {
        checks.ok(
            &format!("namespace cursor refuses {name}"),
            reply.status == 400 && reply.body["error_class"] == "BAD_CURSOR" && protected(&reply),
            format!("{}", reply.body),
        );
    }
    let mixed_page = mixed.get("/api/v2/federation/namespaces/page?node=2&count=64");
    let mixed_cursor = mixed_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("");
    checks.ok(
        "mixed session obtains selected real seed namespace page",
        mixed_page.status == 200 && mixed_cursor.len() == 43,
        format!("status={} body={}", mixed_page.status, mixed_page.body),
    );
    let cross_node = mixed.get(&format!(
        "/api/v2/federation/namespaces/page?node=0&count=64&cursor={mixed_cursor}"
    ));
    let cross_count = analyst.get(&format!(
        "/api/v2/federation/namespaces/page?node=0&count=1&cursor={first_cursor}"
    ));
    checks.ok(
        "namespace cursor refuses different seed",
        cross_node.status == 400 && cross_node.body["error_class"] == "BAD_CURSOR",
        format!("{}", cross_node.body),
    );
    checks.ok(
        "namespace cursor refuses different count",
        cross_count.status == 400 && cross_count.body["error_class"] == "BAD_CURSOR",
        format!("{}", cross_count.body),
    );
    let mut page = analyst.get(path);
    let kind_cursor = page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let cross_kind = analyst.get(&format!(
        "/api/v2/keys?node=0&count=64&cursor={kind_cursor}"
    ));
    checks.ok(
        "namespace token cannot become keyspace cursor",
        cross_kind.status == 400
            && cross_kind.body["error_class"] == "BAD_CURSOR"
            && protected(&cross_kind),
        format!("{}", cross_kind.body),
    );
    page = analyst.get(path);
    let mut seen = Vec::new();
    let first_cursor = page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    for i in 0..4 {
        let records = page.body["data"].as_array().cloned().unwrap_or_default();
        checks.ok(
            "namespace page has strict metadata, source and bounded coverage",
            page.status == 200
                && records.len() <= 64
                && page.body["coverage"]["answered"] == json!([0])
                && page.body["errors"] == json!([])
                && protected(&page)
                && records.iter().all(|r| {
                    r.as_object().is_some_and(|obj| obj.len() == 5)
                        && r["source"] == 0
                        && r["name"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("ns-page-"))
                        && r["consistency"] == "LOCAL"
                        && r["local_authority"] == "local"
                        && r["authority_uuid"].as_str().is_some_and(|s| s.len() == 36)
                }),
            format!("status={} body={}", page.status, page.body),
        );
        seen.extend(
            records
                .iter()
                .filter_map(|r| r["name"].as_str().map(str::to_owned)),
        );
        let Some(cursor) = page.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "namespace per-seed public view terminates without protected data",
                seen.len() == 70
                    && seen
                        .iter()
                        .enumerate()
                        .all(|(j, name)| *name == format!("ns-page-{j:03}"))
                    && page.body["coverage"]["state"] == "complete",
                format!("seen={seen:?}"),
            );
            break;
        };
        page = analyst.get(&format!("{path}&cursor={cursor}"));
        if i == 3 {
            return Err("namespace pagination did not terminate".into());
        }
    }
    let replay = analyst.get(&format!("{path}&cursor={first_cursor}"));
    checks.ok(
        "consumed namespace cursor cannot replay",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR" && protected(&replay),
        format!("{}", replay.body),
    );
    for bad in [
        "/api/v2/federation/namespaces/page",
        "/api/v2/federation/namespaces/page?node=00",
        "/api/v2/federation/namespaces/page?node=1",
        "/api/v2/federation/namespaces/page?node=0&count=0",
        "/api/v2/federation/namespaces/page?node=0&count=65",
        "/api/v2/federation/namespaces/page?node=0&node=0",
        "/api/v2/federation/namespaces/page?node=0&cursor=bad",
    ] {
        let response = analyst.get(bad);
        checks.ok(
            "namespace malformed query denied before engine read",
            response.status == 400
                && response.body["error_class"] == "BAD_ARG"
                && protected(&response),
            format!("path={bad} body={}", response.body),
        );
    }
    let pending = analyst.get(path);
    let cursor = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let change = observer
        .call(&[b"FEDERATION", b"NS.REGISTER", b"ns-page-070", b"LOCAL"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates namespace registry between real pages",
        change == Reply::Simple("OK".into()),
        format!("{change:?}"),
    );
    let invalid = analyst.get(&format!("{path}&cursor={cursor}"));
    checks.ok(
        "native namespace mutation invalidates cursor without partial success",
        invalid.status == 502
            && invalid.body["data"].is_null()
            && invalid.body["coverage"]["state"] == "unknown"
            && invalid.body["coverage"]["next_cursor"].is_null()
            && protected(&invalid),
        format!("status={} body={}", invalid.status, invalid.body),
    );
    let replay = analyst.get(&format!("{path}&cursor={cursor}"));
    checks.ok(
        "mutated namespace cursor cannot replay",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR",
        format!("{}", replay.body),
    );

    // HTTP exercises the real bridge/controller parser with an adversarial
    // authenticated upstream; only the positive/authorization oracle above is the real engine.
    let frame = |name: Vec<u8>, uuid: &[u8]| {
        let mut raw = b"*2\r\n$1\r\n0\r\n*4\r\n".to_vec();
        for field in [name.as_slice(), b"LOCAL", uuid, b"local"] {
            raw.extend_from_slice(format!("${}\r\n", field.len()).as_bytes());
            raw.extend_from_slice(field);
            raw.extend_from_slice(b"\r\n");
        }
        raw
    };
    let seeds = vec![
        scripted_seed(Some(frame(b"public".to_vec(), b"not-a-uuid"))),
        scripted_seed(Some(frame(
            vec![b'x'; 65_536],
            b"00000000-0000-0000-0000-000000000000",
        ))),
    ];
    let creds = scratch.join("namespace-malformed-creds.json");
    let mut store = CredentialStore::load(&creds).map_err(|e| e.to_string())?;
    let auth = SyntheticAuthenticator::new(0);
    let mut cose = Vec::new();
    ciborium::into_writer(&auth.cose_key(), &mut cose).map_err(|e| e.to_string())?;
    store
        .put(Credential {
            aaguid: String::new(),
            cose: b64u(&cose),
            created_at: 0.0,
            credential_id: b64u(b"namespace-malformed"),
            label: String::new(),
            sign_count: 0,
            username: ANALYST.0.to_owned(),
        })
        .map_err(|e| e.to_string())?;
    let port = start_bridge_seeds(seeds, BridgeMode::Login, false, &creds, None, true);
    let mut hostile = Http::new(port);
    hostile.origin = true;
    login_v1(&mut hostile, ANALYST, b"namespace-malformed", port, checks);
    for node in 0..2 {
        let response = hostile.get(&format!(
            "/api/v2/federation/namespaces/page?node={node}&count=1"
        ));
        checks.ok(
            "malformed/oversized namespace RESP page refuses without partial success",
            response.status == 502
                && response.body["data"].is_null()
                && response.body["coverage"]["state"] == "unknown"
                && response.body["coverage"]["answered"] == json!([])
                && response.body["coverage"]["next_cursor"].is_null()
                && response.body["errors"][0]["error_class"] == "BRIDGE_CLIENT",
            format!(
                "node={node} status={} body={}",
                response.status, response.body
            ),
        );
    }
    Ok(())
}

fn run_v1(fixture_port: u16, scratch: &Path, checks: &mut Checks) -> Result<(), Failed> {
    // Seed enough public members to force a real second page at the native 64-item limit.
    let mut writer = ControllerClient::connect(&ControllerConfig::new(
        "127.0.0.1",
        fixture_port,
        Credentials::Password {
            username: OPERATOR.0.into(),
            password: OPERATOR.1.into(),
        },
    ))
    .map_err(|e| e.to_string())?;
    let members: Vec<Vec<u8>> = (0..68)
        .map(|i| format!("member-{i:03}").into_bytes())
        .collect();
    let mut args: Vec<&[u8]> = vec![b"SADD", b"pub:set"];
    args.extend(members.iter().map(Vec::as_slice));
    let seeded = writer.call(&args).map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds 68 public set members",
        seeded == Reply::Int(68),
        format!("{seeded:?}"),
    );
    let large = vec![b'x'; 1100];
    let oversize = writer
        .call(&[b"SADD", b"pub:large-set", &large])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds oversize set member",
        oversize == Reply::Int(1),
        format!("{oversize:?}"),
    );
    // Deliberately reverse score rank relative to member lexicographic order.
    let zmembers: Vec<Vec<u8>> = (0..68)
        .map(|i| format!("member-{i:03}").into_bytes())
        .collect();
    let zscores: Vec<Vec<u8>> = (0..68).map(|i| (68 - i).to_string().into_bytes()).collect();
    let mut zargs: Vec<&[u8]> = vec![b"ZADD", b"pub:zset"];
    for (score, member) in zscores.iter().zip(&zmembers) {
        zargs.extend([score.as_slice(), member.as_slice()]);
    }
    let seeded = writer.call(&zargs).map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds 68 score-distinct public zset members",
        seeded == Reply::Int(68),
        format!("{seeded:?}"),
    );
    let zlarge = writer
        .call(&[b"ZADD", b"pub:large-zset", b"1", &large])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds oversized zset member",
        zlarge == Reply::Int(1),
        format!("{zlarge:?}"),
    );
    let huge_score = vec![b'1'; 65];
    let zscore = writer
        .call(&[b"SET", b"__z__:pub:large-score:a", &huge_score])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds oversized textual zset score",
        zscore == Reply::Simple("OK".into()),
        format!("{zscore:?}"),
    );
    let list_elements: Vec<Vec<u8>> = (0..72)
        .map(|i| format!("item-{i:03}").into_bytes())
        .collect();
    let mut list_args: Vec<&[u8]> = vec![b"RPUSH", b"pub:list"];
    list_args.extend(list_elements.iter().map(Vec::as_slice));
    let seeded = writer.call(&list_args).map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds 72 ordered public list elements",
        seeded == Reply::Int(72),
        format!("{seeded:?}"),
    );
    let large_element = vec![b'X'; 65_536];
    let seeded = writer
        .call(&[b"RPUSH", b"pub:large-list-element", &large_element])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds oversized single list element",
        seeded == Reply::Int(1),
        format!("{seeded:?}"),
    );
    // This serialized fixture exceeds native LSCAN's 1 MiB ceiling without
    // relying on >1024 elements or repeatedly copying a growing list.
    let mut large_list = vec![b'x'; 1025];
    large_list.push(1);
    large_list = large_list.repeat(1024);
    large_list.pop();
    let seeded = writer
        .call(&[b"SET", b"__list__:pub:large-list", &large_list])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "real engine seeds >1 MiB serialized list",
        seeded == Reply::Simple("OK".into()),
        format!("{seeded:?}"),
    );
    let unenrolled_port = start_bridge(
        fixture_port,
        BridgeMode::Login,
        false,
        &scratch.join("v1-unenrolled.json"),
        None,
        true,
    );
    let mut unenrolled = Http::new(unenrolled_port);
    unenrolled.origin = true;
    let reply = unenrolled.post(
        "/api/v1/login/password",
        json!({"username": OPERATOR.0, "password": OPERATOR.1}),
    );
    checks.ok(
        "v1 no enrolled credential fails closed",
        reply.status == 403 && reply.body["error_class"] == "NO_CREDENTIAL",
        format!("status={} body={}", reply.status, reply.body),
    );
    let creds = scratch.join("v1-creds.json");
    // Fixture-only synthetic ES256 keys: production v1 still requires WebAuthn.
    let auth = SyntheticAuthenticator::new(0);
    let mut store = CredentialStore::load(&creds).map_err(|e| e.to_string())?;
    for (name, id) in [
        (ANALYST.0, b"analyst-v1".as_slice()),
        (TENANT.0, b"tenant-v1".as_slice()),
        (PEER.0, b"peer-v1".as_slice()),
        (OPERATOR.0, b"operator-v1".as_slice()),
    ] {
        let mut cose = Vec::new();
        ciborium::into_writer(&auth.cose_key(), &mut cose).map_err(|e| e.to_string())?;
        store
            .put(Credential {
                aaguid: String::new(),
                cose: b64u(&cose),
                created_at: 0.0,
                credential_id: b64u(id),
                label: String::new(),
                sign_count: 0,
                username: name.to_owned(),
            })
            .map_err(|e| e.to_string())?;
    }
    let port = start_bridge(fixture_port, BridgeMode::Login, false, &creds, None, true);
    let mut analyst = Http::new(port);
    analyst.origin = true;
    let no_leak = |reply: &httpc::Reply| {
        let raw = reply.body.to_string();
        !CLASSIFIED_KEYS
            .iter()
            .chain(SENTINELS.iter())
            .any(|s| raw.contains(s))
            && !raw.contains("citadel/thermal/nodes/t420/observed")
            && !raw.contains("record_meta")
            && !raw.contains("preview")
    };
    for path in [
        "/api/v1/whoami",
        "/api/v1/overview",
        "/api/v1/keys?pattern=*",
        "/api/v1/key?name=sec:natsec-brief",
        "/api/v1/records/census",
        "/api/v1/federation/status",
        "/api/v1/federation/epoch",
        "/api/v2/whoami",
        "/api/v2/federation/status",
        "/api/v2/federation/gossip?node=0&sender=00000000-0000-0000-0000-000000000000&boot=00000000-0000-0000-0000-000000000000",
        "/api/v2/keys?node=0&pattern=sec:*&count=1",
        "/api/v2/hash/page?node=0&name=sec:hash&count=1",
        "/api/v2/set/page?node=0&name=pub:set&count=1",
        "/api/v2/zset/page?node=0&name=pub:zset&count=1",
        "/api/v2/list/page?node=0&name=sec:list&count=1",
        "/api/v2/key?name=sec:sci-only",
        "/api/v2/introspection/crl?node=0",
        "/api/v2/introspection/bus?node=0",
    ] {
        let reply = analyst.get(path);
        checks.ok(
            &format!("v1 anonymous {path} refused"),
            reply.status == 401 && reply.body["error_class"] == "NOAUTH" && no_leak(&reply),
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    login_v1(&mut analyst, ANALYST, b"analyst-v1", port, checks);
    for path in [
        "/api/v1/keys?pattern=*",
        "/api/v1/keys?pattern=sec:*",
        "/api/v1/key?name=sec:natsec-brief",
        "/api/v1/key?name=sec:codeword-roster",
        "/api/v1/key?name=sec:sci-only",
        "/api/v1/key?name=sec:sci-only&format=meta",
        "/api/v1/records/census",
    ] {
        let reply = analyst.get(path);
        checks.ok(
            &format!("v1 unbounded read {path} refused before retrieval"),
            reply.status == 501 && reply.body["error_class"] == "UNSUPPORTED" && no_leak(&reply),
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    let reply = analyst.get("/api/v1/federation/status");
    checks.ok(
        "v1 analyst federation read reaches real engine without protected payload",
        reply.status == 200 && reply.body.is_object() && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    let v2_who = analyst.get("/api/v2/whoami");
    checks.ok(
        "v2 identity is session-derived without protected payload",
        v2_who.status == 200
            && v2_who.body["data"]["username"] == ANALYST.0
            && v2_who.body["coverage"]["state"] == "complete"
            && no_leak(&v2_who),
        format!("status={} body={}", v2_who.status, v2_who.body),
    );
    let v2_status = analyst.get("/api/v2/federation/status");
    checks.ok(
        "v2 system analyst reads strict typed status from one authorized seed",
        v2_status.status == 200
            && v2_status.body["data"][0]["status"]["federation_state"].is_string()
            && v2_status.body["data"][0]["source"] == 0
            && v2_status.body["coverage"]["answered"] == json!([0])
            && no_leak(&v2_status),
        format!("status={} body={}", v2_status.status, v2_status.body),
    );
    let v2_qkp = analyst.get("/api/v2/introspection/qkp?node=0");
    checks.ok(
        "v2 system analyst reads ten typed QKP counters from explicit seed",
        v2_qkp.status == 200
            && v2_qkp.body["data"]["server_negotiations_ok"].is_u64()
            && v2_qkp.body["data"]["unseal_failures"].is_u64()
            && v2_qkp.body["data"]
                .as_object()
                .is_some_and(|v| v.len() == 10)
            && v2_qkp.body["coverage"]["answered"] == json!([0])
            && no_leak(&v2_qkp),
        format!("status={} body={}", v2_qkp.status, v2_qkp.body),
    );
    let v2_crl = analyst.get("/api/v2/introspection/crl?node=0");
    checks.ok(
        "v2 system analyst reads three typed CRL fields from explicit seed",
        v2_crl.status == 200
            && v2_crl.body["data"]["entry_count"].is_u64()
            && v2_crl.body["data"]["configured"].is_boolean()
            && v2_crl.body["data"]["failed"].is_boolean()
            && v2_crl.body["data"]
                .as_object()
                .is_some_and(|v| v.len() == 3)
            && v2_crl.body["coverage"]["answered"] == json!([0])
            && no_leak(&v2_crl),
        format!("status={} body={}", v2_crl.status, v2_crl.body),
    );
    let v2_bus = analyst.get("/api/v2/introspection/bus?node=0");
    checks.ok(
        "v2 system analyst reads twelve typed BUS counters from explicit seed",
        v2_bus.status == 200
            && v2_bus.body["data"]["sent"].is_u64()
            && v2_bus.body["data"]["unsigned_ops_refused"].is_u64()
            && v2_bus.body["data"]
                .as_object()
                .is_some_and(|v| v.len() == 12)
            && v2_bus.body["coverage"]["answered"] == json!([0])
            && no_leak(&v2_bus),
        format!("status={} body={}", v2_bus.status, v2_bus.body),
    );
    for path in [
        "/api/v2/introspection/qkp",
        "/api/v2/introspection/qkp?node=0&node=0",
        "/api/v2/introspection/qkp?node=1",
        "/api/v2/introspection/crl",
        "/api/v2/introspection/crl?node=0&node=0",
        "/api/v2/introspection/crl?node=1",
        "/api/v2/introspection/bus",
        "/api/v2/introspection/bus?node=0&node=0",
        "/api/v2/introspection/bus?node=1",
    ] {
        let refused = analyst.get(path);
        checks.ok(
            &format!("v2 introspection rejects non-explicit or ambiguous seed {path}"),
            refused.status == 400 && refused.body["error_class"] == "BAD_ARG" && no_leak(&refused),
            format!("status={} body={}", refused.status, refused.body),
        );
    }
    let denied_port = denied_seed();
    let down_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let down_port = down_listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    drop(down_listener);
    let mixed_creds = scratch.join("v2-mixed-creds.json");
    let mut mixed_store = CredentialStore::load(&mixed_creds).map_err(|e| e.to_string())?;
    let mut mixed_cose = Vec::new();
    ciborium::into_writer(&auth.cose_key(), &mut mixed_cose).map_err(|e| e.to_string())?;
    mixed_store
        .put(Credential {
            aaguid: String::new(),
            cose: b64u(&mixed_cose),
            created_at: 0.0,
            credential_id: b64u(b"analyst-v2-mixed"),
            label: String::new(),
            sign_count: 0,
            username: ANALYST.0.to_owned(),
        })
        .map_err(|e| e.to_string())?;
    let mixed_port = start_bridge_seeds(
        vec![denied_port, down_port, fixture_port],
        BridgeMode::Login,
        false,
        &mixed_creds,
        None,
        true,
    );
    let mut mixed_client = Http::new(mixed_port);
    mixed_client.origin = true;
    login_v1(
        &mut mixed_client,
        ANALYST,
        b"analyst-v2-mixed",
        mixed_port,
        checks,
    );
    let mixed = mixed_client.get("/api/v2/federation/status");
    checks.ok("v2 authenticated HTTP mixed denied/down/healthy seeds retain per-source errors and real status",
              mixed.status == 200 && mixed.body["coverage"]["state"] == "partial"
                  && mixed.body["coverage"]["attempted"] == json!([0, 1, 2])
                  && mixed.body["coverage"]["answered"] == json!([2])
                  && mixed.body["errors"][0]["source"] == 0 && mixed.body["errors"][0]["error_class"] == "NOPERM"
                  && mixed.body["errors"][1]["source"] == 1
                  && mixed.body["data"][0]["source"] == 2
                  && mixed.body["data"][0]["seed"]["port"] == fixture_port
                  && mixed.body["data"][0]["status"]["federation_state"].is_string()
                  && no_leak(&mixed) && !mixed.body.to_string().contains("SENTINEL-VALUE-9174"),
              format!("status={} body={}", mixed.status, mixed.body));
    for path in [
        "/api/v2/key?name=sec:natsec-brief",
        "/api/v2/key?name=sec:sci-only",
        "/api/v2/records/census",
        "/api/v2/fabric",
        "/api/v2/pubsub",
    ] {
        let reply = analyst.get(path);
        let (status, class) = if path.starts_with("/api/v2/key?") {
            (400, "BAD_ARG")
        } else {
            (501, "UNSUPPORTED")
        };
        checks.ok(
            &format!("v2 classified/SCI and unbounded route {path} blocked"),
            reply.status == status
                && reply.body["error_class"] == class
                && no_leak(&reply)
                && reply.body.get("data").is_none()
                && reply.body.get("coverage").is_none(),
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    let mut tenant = Http::new(port);
    tenant.origin = true;
    login_v1(&mut tenant, TENANT, b"tenant-v1", port, checks);
    namespace_v2_checks(
        fixture_port,
        &analyst,
        &tenant,
        &mixed_client,
        scratch,
        checks,
    )?;
    for (actor, expected_status) in [(&analyst, 200), (&tenant, 403)] {
        let missing = actor.get("/api/v2/key?node=0&name=pub:missing");
        checks.ok(
            "v2 real-engine absent key has no metadata or payload",
            missing.status == expected_status
                && missing.body["data"].is_null()
                && no_leak(&missing),
            format!("status={} body={}", missing.status, missing.body),
        );
        for name in ["sec:natsec-brief", "sec:codeword-roster", "sec:sci-only"] {
            let denied = actor.get(&format!("/api/v2/key?node=0&name={name}"));
            checks.ok(&format!("v2 real-engine direct classified/SCI key {name} is indistinguishable from absent"),
                denied.status == missing.status && denied.body == missing.body && no_leak(&denied),
                format!("status={} body={}", denied.status, denied.body));
        }
    }
    let visible_key = analyst.get("/api/v2/key?node=0&name=pub:welcome");
    checks.ok(
        "v2 real-engine visible key has bounded typed preview and source",
        visible_key.status == 200
            && visible_key.body["data"]["source"] == 0
            && visible_key.body["data"]["preview"] == "hello analyst"
            && visible_key.body["data"]["ttl"] == -1
            && visible_key.body["errors"] == json!([]),
        format!("status={} body={}", visible_key.status, visible_key.body),
    );
    let mixed_key = mixed_client.get("/api/v2/key?node=2&name=pub:welcome");
    checks.ok(
        "v2 key uses only explicit healthy seed, preserving provenance",
        mixed_key.status == 200
            && mixed_key.body["data"]["source"] == 2
            && mixed_key.body["coverage"]["attempted"] == json!([2]),
        format!("status={} body={}", mixed_key.status, mixed_key.body),
    );
    let denied_key = mixed_client.get("/api/v2/key?node=0&name=pub:welcome");
    checks.ok(
        "v2 key denied seed cannot borrow healthy seed result",
        denied_key.status == 401
            && denied_key.body["data"].is_null()
            && denied_key.body["coverage"]["answered"] == json!([])
            && denied_key.body["errors"][0]["source"] == 0,
        format!("status={} body={}", denied_key.status, denied_key.body),
    );
    let reply = analyst.get("/api/v1/federation/epoch");
    checks.ok(
        "v1 analyst epoch read is unsupported without leaking data",
        reply.status == 501
            && reply.body["error_class"] == "UNSUPPORTED"
            && reply.body.get("current").is_none()
            && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    // HSCAN is engine-authorized field-by-field: two visible members straddle
    // single-pair pages while protected members remain invisible.
    let hash_path = "/api/v2/hash/page?node=0&name=pub:hash&count=1";
    let mut hash = analyst.get(hash_path);
    let first_hash_cursor = hash.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 hash first page is bounded and resumable",
        hash.status == 200
            && hash.body["coverage"]["state"] == "partial"
            && first_hash_cursor.len() == 43
            && hash.body["data"].as_array().is_some_and(|v| v.len() == 1)
            && no_leak(&hash),
        format!("status={} body={}", hash.status, hash.body),
    );
    let foreign = tenant.get(&format!("{hash_path}&cursor={first_hash_cursor}"));
    checks.ok(
        "v2 hash cursor cannot cross tenant/session",
        foreign.status == 400 && foreign.body["error_class"] == "BAD_CURSOR" && no_leak(&foreign),
        format!("status={} body={}", foreign.status, foreign.body),
    );
    for path in [
        "/api/v2/hash/page?node=0&name=pub:hash&count=1",
        "/api/v2/hash/page?node=0&name=sec:hash&count=1",
        "/api/v2/hash/page?node=0&name=sec:hash&count=64",
    ] {
        let denied = tenant.get(path);
        checks.ok(
            "v2 foreign-tenant direct hash identifier denied without payload",
            denied.status == 403
                && denied.body["data"].is_null()
                && denied.body["coverage"]["state"] == "unknown"
                && no_leak(&denied),
            format!("status={} body={}", denied.status, denied.body),
        );
    }
    let wrong_name = analyst.get(&format!(
        "/api/v2/hash/page?node=0&name=sec:hash&count=1&cursor={first_hash_cursor}"
    ));
    checks.ok(
        "v2 hash cursor cannot change hash name",
        wrong_name.status == 400
            && wrong_name.body["error_class"] == "BAD_CURSOR"
            && no_leak(&wrong_name),
        format!("status={} body={}", wrong_name.status, wrong_name.body),
    );
    // A rejected cursor is consumed; restart the visible hash page.
    hash = analyst.get(hash_path);
    let first_hash_cursor = hash.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let altered = analyst.get(&format!(
        "/api/v2/hash/page?node=0&name=pub:hash&count=2&cursor={first_hash_cursor}"
    ));
    checks.ok(
        "v2 hash cursor cannot change count",
        altered.status == 400 && altered.body["error_class"] == "BAD_CURSOR" && no_leak(&altered),
        format!("status={} body={}", altered.status, altered.body),
    );
    hash = analyst.get(hash_path);
    let first_hash_cursor = hash.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let mixed_hash = mixed_client.get("/api/v2/hash/page?node=2&name=pub:hash&count=1");
    checks.ok(
        "v2 hash only uses explicitly selected real seed",
        mixed_hash.status == 200
            && mixed_hash.body["data"][0]["source"] == 2
            && mixed_hash.body["coverage"]["attempted"] == json!([2]),
        format!("status={} body={}", mixed_hash.status, mixed_hash.body),
    );
    let mut seen = Vec::new();
    for index in 0..4 {
        let pairs = hash.body["data"].as_array().cloned().unwrap_or_default();
        checks.ok(
            &format!("v2 hash page {index} shape and byte bound"),
            hash.status == 200
                && pairs.len() == 1
                && hash.body["coverage"]["answered"] == json!([0])
                && hash.body["errors"] == json!([])
                && no_leak(&hash),
            format!("status={} body={}", hash.status, hash.body),
        );
        let mut decoded_bytes = 0;
        for pair in pairs {
            let decode = |name: &str| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(pair[name].as_str().unwrap_or(""))
                    .map_err(|e| e.to_string())
            };
            let field = decode("field_base64")?;
            let value = decode("value_base64")?;
            decoded_bytes += field.len() + value.len();
            checks.ok(
                "v2 hash values are byte exact, no protected field",
                pair["source"] == 0
                    && matches!(
                        (field.as_slice(), value.as_slice()),
                        (b"a", b"visible-one") | (b"c", b"visible-two")
                    )
                    && !seen.contains(&field),
                format!("pair={pair}"),
            );
            seen.push(field);
        }
        checks.ok(
            "v2 hash decoded payload <= 64KiB",
            decoded_bytes <= 65536,
            format!("bytes={decoded_bytes}"),
        );
        let Some(cursor) = hash.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 hash pages terminate without a duplicate",
                hash.body["coverage"]["state"] == "complete"
                    && seen == vec![b"a".to_vec(), b"c".to_vec()],
                format!("seen={seen:?}"),
            );
            break;
        };
        hash = analyst.get(&format!("{hash_path}&cursor={cursor}"));
        if index == 3 {
            return Err("v2 hash pagination did not terminate".into());
        }
    }
    let replay = analyst.get(&format!("{hash_path}&cursor={first_hash_cursor}"));
    checks.ok(
        "v2 consumed hash cursor cannot replay",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR" && no_leak(&replay),
        format!("status={} body={}", replay.status, replay.body),
    );
    let oversized_hash = analyst.get("/api/v2/hash/page?node=0&name=pub:large&count=1");
    checks.ok(
        "v2 oversized decoded hash value fails without partial data",
        oversized_hash.status == 502
            && oversized_hash.body["data"].is_null()
            && oversized_hash.body["coverage"]["state"] == "unknown"
            && oversized_hash.body["coverage"]["next_cursor"].is_null()
            && oversized_hash.body["errors"][0]["error_class"] == "BRIDGE_CLIENT",
        format!(
            "status={} body={}",
            oversized_hash.status, oversized_hash.body
        ),
    );
    for path in [
        "/api/v2/hash/page?node=0&name=sec:hash&count=1",
        "/api/v2/hash/page?node=0&name=sec:hash&count=64",
    ] {
        let hidden = analyst.get(path);
        checks.ok(
            "v2 classified/SCI direct hash yields no visible fields",
            hidden.status == 200
                && hidden.body["data"] == json!([])
                && hidden.body["coverage"]["next_cursor"].is_null()
                && no_leak(&hidden),
            format!("status={} body={}", hidden.status, hidden.body),
        );
    }
    for (set, member) in [
        (b"pub:set".as_slice(), b"SENTINEL-VALUE-9174".as_slice()),
        (b"pub:set".as_slice(), b"SENTINEL-VALUE-6248".as_slice()),
        (b"sec:set".as_slice(), b"SENTINEL-VALUE-9174".as_slice()),
        (b"sec:set".as_slice(), b"SENTINEL-VALUE-6248".as_slice()),
    ] {
        let protected = writer
            .call(&[b"SISMEMBER", set, member])
            .map_err(|e| e.to_string())?;
        checks.ok(
            "operator confirms protected set member exists in engine",
            protected == Reply::Int(1),
            format!("{set:?} {member:?}: {protected:?}"),
        );
    }
    let set_path = "/api/v2/set/page?node=0&name=pub:set&count=64";
    let mut set_page = analyst.get(set_path);
    let set_cursor = set_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 real-engine 68-member set first page bounded",
        set_page.status == 200
            && set_page.body["data"]
                .as_array()
                .is_some_and(|v| v.len() == 64)
            && set_page.body["coverage"]["state"] == "partial"
            && set_cursor.len() == 43
            && no_leak(&set_page),
        format!("status={} body={}", set_page.status, set_page.body),
    );
    let foreign_set_cursor = tenant.get(&format!("{set_path}&cursor={set_cursor}"));
    checks.ok(
        "v2 set cursor cannot cross session/tenant",
        foreign_set_cursor.status == 400
            && foreign_set_cursor.body["error_class"] == "BAD_CURSOR"
            && no_leak(&foreign_set_cursor),
        format!(
            "status={} body={}",
            foreign_set_cursor.status, foreign_set_cursor.body
        ),
    );
    let cross_set = analyst.get(&format!(
        "/api/v2/set/page?node=0&name=sec:set&count=64&cursor={set_cursor}"
    ));
    checks.ok(
        "v2 set cursor cannot cross set",
        cross_set.status == 400
            && cross_set.body["error_class"] == "BAD_CURSOR"
            && no_leak(&cross_set),
        format!("status={} body={}", cross_set.status, cross_set.body),
    );
    set_page = analyst.get(set_path);
    let set_cursor = set_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let changed_count = analyst.get(&format!(
        "/api/v2/set/page?node=0&name=pub:set&count=1&cursor={set_cursor}"
    ));
    checks.ok(
        "v2 set cursor binds count",
        changed_count.status == 400
            && changed_count.body["error_class"] == "BAD_CURSOR"
            && no_leak(&changed_count),
        format!(
            "status={} body={}",
            changed_count.status, changed_count.body
        ),
    );
    set_page = analyst.get(set_path);
    let first_set_cursor = set_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let mut seen_set = Vec::new();
    for index in 0..3 {
        let members = set_page.body["data"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        checks.ok(
            "v2 set page reports single-seed coverage",
            set_page.status == 200
                && members.len() <= 64
                && set_page.body["coverage"]["answered"] == json!([0])
                && set_page.body["errors"] == json!([])
                && no_leak(&set_page),
            format!("status={} body={}", set_page.status, set_page.body),
        );
        for member in members {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(member["member_base64"].as_str().unwrap_or(""))
                .map_err(|e| e.to_string())?;
            checks.ok(
                "v2 set member byte-exact and public",
                member["source"] == 0
                    && bytes.starts_with(b"member-")
                    && !seen_set.contains(&bytes),
                format!("{member}"),
            );
            seen_set.push(bytes);
        }
        let Some(cursor) = set_page.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 set exactly 68 public members terminate",
                seen_set.len() == 68 && set_page.body["coverage"]["state"] == "complete",
                format!("{}", seen_set.len()),
            );
            break;
        };
        set_page = analyst.get(&format!("{set_path}&cursor={cursor}"));
        if index == 2 {
            return Err("set pagination did not terminate".into());
        }
    }
    let replay_set = analyst.get(&format!("{set_path}&cursor={first_set_cursor}"));
    checks.ok(
        "v2 set consumed cursor cannot replay",
        replay_set.status == 400 && replay_set.body["error_class"] == "BAD_CURSOR",
        format!("{}", replay_set.body),
    );
    for name in ["pub:set", "sec:set"] {
        let denied = tenant.get(&format!("/api/v2/set/page?node=0&name={name}&count=64"));
        checks.ok(
            "v2 foreign tenant cannot enumerate set",
            denied.status == 403 && denied.body["data"].is_null() && no_leak(&denied),
            format!("status={} body={}", denied.status, denied.body),
        );
    }
    let hidden_set = analyst.get("/api/v2/set/page?node=0&name=sec:set&count=64");
    checks.ok(
        "v2 protected-only set discloses no classified/SCI members",
        hidden_set.status == 200
            && hidden_set.body["data"] == json!([])
            && hidden_set.body["coverage"]["next_cursor"].is_null()
            && no_leak(&hidden_set),
        format!("status={} body={}", hidden_set.status, hidden_set.body),
    );
    let oversized_set = analyst.get("/api/v2/set/page?node=0&name=pub:large-set&count=1");
    checks.ok(
        "v2 oversized real-engine set member refused",
        oversized_set.status == 502
            && oversized_set.body["data"].is_null()
            && oversized_set.body["coverage"]["state"] == "unknown"
            && oversized_set.body["coverage"]["next_cursor"].is_null()
            && no_leak(&oversized_set),
        format!(
            "status={} body={}",
            oversized_set.status, oversized_set.body
        ),
    );
    // Native LSCAN must authorize the entire underlying list before returning
    // ANY element: unlike HSCAN/SSCAN there is no per-element ACL projection.
    for (name, marker) in [
        ("sec:list", SENTINELS[0]),
        ("pub:protected-list", SENTINELS[2]),
    ] {
        let proof = writer
            .call(&[b"LSCAN", name.as_bytes(), b"0", b"COUNT", b"1"])
            .map_err(|e| e.to_string())?;
        let proves_value = matches!(&proof, Reply::Array(parts)
            if matches!(parts.as_slice(), [Reply::Bulk(_), Reply::Array(elements)]
                if elements.iter().any(|element| matches!(element,
                    Reply::Bulk(value) if value == marker.as_bytes()))));
        checks.ok(
            "operator proves protected list exists and contains sentinel",
            proves_value,
            format!("{name}: {proof:?}"),
        );
        for actor in [&analyst, &tenant] {
            let absent = actor.get("/api/v2/list/page?node=0&name=pub:missing-list&count=1");
            let hidden = actor.get(&format!("/api/v2/list/page?node=0&name={name}&count=1"));
            checks.ok(
                "low/foreign principal cannot distinguish protected list from absent",
                hidden.status == absent.status
                    && hidden.body == absent.body
                    && hidden.body["coverage"]["next_cursor"].is_null()
                    && !hidden.body.to_string().contains(marker)
                    && no_leak(&hidden),
                format!("{name}: absent={} hidden={}", absent.body, hidden.body),
            );
        }
    }
    let list_path = "/api/v2/list/page?node=0&name=pub:list&count=64";
    let mut list_page = analyst.get(list_path);
    let first_list_cursor = list_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 list first real-engine page bounded, positional and partial",
        list_page.status == 200
            && list_page.body["data"]
                .as_array()
                .is_some_and(|v| v.len() == 64)
            && list_page.body["coverage"]["state"] == "partial"
            && list_page.body["coverage"]["scope"]
                .as_str()
                .is_some_and(|s| {
                    s.contains("not scalable list parity")
                        && s.contains("a mutation-stable snapshot")
                })
            && first_list_cursor.len() == 43
            && no_leak(&list_page),
        format!("status={} body={}", list_page.status, list_page.body),
    );
    let foreign = tenant.get(&format!("{list_path}&cursor={first_list_cursor}"));
    checks.ok(
        "v2 list cursor cannot cross tenant/session",
        foreign.status == 400 && foreign.body["error_class"] == "BAD_CURSOR" && no_leak(&foreign),
        format!("{}", foreign.body),
    );
    let foreign = mixed_client.get(&format!(
        "/api/v2/list/page?node=2&name=pub:list&count=64&cursor={first_list_cursor}"
    ));
    checks.ok(
        "v2 list cursor cannot cross same-principal session or seeded node",
        foreign.status == 400 && foreign.body["error_class"] == "BAD_CURSOR" && no_leak(&foreign),
        format!("{}", foreign.body),
    );
    for (name, count) in [("sec:list", 64), ("pub:list", 1)] {
        let cursor = list_page.body["coverage"]["next_cursor"]
            .as_str()
            .unwrap_or("");
        let cross = analyst.get(&format!(
            "/api/v2/list/page?node=0&name={name}&count={count}&cursor={cursor}"
        ));
        checks.ok(
            "v2 list cursor binds list and count, consumed on mismatch",
            cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
            format!("{}", cross.body),
        );
        list_page = analyst.get(list_path);
    }
    let cursor = list_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("");
    let cross = analyst.get(&format!(
        "/api/v2/set/page?node=0&name=pub:list&count=64&cursor={cursor}"
    ));
    checks.ok(
        "v2 list cursor cannot cross SSCAN kind",
        cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
        format!("{}", cross.body),
    );
    list_page = analyst.get(list_path);
    let first_list_cursor = list_page.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let mut seen_list = Vec::new();
    for index in 0..3 {
        let elements = list_page.body["data"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        checks.ok(
            "v2 list typed single-seed coverage, no errors or sentinel",
            list_page.status == 200
                && elements.len() <= 64
                && list_page.body["coverage"]["attempted"] == json!([0])
                && list_page.body["coverage"]["answered"] == json!([0])
                && list_page.body["errors"] == json!([])
                && no_leak(&list_page),
            format!("{}", list_page.body),
        );
        for element in elements {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(element["element_base64"].as_str().unwrap_or(""))
                .map_err(|e| e.to_string())?;
            let expected = format!("item-{:03}", seen_list.len());
            checks.ok(
                "v2 list elements preserve positional order and bytes",
                element["source"] == 0 && bytes == expected.as_bytes(),
                format!("entry={element} expected={expected}"),
            );
            seen_list.push(bytes);
        }
        let Some(cursor) = list_page.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 list exactly 72 public elements terminate without census claim",
                seen_list.len() == 72 && list_page.body["coverage"]["state"] == "complete",
                format!("count={}", seen_list.len()),
            );
            break;
        };
        list_page = analyst.get(&format!("{list_path}&cursor={cursor}"));
        if index == 2 {
            return Err("list pagination did not terminate".into());
        }
    }
    let replay = analyst.get(&format!("{list_path}&cursor={first_list_cursor}"));
    checks.ok(
        "v2 list consumed cursor cannot replay",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR" && no_leak(&replay),
        format!("{}", replay.body),
    );
    for name in ["pub:list", "sec:list", "pub:protected-list"] {
        let denied = tenant.get(&format!("/api/v2/list/page?node=0&name={name}&count=64"));
        checks.ok(
            "v2 foreign tenant cannot enumerate any list",
            denied.status == 403 && denied.body["data"].is_null() && no_leak(&denied),
            format!("{name}: {}", denied.body),
        );
    }
    for name in ["pub:large-list", "pub:large-list-element"] {
        let oversized = analyst.get(&format!("/api/v2/list/page?node=0&name={name}&count=1"));
        checks.ok(
            "v2 oversized serialized list or single element refused without partial success",
            oversized.status == 502
                && oversized.body["data"].is_null()
                && oversized.body["coverage"]["state"] == "unknown"
                && oversized.body["coverage"]["answered"] == json!([])
                && oversized.body["coverage"]["next_cursor"].is_null()
                && no_leak(&oversized),
            format!(
                "{name}: status={} body={}",
                oversized.status, oversized.body
            ),
        );
    }
    for path in [
        "/api/v2/list/page?name=pub:list&count=1",
        "/api/v2/list/page?node=00&name=pub:list",
        "/api/v2/list/page?node=1&name=pub:list",
        "/api/v2/list/page?node=0&name=pub:list&count=0",
        "/api/v2/list/page?node=0&name=pub:list&count=65",
        "/api/v2/list/page?node=0&name=pub:list&name=sec:list",
        "/api/v2/list/page?node=0&name=pub:list&cursor=bad",
    ] {
        let refused = analyst.get(path);
        checks.ok(
            "v2 list rejects ambiguous or noncanonical query before engine access",
            refused.status == 400
                && refused.body["error_class"] == "BAD_ARG"
                && refused.body.get("data").is_none()
                && no_leak(&refused),
            format!("path={path} body={}", refused.body),
        );
    }
    for name in ["pub:zset", "sec:zset"] {
        for sentinel in [SENTINELS[0], SENTINELS[2]] {
            let score = writer
                .call(&[b"ZSCORE", name.as_bytes(), sentinel.as_bytes()])
                .map_err(|e| e.to_string())?;
            checks.ok(
                "operator proves protected zset member exists",
                score == Reply::Bulk(b"1".to_vec()),
                format!("{name} {sentinel}: {score:?}"),
            );
        }
    }
    let zpath = "/api/v2/zset/page?node=0&name=pub:zset&count=64";
    let mut zpage = analyst.get(zpath);
    let first_zcursor = zpage.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 zset real-engine first page is bounded",
        zpage.status == 200
            && zpage.body["data"].as_array().is_some_and(|v| v.len() == 64)
            && zpage.body["coverage"]["state"] == "partial"
            && first_zcursor.len() == 43
            && zpage.body["coverage"]["scope"]
                .as_str()
                .is_some_and(|s| s.contains("lexicographic") && s.contains("NOT score-rank"))
            && no_leak(&zpage),
        format!("status={} body={}", zpage.status, zpage.body),
    );
    let foreign = tenant.get(&format!("{zpath}&cursor={first_zcursor}"));
    checks.ok(
        "v2 zset cursor cannot cross tenant",
        foreign.status == 400 && foreign.body["error_class"] == "BAD_CURSOR" && no_leak(&foreign),
        format!("{}", foreign.body),
    );
    let foreign = mixed_client.get(&format!(
        "/api/v2/zset/page?node=2&name=pub:zset&count=64&cursor={first_zcursor}"
    ));
    checks.ok(
        "v2 zset cursor cannot cross same-principal session",
        foreign.status == 400 && foreign.body["error_class"] == "BAD_CURSOR" && no_leak(&foreign),
        format!("{}", foreign.body),
    );
    for (name, count) in [("sec:zset", 64), ("pub:zset", 1)] {
        let cursor = zpage.body["coverage"]["next_cursor"].as_str().unwrap_or("");
        let cross = analyst.get(&format!(
            "/api/v2/zset/page?node=0&name={name}&count={count}&cursor={cursor}"
        ));
        checks.ok(
            "v2 zset cursor binds collection and count",
            cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
            format!("{}", cross.body),
        );
        zpage = analyst.get(zpath);
    }
    let cross = analyst.get(&format!(
        "/api/v2/set/page?node=0&name=pub:zset&count=64&cursor={}",
        zpage.body["coverage"]["next_cursor"].as_str().unwrap_or("")
    ));
    checks.ok(
        "v2 zset cursor cannot cross scan operation",
        cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
        format!("{}", cross.body),
    );
    zpage = analyst.get(zpath);
    let mut seen_z = Vec::new();
    let first_zcursor = zpage.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    for index in 0..3 {
        let entries = zpage.body["data"].as_array().cloned().unwrap_or_default();
        checks.ok(
            "v2 zset typed single-seed coverage",
            zpage.status == 200
                && entries.len() <= 64
                && zpage.body["coverage"]["answered"] == json!([0])
                && zpage.body["errors"] == json!([])
                && no_leak(&zpage),
            format!("{}", zpage.body),
        );
        for entry in entries {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(entry["member_base64"].as_str().unwrap_or(""))
                .map_err(|e| e.to_string())?;
            let expected = format!("member-{:03}", seen_z.len());
            let expected_score = (68 - seen_z.len()).to_string();
            checks.ok(
                "v2 zset lexicographic member order, reverse score rank, preserved text",
                entry["source"] == 0
                    && bytes == expected.as_bytes()
                    && entry["score"] == expected_score
                    && !seen_z.contains(&bytes),
                format!("entry={entry} expected={expected} score={expected_score}"),
            );
            seen_z.push(bytes);
        }
        let Some(cursor) = zpage.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 zset 68 visible members terminate without census claim",
                seen_z.len() == 68 && zpage.body["coverage"]["state"] == "complete",
                format!("count={}", seen_z.len()),
            );
            break;
        };
        zpage = analyst.get(&format!("{zpath}&cursor={cursor}"));
        if index == 2 {
            return Err("zset pagination did not terminate".into());
        }
    }
    let replay = analyst.get(&format!("{zpath}&cursor={first_zcursor}"));
    checks.ok(
        "v2 consumed zset cursor cannot replay",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR",
        format!("{}", replay.body),
    );
    for name in ["pub:zset", "sec:zset"] {
        let denied = tenant.get(&format!("/api/v2/zset/page?node=0&name={name}&count=64"));
        checks.ok(
            "v2 foreign tenant cannot enumerate zset",
            denied.status == 403 && denied.body["data"].is_null() && no_leak(&denied),
            format!("{}", denied.body),
        );
    }
    let hidden = analyst.get("/api/v2/zset/page?node=0&name=sec:zset&count=64");
    checks.ok(
        "v2 classified/SCI zset is hidden from low clearance",
        hidden.status == 200
            && hidden.body["data"] == json!([])
            && hidden.body["coverage"]["next_cursor"].is_null()
            && no_leak(&hidden),
        format!("{}", hidden.body),
    );
    for name in ["pub:large-zset", "pub:large-score"] {
        let oversized = analyst.get(&format!("/api/v2/zset/page?node=0&name={name}&count=1"));
        checks.ok(
            "v2 oversized real-engine member/score refused without payload",
            oversized.status == 502
                && oversized.body["data"].is_null()
                && oversized.body["coverage"]["state"] == "unknown"
                && oversized.body["coverage"]["next_cursor"].is_null()
                && no_leak(&oversized),
            format!("status={} body={}", oversized.status, oversized.body),
        );
    }
    for path in [
        "/api/v2/zset/page?name=pub:zset&count=1",
        "/api/v2/zset/page?node=00&name=pub:zset",
        "/api/v2/zset/page?node=1&name=pub:zset",
        "/api/v2/zset/page?node=0&name=pub:zset&count=0",
        "/api/v2/zset/page?node=0&name=pub:zset&count=65",
        "/api/v2/zset/page?node=0&name=pub:zset&name=sec:zset",
        "/api/v2/zset/page?node=0&name=pub:zset&cursor=bad",
    ] {
        let refused = analyst.get(path);
        checks.ok(
            "v2 zset rejects noncanonical/ambiguous HTTP query before engine read",
            refused.status == 400
                && refused.body["error_class"] == "BAD_ARG"
                && refused.body.get("data").is_none()
                && no_leak(&refused),
            format!("path={path} body={}", refused.body),
        );
    }
    // The v2 scan is authenticated at the engine, not filtered after a raw
    // key enumeration. Check every page, including exact protected patterns.
    let page_path = "/api/v2/keys?node=0&pattern=*&count=1";
    let first = analyst.get(page_path);
    let first_cursor = first.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 low analyst starts bounded real-engine scan",
        first.status == 200
            && first.body["data"].as_array().is_some_and(|v| v.len() == 1)
            && first.body["coverage"]["state"] == "partial"
            && first_cursor.len() == 43
            && no_leak(&first),
        format!("status={} body={}", first.status, first.body),
    );
    let cross = tenant.get(&format!("{page_path}&cursor={first_cursor}"));
    checks.ok(
        "v2 cursor cannot cross tenant session",
        cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
        format!("status={} body={}", cross.status, cross.body),
    );
    let parallel = analyst.get(page_path);
    checks.ok(
        "v2 pending scan cannot be replaced with a fresh scan",
        parallel.status == 400
            && parallel.body["error_class"] == "BAD_CURSOR"
            && no_leak(&parallel),
        format!("status={} body={}", parallel.status, parallel.body),
    );
    let mut visible = Vec::new();
    let mut page = first;
    // shortcut: 256 single-key pages per scan, raise if fixture seeds exceed this ceiling.
    for index in 0..256 {
        let keys = page.body["data"].as_array().cloned().unwrap_or_default();
        let safe = page.status == 200
            && keys.len() <= 1
            && page.body["coverage"]["answered"] == json!([0])
            && page.body["errors"] == json!([])
            && no_leak(&page)
            && keys
                .iter()
                .all(|entry| entry["source"] == 0 && entry["key"].is_string());
        checks.ok(
            &format!("v2 analyst page {index} is bounded and excludes classified/SCI data"),
            safe,
            format!("status={} body={}", page.status, page.body),
        );
        visible.extend(
            keys.iter()
                .filter_map(|entry| entry["key"].as_str().map(str::to_owned)),
        );
        let Some(cursor) = page.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 analyst scan terminates with complete coverage",
                page.body["coverage"]["state"] == "complete",
                format!("body={}", page.body),
            );
            break;
        };
        checks.ok(
            "v2 continuation is opaque and partial",
            cursor.len() == 43 && page.body["coverage"]["state"] == "partial",
            format!("body={}", page.body),
        );
        page = analyst.get(&format!("{page_path}&cursor={cursor}"));
        if index == 255 {
            return Err("v2 analyst scan did not terminate within fixture bound".into());
        }
    }
    checks.ok(
        "v2 analyst multipage enumeration includes public keys without duplicates",
        PUBLIC_KEYS
            .iter()
            .all(|key| visible.iter().filter(|name| *name == key).count() == 1)
            && visible
                .iter()
                .enumerate()
                .all(|(index, name)| !visible[..index].contains(name)),
        format!("names={visible:?}"),
    );
    let replay = analyst.get(&format!("{page_path}&cursor={first_cursor}"));
    checks.ok(
        "v2 consumed cursor cannot be reused",
        replay.status == 400 && replay.body["error_class"] == "BAD_CURSOR" && no_leak(&replay),
        format!("status={} body={}", replay.status, replay.body),
    );
    for actor in [&analyst, &tenant] {
        for pattern in [
            "sec:*",
            "sec:natsec-brief",
            "sec:codeword-roster",
            "sec:sci-only",
            "citadel/thermal/nodes/t420/observed",
        ] {
            let reply = actor.get(&format!("/api/v2/keys?node=0&pattern={pattern}&count=1"));
            checks.ok(
                &format!("v2 protected pattern {pattern} never discloses data"),
                reply.status == 200
                    && reply.body["data"] == json!([])
                    && reply.body["coverage"]["state"] == "complete"
                    && no_leak(&reply),
                format!("status={} body={}", reply.status, reply.body),
            );
        }
    }
    let mut tenant_page = tenant.get(page_path);
    for index in 0..256 {
        checks.ok(
            &format!("v2 tenant page {index} cannot disclose protected keys"),
            tenant_page.status == 200
                && tenant_page.body["data"]
                    .as_array()
                    .is_some_and(|v| v.len() <= 1)
                && no_leak(&tenant_page),
            format!("status={} body={}", tenant_page.status, tenant_page.body),
        );
        let Some(cursor) = tenant_page.body["coverage"]["next_cursor"].as_str() else {
            checks.ok(
                "v2 tenant scan terminates",
                tenant_page.body["coverage"]["state"] == "complete",
                format!("body={}", tenant_page.body),
            );
            break;
        };
        tenant_page = tenant.get(&format!("{page_path}&cursor={cursor}"));
        if index == 255 {
            return Err("v2 tenant scan did not terminate within fixture bound".into());
        }
    }
    let pending = analyst.get(page_path);
    let cursor = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 analyst obtains session-bound continuation before reconnect",
        pending.status == 200 && cursor.len() == 43 && no_leak(&pending),
        format!("status={} body={}", pending.status, pending.body),
    );
    let mut relogin = Http::new(port);
    relogin.origin = true;
    let password = relogin.post(
        "/api/v1/login/password",
        json!({"username": ANALYST.0, "password": ANALYST.1}),
    );
    relogin.adopt(&password);
    let begin = relogin.post("/api/v1/webauthn/begin", json!({"purpose":"login"}));
    let challenge = begin.body["publicKey"]["challenge"].as_str().unwrap_or("");
    let auth = SyntheticAuthenticator::new(port);
    let complete = relogin.post(
        "/api/v1/webauthn/complete",
        json!({"purpose":"login",
        "credential": auth.assertion(challenge, b"analyst-v1", 2, None, None, false)}),
    );
    checks.ok(
        "v2 relogin has independent authenticated session",
        password.status == 200
            && begin.status == 200
            && !challenge.is_empty()
            && complete.status == 200
            && complete.body["factor"] == 2,
        format!(
            "password={} begin={} complete={} body={}",
            password.status, begin.status, complete.status, complete.body
        ),
    );
    let cross = relogin.get(&format!("{page_path}&cursor={cursor}"));
    checks.ok(
        "v2 cursor cannot cross a fresh login of the same principal",
        cross.status == 400 && cross.body["error_class"] == "BAD_CURSOR" && no_leak(&cross),
        format!("status={} body={}", cross.status, cross.body),
    );
    let mut reconnected = Http::new(port);
    reconnected.cookie = analyst.cookie.clone();
    let resumed = reconnected.get(&format!("{page_path}&cursor={cursor}"));
    checks.ok(
        "v2 cursor survives a new HTTP connection with its original session",
        resumed.status == 200
            && no_leak(&resumed)
            && resumed.body["coverage"]["answered"] == json!([0]),
        format!("status={} body={}", resumed.status, resumed.body),
    );
    let mut resumed = resumed;
    for index in 0..256 {
        let Some(cursor) = resumed.body["coverage"]["next_cursor"].as_str() else {
            break;
        };
        resumed = reconnected.get(&format!("{page_path}&cursor={cursor}"));
        checks.ok(
            &format!("v2 reconnected session page {index} remains authorized"),
            resumed.status == 200 && no_leak(&resumed),
            format!("status={} body={}", resumed.status, resumed.body),
        );
        if index == 255 {
            return Err("v2 reconnected scan did not terminate within fixture bound".into());
        }
    }
    let reply = tenant.get("/api/v1/federation/status");
    checks.ok(
        "v1 tenant federation/status relays engine NOPERM, never empty-success",
        reply.status == 403 && reply.body["error_class"] == "NOPERM" && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    let v2_qkp_denied = tenant.get("/api/v2/introspection/qkp?node=0");
    checks.ok(
        "v2 low-clearance non-system tenant QKP denied without counters",
        v2_qkp_denied.status == 403
            && v2_qkp_denied.body["errors"][0]["error_class"] == "NOPERM"
            && v2_qkp_denied.body["coverage"]["state"] == "unknown"
            && v2_qkp_denied.body["data"].is_null()
            && no_leak(&v2_qkp_denied),
        format!(
            "status={} body={}",
            v2_qkp_denied.status, v2_qkp_denied.body
        ),
    );
    let v2_crl_denied = tenant.get("/api/v2/introspection/crl?node=0");
    checks.ok(
        "v2 low-clearance non-system tenant CRL denied without protected fixture data",
        v2_crl_denied.status == 403
            && v2_crl_denied.body["errors"][0]["error_class"] == "NOPERM"
            && v2_crl_denied.body["coverage"]["state"] == "unknown"
            && v2_crl_denied.body["data"].is_null()
            && no_leak(&v2_crl_denied),
        format!(
            "status={} body={}",
            v2_crl_denied.status, v2_crl_denied.body
        ),
    );
    let v2_bus_denied = tenant.get("/api/v2/introspection/bus?node=0");
    checks.ok(
        "v2 low-clearance non-system tenant BUS denied without protected fixture data",
        v2_bus_denied.status == 403
            && v2_bus_denied.body["errors"][0]["error_class"] == "NOPERM"
            && v2_bus_denied.body["coverage"]["state"] == "unknown"
            && v2_bus_denied.body["data"].is_null()
            && no_leak(&v2_bus_denied),
        format!(
            "status={} body={}",
            v2_bus_denied.status, v2_bus_denied.body
        ),
    );
    let v2_denied = tenant.get("/api/v2/federation/status");
    checks.ok(
        "v2 low tenant federation status denied without protected payload",
        v2_denied.status == 403
            && v2_denied.body["errors"][0]["error_class"] == "NOPERM"
            && v2_denied.body["coverage"]["state"] == "unknown"
            && v2_denied.body["data"].is_null()
            && no_leak(&v2_denied),
        format!("status={} body={}", v2_denied.status, v2_denied.body),
    );
    let gossip_path = "/api/v2/federation/gossip?node=0&sender=00000000-0000-0000-0000-000000000000&boot=00000000-0000-0000-0000-000000000000";
    let gossip_denied = tenant.get(gossip_path);
    checks.ok(
        "v2 low-clearance tenant gossip status denied by real engine with high-class and SCI sentinels present",
        gossip_denied.status == 403
            && gossip_denied.body["errors"][0]["error_class"] == "NOPERM"
            && gossip_denied.body["coverage"]["state"] == "unknown"
            && gossip_denied.body["data"].is_null()
            && no_leak(&gossip_denied),
        format!("status={} body={}", gossip_denied.status, gossip_denied.body),
    );
    for path in [
        "/api/v2/key?name=sec:natsec-brief",
        "/api/v2/key?name=sec:sci-only",
        "/api/v2/records/census",
        "/api/v2/fabric",
        "/api/v2/pubsub",
    ] {
        let reply = tenant.get(path);
        let (status, class) = if path.starts_with("/api/v2/key?") {
            (400, "BAD_ARG")
        } else {
            (501, "UNSUPPORTED")
        };
        checks.ok(
            &format!("v2 tenant protected {path} blocked without disclosure"),
            reply.status == status
                && reply.body["error_class"] == class
                && no_leak(&reply)
                && reply.body.get("data").is_none()
                && reply.body.get("coverage").is_none(),
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    let reply = tenant.get("/api/v1/federation/epoch");
    checks.ok(
        "v1 tenant epoch read is unsupported without leaking data",
        reply.status == 501
            && reply.body["error_class"] == "UNSUPPORTED"
            && reply.body.get("current").is_none()
            && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    for path in ["/api/v1/federation/namespaces", "/api/v1/journal"] {
        let reply = tenant.get(path);
        checks.ok(
            &format!("v1 tenant {path} refuses unsupported retrieval"),
            reply.status == 501 && reply.body["error_class"] == "UNSUPPORTED" && no_leak(&reply),
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    // Seed real control-plane records with an authenticated operator. The
    // browser's denied mutations are checked against these same records.
    let mut observer = ControllerClient::connect(&ControllerConfig::new(
        "127.0.0.1",
        fixture_port,
        Credentials::Password {
            username: OPERATOR.0.into(),
            password: OPERATOR.1.into(),
        },
    ))
    .map_err(|e| e.to_string())?;
    let pending = analyst.get(page_path);
    let cursor = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 mutation probe obtains bounded first page",
        pending.status == 200 && cursor.len() == 43 && no_leak(&pending),
        format!("status={} body={}", pending.status, pending.body),
    );
    let mutation = observer
        .call(&[b"SET", b"pub:page-mutation", b"mutation-control"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates real-engine keyspace between pages",
        mutation == Reply::Simple("OK".into()),
        format!("reply={mutation:?}"),
    );
    let invalid = analyst.get(&format!("{page_path}&cursor={cursor}"));
    checks.ok(
        "v2 keyspace mutation invalidates pending page without leaking data",
        invalid.status == 502
            && invalid.body["data"].is_null()
            && invalid.body["coverage"]["state"] == "unknown"
            && invalid.body["coverage"]["next_cursor"].is_null()
            && invalid.body["errors"][0]["source"] == 0
            && invalid.body["errors"][0]["error_class"] == "BRIDGE_CLIENT"
            && no_leak(&invalid),
        format!("status={} body={}", invalid.status, invalid.body),
    );
    let stale = analyst.get(&format!("{page_path}&cursor={cursor}"));
    checks.ok(
        "v2 invalidated cursor cannot be retried",
        stale.status == 400 && stale.body["error_class"] == "BAD_CURSOR" && no_leak(&stale),
        format!("status={} body={}", stale.status, stale.body),
    );
    let pending_hash = analyst.get(hash_path);
    let hash_cursor = pending_hash.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 hash mutation probe has pending real-engine cursor",
        pending_hash.status == 200 && hash_cursor.len() == 43,
        format!("status={} body={}", pending_hash.status, pending_hash.body),
    );
    let hash_mutation = observer
        .call(&[b"HSET", b"pub:hash", b"e", b"visible-three"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates hash between pages",
        hash_mutation == Reply::Int(1),
        format!("reply={hash_mutation:?}"),
    );
    let invalid_hash = analyst.get(&format!("{hash_path}&cursor={hash_cursor}"));
    checks.ok(
        "v2 hash mutation invalidates continuation without leaking partial pairs",
        invalid_hash.status == 502
            && invalid_hash.body["data"].is_null()
            && invalid_hash.body["coverage"]["state"] == "unknown"
            && invalid_hash.body["coverage"]["next_cursor"].is_null()
            && no_leak(&invalid_hash),
        format!("status={} body={}", invalid_hash.status, invalid_hash.body),
    );
    let stale_hash = analyst.get(&format!("{hash_path}&cursor={hash_cursor}"));
    checks.ok(
        "v2 invalidated hash cursor cannot replay",
        stale_hash.status == 400
            && stale_hash.body["error_class"] == "BAD_CURSOR"
            && no_leak(&stale_hash),
        format!("status={} body={}", stale_hash.status, stale_hash.body),
    );
    let pending_set = analyst.get(set_path);
    let set_mutation_cursor = pending_set.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 set mutation probe has pending cursor",
        pending_set.status == 200 && set_mutation_cursor.len() == 43,
        format!("{}", pending_set.body),
    );
    let set_mutation = observer
        .call(&[b"SADD", b"pub:set", b"member-068"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates real-engine set between pages",
        set_mutation == Reply::Int(1),
        format!("{set_mutation:?}"),
    );
    let invalid_set = analyst.get(&format!("{set_path}&cursor={set_mutation_cursor}"));
    checks.ok(
        "v2 set mutation invalidates continuation",
        invalid_set.status == 502
            && invalid_set.body["data"].is_null()
            && invalid_set.body["coverage"]["state"] == "unknown"
            && invalid_set.body["coverage"]["next_cursor"].is_null()
            && no_leak(&invalid_set),
        format!("status={} body={}", invalid_set.status, invalid_set.body),
    );
    let stale_set = analyst.get(&format!("{set_path}&cursor={set_mutation_cursor}"));
    checks.ok(
        "v2 invalidated set cursor cannot replay",
        stale_set.status == 400 && stale_set.body["error_class"] == "BAD_CURSOR",
        format!("{}", stale_set.body),
    );
    let pending_list = analyst.get(list_path);
    let list_cursor = pending_list.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 list mutation probe has pending native cursor",
        pending_list.status == 200 && list_cursor.len() == 43,
        format!("{}", pending_list.body),
    );
    let mutation = observer
        .call(&[b"RPUSH", b"pub:list", b"item-072"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates list between pages",
        mutation == Reply::Int(73),
        format!("{mutation:?}"),
    );
    let invalid_list = analyst.get(&format!("{list_path}&cursor={list_cursor}"));
    checks.ok(
        "v2 list mutation invalidates continuation without payload",
        invalid_list.status == 502
            && invalid_list.body["data"].is_null()
            && invalid_list.body["coverage"]["state"] == "unknown"
            && invalid_list.body["coverage"]["answered"] == json!([])
            && invalid_list.body["coverage"]["next_cursor"].is_null()
            && no_leak(&invalid_list),
        format!("{}", invalid_list.body),
    );
    let stale = analyst.get(&format!("{list_path}&cursor={list_cursor}"));
    checks.ok(
        "v2 invalidated list cursor cannot replay",
        stale.status == 400 && stale.body["error_class"] == "BAD_CURSOR" && no_leak(&stale),
        format!("{}", stale.body),
    );
    let pending_z = analyst.get(zpath);
    let zcursor = pending_z.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 zset mutation probe has pending native cursor",
        pending_z.status == 200 && zcursor.len() == 43,
        format!("{}", pending_z.body),
    );
    let mutation = observer
        .call(&[b"ZADD", b"pub:zset", b"100", b"member-068"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator mutates real-engine zset between pages",
        mutation == Reply::Int(1),
        format!("{mutation:?}"),
    );
    let invalid_z = analyst.get(&format!("{zpath}&cursor={zcursor}"));
    checks.ok(
        "v2 zset mutation invalidates continuation without payload",
        invalid_z.status == 502
            && invalid_z.body["data"].is_null()
            && invalid_z.body["coverage"]["state"] == "unknown"
            && invalid_z.body["coverage"]["next_cursor"].is_null()
            && no_leak(&invalid_z),
        format!("{}", invalid_z.body),
    );
    let replay_z = analyst.get(&format!("{zpath}&cursor={zcursor}"));
    checks.ok(
        "v2 invalidated zset cursor cannot replay",
        replay_z.status == 400 && replay_z.body["error_class"] == "BAD_CURSOR",
        format!("{}", replay_z.body),
    );
    let seeded = observer
        .call(&[b"FEDERATION", b"NS.REGISTER", b"d9-lease", b"LOCAL"])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "operator seeds lease namespace",
        seeded == Reply::Simple("OK".into()),
        format!("{seeded:?}"),
    );
    let node = match observer
        .call(&[
            b"FEDERATION",
            b"NODE.ENROLL",
            b"host-agent",
            b"d9-node",
            b"d9-boot",
        ])
        .map_err(|e| e.to_string())?
    {
        Reply::Bulk(id) => String::from_utf8(id).map_err(|e| e.to_string())?,
        other => return Err(format!("NODE.ENROLL returned {other:?}")),
    };
    let lease = match observer
        .call(&[
            b"FEDERATION",
            b"LEASE.ACQUIRE",
            b"d9-lease",
            b"d9-resource",
            b"1",
            b"600000",
        ])
        .map_err(|e| e.to_string())?
    {
        Reply::Bulk(id) => String::from_utf8(id).map_err(|e| e.to_string())?,
        other => return Err(format!("LEASE.ACQUIRE returned {other:?}")),
    };
    let analyst_lease = "11111111-2222-4333-8444-555555555555";
    // Every v1-admitted mutation is exercised with a valid, command-bound UV
    // proof as both low-clearance system analyst and cross-tenant analyst.
    let cases = [
        ("fed_state", json!({"state":"degraded"}), 403, "NOPERM"),
        (
            "ns_register",
            json!({"name":"d9-forbidden", "class":"LOCAL"}),
            403,
            "NOPERM",
        ),
        ("ns_unregister", json!({"name":"d9-lease"}), 403, "NOPERM"),
        ("node_approve", json!({"uuid":node}), 403, "NOPERM"),
        ("node_revoke", json!({"uuid":node}), 403, "NOPERM"),
        (
            "trust_set",
            json!({"uuid":node, "state":"TRUSTED", "result":"verified"}),
            403,
            "NOPERM",
        ),
        ("lease_release", json!({"lease_id":lease}), 502, "ERR"),
        (
            "lease_renew",
            json!({"lease_id":lease, "ttl_ms":600000, "expected_generation":"1"}),
            502,
            "ERR",
        ),
        ("bgsave", json!({}), 403, "NOPERM"),
    ];
    let mut analyst_counter = 2; // second login advanced the same credential's counter
    let mut tenant_counter = 1;
    for (actor, http, credential, counter) in [
        (
            "analyst",
            &analyst,
            b"analyst-v1".as_slice(),
            &mut analyst_counter,
        ),
        (
            "tenant",
            &tenant,
            b"tenant-v1".as_slice(),
            &mut tenant_counter,
        ),
    ] {
        for (name, args, analyst_status, analyst_class) in &cases {
            let before = federation_snapshot(&mut observer, &node, &lease);
            let reply =
                confirmed_v1_action(http, port, credential, counter, name, args.clone(), checks);
            let (status, class) = if actor == "tenant" {
                (403, "NOPERM")
            } else {
                (*analyst_status, *analyst_class)
            };
            checks.ok(
                &format!("v1 {actor} {name} real-engine denial"),
                reply.status == status && reply.body["error_class"] == class && no_leak(&reply),
                format!("status={} body={}", reply.status, reply.body),
            );
            let after = federation_snapshot(&mut observer, &node, &lease);
            checks.ok(
                &format!("v1 {actor} {name} denial leaves engine state unchanged"),
                before == after,
                format!("before={before:?} after={after:?}"),
            );
        }
    }
    let mut peer = Http::new(port);
    peer.origin = true;
    login_v1(&mut peer, PEER, b"peer-v1", port, checks);
    let mut peer_counter = 1;
    for (name, expected_message) in [
        ("lease_release", "lease release failed"),
        ("lease_renew", "lease not held"),
    ] {
        let before = federation_snapshot(&mut observer, &node, &lease);
        let reply = confirmed_v1_action(
            &peer,
            port,
            b"peer-v1",
            &mut peer_counter,
            name,
            if name == "lease_renew" {
                json!({"lease_id":lease, "ttl_ms":600000,
                                                  "expected_generation":"1"})
            } else {
                json!({"lease_id":lease})
            },
            checks,
        );
        checks.ok(
            &format!("v1 scoped nonholder {name} refused by engine holder check"),
            reply.status == 502
                && reply.body["error_class"] == "ERR"
                && reply.body["message"]
                    .as_str()
                    .is_some_and(|m| m.contains(expected_message)),
            format!("status={} body={}", reply.status, reply.body),
        );
        let after = federation_snapshot(&mut observer, &node, &lease);
        checks.ok(
            &format!("v1 nonholder {name} leaves engine unchanged"),
            before == after,
            format!("before={before:?} after={after:?}"),
        );
    }
    let before_analyst_lease = federation_snapshot(&mut observer, &node, analyst_lease);
    let analyst_lease_generation = match observer
        .call(&[b"FEDERATION", b"LEASE.READ", analyst_lease.as_bytes()])
        .map_err(|e| e.to_string())?
    {
        Reply::Array(fields) => match fields.get(3) {
            Some(Reply::Int(generation)) => *generation,
            other => return Err(format!("analyst lease generation missing: {other:?}")),
        },
        other => return Err(format!("analyst lease read not array: {other:?}")),
    };
    let reply = confirmed_v1_action(
        &analyst,
        port,
        b"analyst-v1",
        &mut analyst_counter,
        "lease_renew",
        json!({"lease_id":analyst_lease,
                                        "ttl_ms":600000,
                                        "expected_generation":analyst_lease_generation.to_string()}),
        checks,
    );
    checks.ok(
        "v1 analyst holder renews without LEASE_WRITE scope",
        reply.status == 200 && reply.body["ok"] == true,
        format!("status={} body={}", reply.status, reply.body),
    );
    let after_analyst_renew = federation_snapshot(&mut observer, &node, analyst_lease);
    checks.ok(
        "v1 analyst holder renewal increments its lease generation",
        matches!(&after_analyst_renew[6], Reply::Array(fields)
                  if fields.get(3) == Some(&Reply::Int(analyst_lease_generation + 1))),
        format!(
            "before={:?} after={:?}",
            before_analyst_lease[6], after_analyst_renew[6]
        ),
    );
    let reply = confirmed_v1_action(
        &analyst,
        port,
        b"analyst-v1",
        &mut analyst_counter,
        "lease_release",
        json!({"lease_id":analyst_lease}),
        checks,
    );
    checks.ok(
        "v1 analyst holder releases without LEASE_WRITE scope",
        reply.status == 200 && reply.body["ok"] == true,
        format!("status={} body={}", reply.status, reply.body),
    );
    let after_analyst_release = observer
        .call(&[b"FEDERATION", b"LEASE.READ", analyst_lease.as_bytes()])
        .map_err(|e| e.to_string())?;
    checks.ok(
        "v1 analyst release records RELEASED",
        matches!(&after_analyst_release, Reply::Array(fields)
                  if fields.get(1) == Some(&Reply::Bulk(b"released".to_vec()))),
        format!("lease={after_analyst_release:?}"),
    );

    let mut operator = Http::new(port);
    operator.origin = true;
    login_v1(&mut operator, OPERATOR, b"operator-v1", port, checks);
    let protected_path = "/api/v2/keys?node=0&pattern=sec:*&count=1";
    let mut protected = Vec::new();
    let mut page = operator.get(protected_path);
    for index in 0..16 {
        let items = page.body["data"].as_array().cloned().unwrap_or_default();
        checks.ok(
            &format!("v2 operator classified page {index} is bounded"),
            page.status == 200
                && items.len() <= 1
                && page.body["coverage"]["answered"] == json!([0]),
            format!("status={} body={}", page.status, page.body),
        );
        protected.extend(
            items
                .iter()
                .filter_map(|entry| entry["key"].as_str().map(str::to_owned)),
        );
        let Some(cursor) = page.body["coverage"]["next_cursor"].as_str() else {
            break;
        };
        page = operator.get(&format!("{protected_path}&cursor={cursor}"));
        if index == 15 {
            return Err("v2 operator scan did not terminate within fixture bound".into());
        }
    }
    checks.ok(
        "v2 operator multipage positive control sees all protected keys",
        CLASSIFIED_KEYS
            .iter()
            .all(|key| protected.iter().filter(|name| *name == key).count() == 1)
            && protected.len() == CLASSIFIED_KEYS.len(),
        format!("names={protected:?}"),
    );
    let positive_key = operator.get("/api/v2/key?node=0&name=sec:sci-only");
    checks.ok(
        "v2 operator real-engine SCI positive control is principal-bound",
        positive_key.status == 200
            && positive_key.body["data"]["preview"]
                .as_str()
                .is_some_and(|value| value.contains(SENTINELS[2]))
            && positive_key.body["data"]["source"] == 0,
        format!("status={} body={}", positive_key.status, positive_key.body),
    );
    let protected_z = operator.get("/api/v2/zset/page?node=0&name=sec:zset&count=64");
    let protected_members: Vec<_> = protected_z.body["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(entry["member_base64"].as_str()?)
                .ok()
        })
        .collect();
    checks.ok(
        "v2 operator sees protected high and SCI zset members over same HTTP adapter",
        protected_z.status == 200
            && protected_members.len() == 2
            && [SENTINELS[0], SENTINELS[2]]
                .iter()
                .all(|name| protected_members.contains(&name.as_bytes().to_vec()))
            && protected_z.body["coverage"]["answered"] == json!([0]),
        format!("status={} body={}", protected_z.status, protected_z.body),
    );
    let reply = operator.get("/api/v1/federation/status");
    checks.ok(
        "v1 operator real-engine federation positive control",
        reply.status == 200 && reply.body.is_object(),
        format!("status={} body={}", reply.status, reply.body),
    );
    let reply = operator.get("/api/v1/actions");
    let fed_state = reply.body["actions"]
        .as_array()
        .and_then(|actions| actions.iter().find(|action| action["name"] == "fed_state"));
    checks.ok(
        "v1 action schema advertises lowercase federation states",
        reply.status == 200
            && fed_state.is_some_and(|action| {
                action["args"][0]["values"]
                    == json!([
                        "connected",
                        "degraded",
                        "fenced",
                        "isolated",
                        "maintenance",
                        "recovering"
                    ])
            }),
        format!("status={} body={}", reply.status, reply.body),
    );
    let reply = operator.post(
        "/api/v1/webauthn/begin",
        json!({"purpose":"action", "action":"fed_state", "args":{"state":"CONNECTED"}}),
    );
    checks.ok(
        "v1 uppercase federation state is rejected before touch and dispatch",
        reply.status == 400 && reply.body["error_class"] == "BAD_ARG" && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    let mut operator_counter = 1;
    for (name, args) in [
        ("fed_state", json!({"state":"degraded"})),
        ("ns_register", json!({"name":"d9-added", "class":"LOCAL"})),
        ("ns_unregister", json!({"name":"d9-added"})),
        ("node_approve", json!({"uuid":node})),
        (
            "trust_set",
            json!({"uuid":node, "state":"TRUSTED", "result":"verified"}),
        ),
        ("node_revoke", json!({"uuid":node})),
    ] {
        let reply = confirmed_v1_action(
            &operator,
            port,
            b"operator-v1",
            &mut operator_counter,
            name,
            args,
            checks,
        );
        checks.ok(
            &format!("v1 operator {name} reaches engine and succeeds"),
            reply.status == 200 && reply.body["ok"] == true,
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    let before_renew = observer
        .call(&[b"FEDERATION", b"LEASE.READ", lease.as_bytes()])
        .map_err(|e| e.to_string())?;
    let generation = match &before_renew {
        Reply::Array(fields) => match fields.get(3) {
            Some(Reply::Int(n)) => *n,
            other => return Err(format!("lease generation missing: {other:?}")),
        },
        other => return Err(format!("lease read not array: {other:?}")),
    };
    let reply = confirmed_v1_action(
        &operator,
        port,
        b"operator-v1",
        &mut operator_counter,
        "lease_renew",
        json!({"lease_id":lease, "ttl_ms":600000,
                                        "expected_generation":generation.to_string()}),
        checks,
    );
    checks.ok(
        "v1 lease holder renews through real engine",
        reply.status == 200 && reply.body["ok"] == true,
        format!("status={} body={}", reply.status, reply.body),
    );
    let after_renew = observer
        .call(&[b"FEDERATION", b"LEASE.READ", lease.as_bytes()])
        .map_err(|e| e.to_string())?;
    checks.ok("v1 holder renewal increments generation", matches!(&after_renew, Reply::Array(fields) if fields.get(3) == Some(&Reply::Int(generation + 1))),
              format!("before={before_renew:?} after={after_renew:?}"));
    let reply = confirmed_v1_action(
        &operator,
        port,
        b"operator-v1",
        &mut operator_counter,
        "lease_release",
        json!({"lease_id":lease}),
        checks,
    );
    checks.ok(
        "v1 lease holder releases through real engine",
        reply.status == 200 && reply.body["ok"] == true,
        format!("status={} body={}", reply.status, reply.body),
    );
    let released = observer
        .call(&[b"FEDERATION", b"LEASE.READ", lease.as_bytes()])
        .map_err(|e| e.to_string())?;
    checks.ok("v1 holder release changes only held lease", matches!(&released, Reply::Array(fields) if fields.get(1) == Some(&Reply::Bulk(b"released".to_vec()))),
              format!("lease={released:?}"));
    let reply = analyst.post_no_csrf("/api/v1/logout", json!({}));
    checks.ok(
        "v1 authenticated mutation requires CSRF",
        reply.status == 403 && reply.body["error_class"] == "CSRF",
        format!("status={} body={}", reply.status, reply.body),
    );
    let mut foreign_csrf = Http::new(port);
    foreign_csrf.origin = true;
    foreign_csrf.cookie = tenant.cookie.clone();
    foreign_csrf.csrf = analyst.csrf.clone();
    let reply = foreign_csrf.post("/api/v1/logout", json!({}));
    checks.ok(
        "v1 cross-session CSRF rejected",
        reply.status == 403 && reply.body["error_class"] == "CSRF",
        format!("status={} body={}", reply.status, reply.body),
    );
    let mut no_origin = Http::new(port);
    no_origin.cookie = analyst.cookie.clone();
    no_origin.csrf = analyst.csrf.clone();
    let reply = no_origin.post("/api/v1/logout", json!({}));
    checks.ok(
        "v1 mutation without same origin rejected",
        reply.status == 403 && reply.body["error_class"] == "ORIGIN",
        format!("status={} body={}", reply.status, reply.body),
    );
    let reply = analyst.post(
        "/api/v1/action",
        json!({"action":"bgsave", "args":{}, "dispatch_token":"forged"}),
    );
    checks.ok(
        "v1 forged action proof refused",
        reply.status == 403 && no_leak(&reply),
        format!("status={} body={}", reply.status, reply.body),
    );
    let begin = operator.post(
        "/api/v1/webauthn/begin",
        json!({"purpose":"action", "action":"bgsave", "args":{}}),
    );
    checks.ok(
        "v1 operator action bound to canonical command",
        begin.status == 200 && begin.body["bound_command"] == "BGSAVE",
        format!("status={} body={}", begin.status, begin.body),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let auth = SyntheticAuthenticator::new(port);
    operator_counter += 1;
    let complete = operator.post("/api/v1/webauthn/complete", json!({"purpose":"action", "command":"BGSAVE", "credential":auth.assertion(&challenge, b"operator-v1", operator_counter, None, None, false)}));
    let token = complete.body["dispatch_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v1 operator proof issues action token",
        complete.status == 200 && !token.is_empty(),
        format!("status={} body={}", complete.status, complete.body),
    );
    let cross = analyst.post(
        "/api/v1/action",
        json!({"action":"bgsave", "args":{}, "dispatch_token":token}),
    );
    checks.ok(
        "v1 cross-session action proof refused",
        cross.status == 403 && no_leak(&cross),
        format!("status={} body={}", cross.status, cross.body),
    );
    let action = operator.post(
        "/api/v1/action",
        json!({"action":"bgsave", "args":{}, "dispatch_token":token}),
    );
    checks.ok(
        "v1 operator confirmed action reaches real engine",
        action.status == 200 && action.body["ok"] == true,
        format!("status={} body={}", action.status, action.body),
    );
    let replay = operator.post(
        "/api/v1/action",
        json!({"action":"bgsave", "args":{}, "dispatch_token":token}),
    );
    checks.ok(
        "v1 confirmed action proof is single-use",
        replay.status == 403 && no_leak(&replay),
        format!("status={} body={}", replay.status, replay.body),
    );
    for path in [
        "/api/v1/overview",
        "/api/v1/log",
        "/api/v1/vector/search",
        "/api/v1/cluster/moveslots",
    ] {
        let reply = operator.get(path);
        checks.ok(
            &format!("v1 unsupported {path} cannot fake success"),
            reply.status == 501 && reply.body["error_class"] == "UNSUPPORTED",
            format!("status={} body={}", reply.status, reply.body),
        );
    }
    let ns_path = "/api/v2/federation/namespaces/page?node=0&count=64";
    let ns_pending = peer.get(ns_path);
    let ns_token = ns_pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "namespace logout probe has live principal-bound cursor",
        ns_pending.status == 200 && ns_token.len() == 43,
        format!("status={} body={}", ns_pending.status, ns_pending.body),
    );
    let ns_logout = peer.post("/api/v1/logout", json!({}));
    let ns_revoked = peer.get(&format!("{ns_path}&cursor={ns_token}"));
    checks.ok(
        "namespace cursor cannot survive logout",
        ns_logout.status == 200
            && ns_revoked.status == 401
            && ns_revoked.body["error_class"] == "NOAUTH",
        format!("logout={} revoked={}", ns_logout.body, ns_revoked.body),
    );
    let pending = relogin.get("/api/v2/zset/page?node=0&name=pub:zset&count=1");
    let ztoken = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 zset auth invalidation has live cursor",
        pending.status == 200 && ztoken.len() == 43,
        format!("{}", pending.body),
    );
    let logged_out = relogin.post("/api/v1/logout", json!({}));
    checks.ok(
        "v2 zset logout drops session",
        logged_out.status == 200,
        format!("{}", logged_out.body),
    );
    let revoked = relogin.get(&format!("{zpath}&cursor={ztoken}"));
    checks.ok(
        "v2 zset cursor cannot survive logout",
        revoked.status == 401 && revoked.body["error_class"] == "NOAUTH" && no_leak(&revoked),
        format!("{}", revoked.body),
    );
    let pending = analyst.get("/api/v2/set/page?node=0&name=pub:set&count=1");
    let token = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 set auth invalidation probe has live cursor",
        pending.status == 200 && token.len() == 43,
        format!("{}", pending.body),
    );
    let logged_out = analyst.post("/api/v1/logout", json!({}));
    checks.ok(
        "v1 logout invalidates set cursor authority",
        logged_out.status == 200,
        format!("{}", logged_out.body),
    );
    let revoked = analyst.get(&format!(
        "/api/v2/set/page?node=0&name=pub:set&count=1&cursor={token}"
    ));
    checks.ok(
        "v2 set cursor cannot survive logout",
        revoked.status == 401 && revoked.body["error_class"] == "NOAUTH" && no_leak(&revoked),
        format!("{}", revoked.body),
    );
    let reply = operator.get("/api/keys?pattern=*");
    checks.ok(
        "v1 listener refuses legacy read alias",
        reply.status == 404,
        format!("status={} body={}", reply.status, reply.body),
    );
    let pending = operator.get("/api/v2/list/page?node=0&name=pub:list&count=1");
    let token = pending.body["coverage"]["next_cursor"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    checks.ok(
        "v2 list logout probe has live cursor",
        pending.status == 200 && token.len() == 43,
        format!("{}", pending.body),
    );
    let logged_out = operator.post("/api/v1/logout", json!({}));
    checks.ok(
        "v1 logout invalidates list cursor authority",
        logged_out.status == 200,
        format!("{}", logged_out.body),
    );
    let revoked = operator.get(&format!(
        "/api/v2/list/page?node=0&name=pub:list&count=1&cursor={token}"
    ));
    checks.ok(
        "v2 list cursor cannot survive logout",
        revoked.status == 401 && revoked.body["error_class"] == "NOAUTH" && no_leak(&revoked),
        format!("{}", revoked.body),
    );
    Ok(())
}

fn check_native_auth_context(fixture_port: u16, checks: &mut Checks) {
    let connect = |(username, password): (&str, &str)| {
        let mut fleet = SessionFleet::new(
            vec![NodeSpec::parse(&format!("127.0.0.1:{fixture_port}")).unwrap()],
            username.into(),
            password.into(),
        )
        .unwrap();
        fleet.connect_seed().expect("fixture AUTH");
        fleet
    };
    let mut op = connect(OPERATOR);
    let high = op.auth_context(0, OPERATOR.0).expect("operator context");
    checks.ok(
        "native operator context preserves full u16 classification and SCI",
        high.user_id == 0
            && high.tenant_id == 0
            && high.classification == u16::MAX
            && high.sci == u16::MAX,
        format!("context={high:?}"),
    );
    for (key, expected) in [
        ("sec:natsec-brief", "SENTINEL-VALUE-9174"),
        ("sec:sci-only", "SENTINEL-VALUE-6248"),
    ] {
        let reply = op.call(0, &[b"GET", key.as_bytes()]).expect("operator GET");
        checks.ok(
            &format!("operator positive control: {key} exists in actual engine"),
            matches!(reply, Reply::Bulk(ref data) if String::from_utf8_lossy(data).contains(expected)),
            format!("reply={reply:?}"),
        );
    }
    let mut low = connect(ANALYST);
    let context = low.auth_context(0, ANALYST.0).expect("analyst context");
    checks.ok(
        "native analyst context is not elevated by factor state or operator presence",
        context.user_id == 6001
            && context.tenant_id == 0
            && context.classification == 2
            && context.sci == 0
            && context.generation > 0,
        format!("context={context:?}"),
    );
    checks.ok(
        "browser fleet refuses mismatched session username",
        low.auth_context(0, OPERATOR.0).is_err(),
        "mismatched principal",
    );
    for key in ["sec:natsec-brief", "sec:sci-only"] {
        let reply = low.call(0, &[b"GET", key.as_bytes()]).expect("analyst GET");
        checks.ok(
            &format!("actual engine low principal cannot read {key}"),
            reply == Reply::Nil,
            format!("reply={reply:?}"),
        );
    }
    let mut tenant = connect(TENANT);
    let context = tenant.auth_context(0, TENANT.0).expect("tenant context");
    checks.ok(
        "native tenant context comes from authenticated handle",
        context.user_id == 6002 && context.tenant_id == 77 && context.generation > 0,
        format!("context={context:?}"),
    );
    let own = tenant
        .call(0, &[b"GET", b"t:77/private"])
        .expect("tenant positive GET");
    checks.ok(
        "tenant-77 positive KV record exists in actual engine",
        own == Reply::Bulk(b"TENANT-PRIVATE-6412".to_vec()),
        format!("reply={own:?}"),
    );
    let mut other_tenant = connect(OTHER_TENANT);
    let context = other_tenant
        .auth_context(0, OTHER_TENANT.0)
        .expect("other tenant context");
    checks.ok(
        "other tenant's native identity is distinct",
        context.user_id == 6004 && context.tenant_id == 78,
        format!("context={context:?}"),
    );
    let denied = other_tenant
        .call_unchecked(0, &[b"GET", b"t:77/private"])
        .expect("foreign-tenant GET");
    checks.ok(
        "other tenant cannot read populated tenant-77 record",
        matches!(denied, Reply::Error { ref class, .. } if class == "NOPERM"),
        format!("reply={denied:?}"),
    );
    let names = op
        .call(0, &[b"FEDERATION", b"NS.PAGE", b"0", b"COUNT", b"1"])
        .expect("operator namespace page");
    checks.ok(
        "system namespace record exists in actual engine",
        matches!(names, Reply::Array(ref parts) if parts.len() == 2 && matches!(&parts[1], Reply::Array(items) if !items.is_empty())),
        format!("reply={names:?}"),
    );
    let denied = tenant
        .call_unchecked(0, &[b"FEDERATION", b"NS.PAGE", b"0", b"COUNT", b"1"])
        .expect("tenant namespace page");
    checks.ok(
        "native tenant cannot enumerate populated system namespace",
        matches!(denied, Reply::Error { ref class, .. } if class == "NOPERM"),
        format!("reply={denied:?}"),
    );
}

fn run(fixture_port: u16, scratch: &Path, checks: &mut Checks) -> Result<(), Failed> {
    check_native_auth_context(fixture_port, checks);
    // Each phase gets a fresh credential store: phase 1 enrolls the first
    // operator key, phase 2 must observe "no enrolled credential".
    let creds = |phase: &str| scratch.join(format!("creds-{phase}.json"));

    // ── Phase 1: DEFAULT operator-context mode (no login wall, FIDO-only
    //    mutation gate; credential from startup) ─────────────────────────
    let port = start_bridge(
        fixture_port,
        BridgeMode::Operator,
        false,
        &creds("1"),
        Some(OPERATOR.1),
        false,
    );
    let http = Http::new(port);
    let reply = http.get("/api/whoami");
    checks.ok(
        "operator-context: whoami without login",
        reply.status == 200 && reply.body["mode"] == "operator-context",
        format!("code={} body={}", reply.status, reply.body),
    );
    let reply = http.get("/api/overview");
    checks.ok(
        "operator-context: overview serves without login wall",
        reply.status == 200
            && reply.body["nodes"]
                .as_array()
                .is_some_and(|nodes| !nodes.is_empty()),
        format!("code={} body={}", reply.status, reply.body),
    );
    let reply = http.get("/api/keys?pattern=*");
    let listed = names(&reply.body);
    checks.ok(
        "operator-context reads run AS the operator (all keys)",
        CLASSIFIED_KEYS
            .iter()
            .chain(PUBLIC_KEYS.iter())
            .all(|k| listed.iter().any(|n| n == k)),
        format!("names={listed:?}"),
    );
    let reply = http.post(
        "/api/login/password",
        json!({"username": OPERATOR.0, "password": OPERATOR.1}),
    );
    checks.ok(
        "password login surface is disabled in operator mode",
        reply.status == 403 && reply.body["error_class"] == "LOGIN_DISABLED",
        format!("code={}", reply.status),
    );
    let reply = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": "forged"}),
    );
    checks.ok(
        "action without a touch-issued token refused (403)",
        reply.status == 403 && reply.body["error_class"] == "NO_DISPATCH_TOKEN",
        format!("code={} {}", reply.status, reply.body),
    );
    let reply = http.post("/api/exec", json!({"args": ["GET", "sec:natsec-brief"]}));
    checks.ok(
        "command proxy refused in operator mode",
        reply.status == 403,
        format!("{}", reply.status),
    );

    // Positive control: a touch-confirmed dispatch reaches the engine as the
    // operator and comes back as a typed result (never a gate error).
    let auth = SyntheticAuthenticator::new(port);
    let cred_id = b"\x01 synthetic-yubikey \x02".to_vec();
    let begin = http.post("/api/webauthn/begin", json!({"purpose": "enroll"}));
    checks.ok(
        "operator enrolls the first key (begin)",
        begin.status == 200,
        format!("{}", begin.body),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let complete = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "enroll", "credential": auth.attestation(&challenge, &cred_id, 1, None, None)}),
    );
    checks.ok(
        "operator enrolls the first key (complete)",
        complete.status == 200 && complete.body["ok"] == true,
        format!("{}", complete.body),
    );
    let begin = http.post(
        "/api/webauthn/begin",
        json!({"purpose": "action", "action": "bgsave", "args": {}}),
    );
    checks.ok(
        "touch-confirmed action begins",
        begin.status == 200 && begin.body["bound_command"] == "BGSAVE",
        format!("{}", begin.body),
    );
    let challenge = begin.body["publicKey"]["challenge"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let complete = http.post(
        "/api/webauthn/complete",
        json!({"purpose": "action", "command": "BGSAVE", "credential": auth.assertion(&challenge, &cred_id, 2, None, None, false)}),
    );
    checks.ok(
        "touch-confirmed action mints a dispatch token",
        complete.status == 200 && complete.body["dispatch_token"].is_string(),
        format!("{}", complete.body),
    );
    let token = complete.body["dispatch_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let dispatched = http.post(
        "/api/action",
        json!({"action": "bgsave", "args": {}, "dispatch_token": token}),
    );
    let gate_errors = [
        "NOPERM",
        "NOAUTH",
        "NO_DISPATCH_TOKEN",
        "COMMAND_MISMATCH",
        "DOWN",
        "UNREACHABLE",
    ];
    let reached_engine = dispatched.status == 200
        && (dispatched.body["ok"] == true
            || !gate_errors.contains(
                &dispatched.body["error"]["error_class"]
                    .as_str()
                    .unwrap_or(""),
            ));
    checks.ok(
        "touch-confirmed dispatch reaches the engine as the operator",
        reached_engine,
        format!("code={} body={}", dispatched.status, dispatched.body),
    );
    let replay = http.post(
        "/api/action",
        json!({"action": "bgsave", "args": {}, "dispatch_token": token}),
    );
    checks.ok(
        "dispatch token is single-use",
        replay.body["error_class"] == "NO_DISPATCH_TOKEN",
        format!("{}", replay.body),
    );

    // ── Phase 2: --require-login, WebAuthn fail-closed ──────────────────
    let port = start_bridge(
        fixture_port,
        BridgeMode::Login,
        false,
        &creds("2"),
        None,
        false,
    );
    let mut http = Http::new(port);
    let reply = login(&mut http, OPERATOR);
    checks.ok(
        "mandatory webauthn: login fails closed without credential",
        reply.status == 403 && reply.body["error_class"] == "NO_CREDENTIAL",
        format!("code={} body={}", reply.status, reply.body),
    );

    // ── Phase 3: --require-login --allow-password-only (CI mode; the
    //    password-hammering runs LAST — the engine locks the operator account
    //    server-side for 300 s after 5 failures) ──────────────────────────
    let port = start_bridge(
        fixture_port,
        BridgeMode::Login,
        true,
        &creds("3"),
        None,
        false,
    );
    let mut http = Http::new(port);
    for path in ["/api/overview", "/api/keys?pattern=*", "/api/journal"] {
        let reply = http.get(path);
        checks.ok(
            &format!("unauthenticated {path} -> 401"),
            reply.status == 401,
            format!("{}", reply.status),
        );
    }

    // -- low-clearance session --
    let reply = login(&mut http, ANALYST);
    checks.ok(
        "analyst password login ok (break-glass, single factor)",
        reply.status == 200 && reply.body["factor"] == 1,
        format!("code={} body={}", reply.status, reply.body),
    );
    for path in ["/api/thermal", "/api/fleet/thermal"] {
        let thermal = http.get(path);
        checks.ok(
            &format!("analyst {path} hides real-engine classified/SCI observation"),
            thermal.status == 200
                && thermal.body["t420"]["status"] == "MISSING_OR_DENIED"
                && !SENTINELS
                    .iter()
                    .any(|sentinel| thermal.body.to_string().contains(sentinel)),
            format!("body={}", thermal.body),
        );
    }
    let listed = names(&http.get("/api/keys?pattern=*").body);
    checks.ok(
        "analyst sees unclassified keys",
        PUBLIC_KEYS.iter().all(|k| listed.iter().any(|n| n == k)),
        format!("names={listed:?}"),
    );
    checks.ok(
        "analyst CANNOT list classified key names",
        !CLASSIFIED_KEYS
            .iter()
            .any(|k| listed.iter().any(|n| n == k)),
        format!("names={listed:?}"),
    );
    for node in ["bogus", "1", "18446744073709551616"] {
        let reply = http.get(&format!("/api/keys?node={node}&pattern=*"));
        checks.ok(
            &format!("analyst invalid keyspace node {node} fails before fan-out"),
            reply.status == 400
                && reply.body["error_class"] == "BAD_ARG"
                && !CLASSIFIED_KEYS
                    .iter()
                    .chain(SENTINELS.iter())
                    .any(|protected| reply.body.to_string().contains(protected)),
            format!("code={} body={}", reply.status, reply.body),
        );
    }
    let scoped = http.get("/api/keys?node=0&pattern=sec:*");
    checks.ok(
        "analyst seeded-node keyspace scan excludes classified and SCI keys",
        scoped.status == 200
            && names(&scoped.body).is_empty()
            && !SENTINELS
                .iter()
                .any(|sentinel| scoped.body.to_string().contains(sentinel)),
        format!("body={}", scoped.body),
    );
    for key in CLASSIFIED_KEYS {
        let reply = http.get(&format!("/api/key?name={key}"));
        let raw = reply.body.to_string();
        checks.ok(
            &format!("analyst cannot fetch classified or SCI key {key}"),
            reply.status == 200
                && reply.body["meta"]["exists"] != true
                && !SENTINELS.iter().any(|s| raw.contains(s)),
            format!("body={}", reply.body),
        );
        checks.ok(
            &format!("analyst cannot read classified or SCI metadata {key}"),
            reply.body["record_meta"]
                .as_array()
                .is_some_and(|v| v.len() == 1 && v[0].is_null()),
            format!("body={}", reply.body),
        );
    }
    for path in [
        "/api/keys?pattern=sec:*",
        "/api/records/census",
        "/api/journal",
        "/api/federation/namespaces",
        "/api/introspection/qkp",
        "/api/introspection/crl",
    ] {
        let reply = http.get(path);
        checks.ok(
            &format!("analyst {path} does not disclose classified or SCI sentinels"),
            reply.status == 200
                && !CLASSIFIED_KEYS
                    .iter()
                    .chain(SENTINELS.iter())
                    .any(|s| reply.body.to_string().contains(s)),
            format!("body={}", reply.body),
        );
    }

    // System-domain ANALYST passes the tenant gate (metadata only) — no
    // classified payload rides along.
    let reply = http.get("/api/federation/status");
    checks.ok(
        "fed status carries no classified payload",
        reply.status == 200 && !SENTINELS.iter().any(|s| reply.body.to_string().contains(s)),
        format!("body={}", reply.body),
    );

    // Tenant-scoped principal: FEDERATION.* must render NOPERM, never
    // fabricated emptiness.
    let mut tenant = Http::new(port);
    let reply = login(&mut tenant, TENANT);
    checks.ok(
        "tenant analyst login ok",
        reply.status == 200,
        format!("{}", reply.status),
    );
    let thermal = tenant.get("/api/thermal");
    checks.ok(
        "tenant thermal GET denied at real RESP namespace gate",
        thermal.status == 200
            && thermal.body["t420"]["status"] == "DENIED"
            && thermal.body["t420"]["error_class"] == "NOPERM"
            && !SENTINELS
                .iter()
                .any(|sentinel| thermal.body.to_string().contains(sentinel)),
        format!("body={}", thermal.body),
    );
    let reply = tenant.get("/api/federation/status");
    let class = reply.body["error"]["error_class"].as_str().unwrap_or("");
    checks.ok(
        "federation status relays NOPERM for tenant principal",
        reply.status == 200 && (class == "NOPERM" || class == "NOAUTH"),
        format!("body={}", reply.body),
    );
    let reply = tenant.get("/api/federation/namespaces");
    let class = reply.body["error"]["error_class"].as_str().unwrap_or("");
    checks.ok(
        "federation namespaces relays NOPERM for tenant principal",
        class == "NOPERM" || class == "NOAUTH",
        format!("body={}", reply.body),
    );
    let reply = tenant.get("/api/journal");
    checks.ok(
        "tenant journal relayed with error, no entries leak",
        reply.status == 200 && reply.body.get("entries").is_none(),
        format!(
            "body-keys={:?}",
            reply.body.as_object().map(|o| o.keys().collect::<Vec<_>>())
        ),
    );
    let listed = names(&tenant.get("/api/keys?pattern=*").body);
    checks.ok(
        "tenant analyst sees no cross-tenant classified names",
        !CLASSIFIED_KEYS
            .iter()
            .any(|k| listed.iter().any(|n| n == k)),
        format!("names={listed:?}"),
    );
    for key in CLASSIFIED_KEYS {
        let reply = tenant.get(&format!("/api/key?name={key}"));
        checks.ok(
            &format!("tenant direct classified or SCI read {key} denied without disclosure"),
            reply.status == 200
                && !SENTINELS.iter().any(|s| reply.body.to_string().contains(s))
                && reply.body["meta"]["exists"] != true
                && reply.body.get("record_meta").is_none()
                && reply.body["record_meta_error"]["error_class"] == "NOPERM",
            format!("body={}", reply.body),
        );
    }
    for path in [
        "/api/keys?pattern=sec:*",
        "/api/records/census",
        "/api/journal",
        "/api/federation/namespaces",
        "/api/introspection/qkp",
        "/api/introspection/crl",
    ] {
        let reply = tenant.get(path);
        checks.ok(
            &format!("tenant {path} does not disclose classified or SCI sentinels"),
            reply.status == 200
                && !CLASSIFIED_KEYS
                    .iter()
                    .chain(SENTINELS.iter())
                    .any(|s| reply.body.to_string().contains(s)),
            format!("body={}", reply.body),
        );
    }

    let reply = http.post(
        "/api/action",
        json!({"action": "fed_state", "args": {"state": "MAINTENANCE"}, "dispatch_token": "x"}),
    );
    checks.ok(
        "single-factor action refused (403)",
        reply.status == 403 && reply.body["error_class"] == "TWO_FACTOR_REQUIRED",
        format!("code={} body={}", reply.status, reply.body),
    );
    let reply = http.post("/api/exec", json!({"args": ["GET", "sec:natsec-brief"]}));
    checks.ok(
        "command proxy refused outright",
        reply.status == 403,
        format!("{}", reply.status),
    );
    let reply = http.post_no_csrf("/api/logout", json!({}));
    checks.ok(
        "POST without CSRF header -> 403",
        reply.status == 403 && reply.body["error_class"] == "CSRF",
        format!("{}", reply.status),
    );

    // -- positive control: operator DOES see classified keys --
    let mut hop = Http::new(port);
    let reply = login(&mut hop, OPERATOR);
    checks.ok(
        "operator login ok",
        reply.status == 200,
        format!("{} {}", reply.status, reply.body),
    );
    let listed = names(&hop.get("/api/keys?pattern=*").body);
    checks.ok(
        "operator lists classified keys (positive control)",
        CLASSIFIED_KEYS
            .iter()
            .all(|k| listed.iter().any(|n| n == k)),
        format!("names={listed:?}"),
    );
    let reply = hop.get("/api/key?name=sec:natsec-brief");
    checks.ok(
        "operator reads classified value (positive control)",
        reply.body["meta"]["exists"] == true
            && reply.body["preview"]
                .as_str()
                .is_some_and(|p| p.contains(SENTINELS[0])),
        format!("meta={}", reply.body["meta"]),
    );
    let reply = hop.get("/api/federation/status");
    let not_a_refusal = reply
        .body
        .get("error")
        .map(|error| {
            error.is_null()
                || !["NOPERM", "NOAUTH"].contains(&error["error_class"].as_str().unwrap_or(""))
        })
        .unwrap_or(true);
    checks.ok(
        "operator federation status is real data (not NOPERM)",
        reply.status == 200 && not_a_refusal,
        format!("body={}", reply.body),
    );

    // -- rate limiting: hammer bad passwords from this client --
    let bad = Http::new(port);
    let mut limited = false;
    for _ in 0..8 {
        let reply = bad.post(
            "/api/login/password",
            json!({"username": OPERATOR.0, "password": "wrong-password-x"}),
        );
        if reply.status == 429 {
            limited = true;
            break;
        }
    }
    checks.ok("login rate limiting kicks in (429)", limited, "");

    // ── W7: introspection surfaces (operator vs analyst vs tenant) ──────
    let reply = hop.get("/api/introspection/qkp");
    checks.ok(
        "operator reads QKP counters (10 values)",
        reply.status == 200
            && reply.body["values"]
                .as_array()
                .is_some_and(|v| v.len() == 10),
        format!("body={}", reply.body),
    );
    let reply = hop.get("/api/introspection/crl");
    checks.ok(
        "operator reads CRL state (3 values)",
        reply.status == 200
            && reply.body["values"]
                .as_array()
                .is_some_and(|v| v.len() == 3),
        format!("body={}", reply.body),
    );
    let reply = hop.get("/api/key?name=sec:natsec-brief");
    let rm = &reply.body["record_meta"];
    checks.ok(
        "operator sees classified record META (classif 4)",
        rm.as_array().is_some_and(|v| v.len() == 4) && rm[0] == 4,
        format!("record_meta={rm}"),
    );
    // system-domain ANALYST: introspection allowed, but RECORD.META for the
    // clearance-5 key is nil — same getter gate as values.
    let reply = http.get("/api/introspection/qkp");
    checks.ok(
        "system analyst reads QKP counters",
        reply.status == 200 && reply.body["values"].is_array(),
        format!("body={}", reply.body),
    );
    let reply = http.get("/api/key?name=sec:natsec-brief");
    let rm = &reply.body["record_meta"];
    checks.ok(
        "analyst's RECORD.META for clearance-5 key is nil (no oracle)",
        rm.as_array().is_some_and(|v| v.len() == 1) && rm[0].is_null(),
        format!("record_meta={rm}"),
    );
    // tenant-scoped principal: the whole family is NOPERM.
    let reply = tenant.get("/api/introspection/qkp");
    checks.ok(
        "tenant principal gets NOPERM on INTROSPECTION",
        reply.body["error"]["error_class"] == "NOPERM",
        format!("body={}", reply.body),
    );

    let reply = hop.get("/api/actions");
    checks.ok(
        "action schema available",
        reply.status == 200
            && reply.body["actions"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x["name"] == "moveslots")),
        format!("body={}", reply.body),
    );
    Ok(())
}

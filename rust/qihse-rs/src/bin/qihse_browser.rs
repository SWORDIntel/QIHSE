//! `qihse-browser` — the operator browser (`python -m qihse.browser` port):
//! serve the loopback web-dashboard bridge (default) or run a headless dump.
//!
//! Every byte of node data flows through authenticated controllers; the
//! process holds no ambient node credentials in login mode. Non-loopback binds
//! are refused at startup.

use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{json, Value};

use qihse_rs::python_browser::bridge::{Bridge, BridgeConfig, BridgeMode};
use qihse_rs::python_browser::fleet::{api_error, NodeSpec, SessionFleet};
use qihse_rs::python_browser::keyspace::{browse, KeyListing};
use qihse_rs::python_browser::{fleet, MAX_KEYS_PER_NODE};
use qihse_rs::qkp::QkpClientConfig;

const USAGE: &str = "usage: qihse-browser [--node HOST:PORT]... [--port N] [--bind ADDR]
                     [--extra-actions FILE] [--credentials PATH] [--require-login] [--api-v1]
                     [--thermal-node LABEL=HOST:PORT]...
                     [--password PW] [--allow-password-only] [--dashboard-dist DIR]
                     [--timeout-ms N] [--dump MODE] [--user NAME] [--pattern PATTERN]
                     [--qkp-identity-dir DIR] [--qkp-trusted-pub PEM]...
                     [--qkp-node-id LABEL] [--qkp-peer-node-id LABEL --qkp-peer-pub PEM]

QIHSE operator browser: web dashboard bridge (default) or headless dump.

  --node HOST:PORT          seed node (repeatable; the bridge only ever connects
                            to explicitly seeded nodes; defaults to
                            QIHSE_NODE0_HOST/QIHSE_NODE0_PORT)
  --thermal-node LABEL=HOST:PORT  map t420/730xd/t320 to an explicit --node seed
                            (repeatable; login-mode legacy routes only)
  --port N                  bridge listen port (default 8090; loopback only)
  --bind ADDR               loopback bind address (non-loopback is refused)
  --extra-actions FILE      operator-authored JSON allowlist extension
  --credentials PATH        WebAuthn credential store path (public keys only;
                            default browser-credentials.json)
  --api-v1                  require per-principal login for /api/v1; rejects
                            --extra-actions and --allow-password-only
  --require-login           per-principal mode: password (+WebAuthn) login per
                            session. DEFAULT is operator-context: reads run as
                            GODMODE_OP from --password/QIHSE_OPERATOR_PASSWORD
                            and only guarded actions need a FIDO touch
  --password PW             operator credential for operator-context mode
                            (default: QIHSE_OPERATOR_PASSWORD)
  --allow-password-only     with --require-login: permit single-factor logins for
                            users with no enrolled credential (break-glass;
                            fail-closed default). --no-require-webauthn is an alias
  --dashboard-dist DIR      dashboard build directory (default dashboard/dist)
  --timeout-ms N            per-round-trip deadline (default 20000; 8000 for --dump)
  --dump MODE               headless dump (no HTTP, no WebAuthn) and exit:
                            overview | cluster | federation | keys
  --user NAME               principal for --dump (default GODMODE_OP)
  --pattern PATTERN         key pattern for --dump keys (default *)

  --qkp-identity-dir DIR   qihse_keygen identity (required for QKP)
  --qkp-trusted-pub PEM    trusted server ML-DSA public PEM (repeatable)
  --qkp-node-id LABEL      signed client label (default rustctrl[PID])
  --qkp-peer-node-id LABEL exact signed server label pin (with --qkp-peer-pub)
  --qkp-peer-pub PEM       exact server signing public PEM pin (with label)
QKP requires the identity and at least one trust anchor; no cleartext fallback.
";

#[derive(Debug, Default)]
struct Options {
    nodes: Vec<String>,
    thermal_nodes: Vec<String>,
    port: Option<u16>,
    bind: Option<String>,
    extra_actions: Option<PathBuf>,
    qkp_identity_dir: Option<PathBuf>,
    qkp_trusted_pubs: Vec<PathBuf>,
    qkp_node_id: Option<String>,
    qkp_peer_node_id: Option<String>,
    qkp_peer_pub: Option<PathBuf>,
    credentials: Option<PathBuf>,
    require_login: bool,
    api_v1: bool,
    password: Option<String>,
    allow_password_only: bool,
    dump: Option<String>,
    user: Option<String>,
    pattern: Option<String>,
    dashboard_dist: Option<PathBuf>,
    timeout_ms: Option<u64>,
}

fn take(
    argv: &[String],
    index: &mut usize,
    inline: Option<String>,
    flag: &str,
) -> Result<String, String> {
    if let Some(value) = inline {
        return Ok(value);
    }
    *index += 1;
    argv.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse_args(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut index = 0;
    while index < argv.len() {
        let arg = &argv[index];
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_owned(), Some(value.to_owned())),
            None => (arg.clone(), None),
        };
        let mut value = || take(argv, &mut index, inline.clone(), &flag);
        match flag.as_str() {
            "--node" => {
                let node = value()?;
                options.nodes.push(node);
            }
            "--thermal-node" => options.thermal_nodes.push(value()?),
            "--port" => {
                let port = value()?;
                options.port = Some(
                    port.parse()
                        .map_err(|_| format!("invalid --port {port:?}"))?,
                );
            }
            "--bind" => options.bind = Some(value()?),
            "--extra-actions" => options.extra_actions = Some(PathBuf::from(value()?)),
            "--credentials" => options.credentials = Some(PathBuf::from(value()?)),
            "--password" => options.password = Some(value()?),
            "--dump" => {
                let mode = value()?;
                if !matches!(
                    mode.as_str(),
                    "overview" | "cluster" | "federation" | "keys"
                ) {
                    return Err(format!(
                        "invalid --dump {mode:?} (overview|cluster|federation|keys)"
                    ));
                }
                options.dump = Some(mode);
            }
            "--user" => options.user = Some(value()?),
            "--pattern" => options.pattern = Some(value()?),
            "--dashboard-dist" => options.dashboard_dist = Some(PathBuf::from(value()?)),
            "--timeout-ms" => {
                let timeout = value()?;
                options.timeout_ms = Some(
                    timeout
                        .parse()
                        .map_err(|_| format!("invalid --timeout-ms {timeout:?}"))?,
                );
            }
            "--qkp-identity-dir" => options.qkp_identity_dir = Some(PathBuf::from(value()?)),
            "--qkp-trusted-pub" => options.qkp_trusted_pubs.push(PathBuf::from(value()?)),
            "--qkp-node-id" => options.qkp_node_id = Some(value()?),
            "--qkp-peer-node-id" => options.qkp_peer_node_id = Some(value()?),
            "--qkp-peer-pub" => options.qkp_peer_pub = Some(PathBuf::from(value()?)),
            "--require-login" => options.require_login = true,
            "--api-v1" => options.api_v1 = true,
            "--allow-password-only" | "--no-require-webauthn" => options.allow_password_only = true,
            other => return Err(format!("unrecognized argument {other:?}")),
        }
        index += 1;
    }
    Ok(options)
}

fn qkp_options(options: &Options) -> Result<Option<QkpClientConfig>, String> {
    let requested = options.qkp_identity_dir.is_some()
        || !options.qkp_trusted_pubs.is_empty()
        || options.qkp_node_id.is_some()
        || options.qkp_peer_node_id.is_some()
        || options.qkp_peer_pub.is_some();
    if !requested {
        return Ok(None);
    }
    let identity_dir = options
        .qkp_identity_dir
        .clone()
        .ok_or("QKP requires --qkp-identity-dir")?;
    if options.qkp_trusted_pubs.is_empty()
        || options
            .qkp_trusted_pubs
            .iter()
            .any(|p| p.as_os_str().is_empty())
    {
        return Err("QKP requires nonempty --qkp-trusted-pub".into());
    }
    let peer_pin = match (&options.qkp_peer_node_id, &options.qkp_peer_pub) {
        (Some(label), Some(path)) if !label.is_empty() && label.len() <= 64 && !path.as_os_str().is_empty() =>
            Some((label.clone(), path.clone())),
        (None, None) => None,
        _ => return Err("QKP peer pin requires --qkp-peer-node-id and --qkp-peer-pub together (label <=64 bytes)".into()),
    };
    let node_id = options
        .qkp_node_id
        .clone()
        .unwrap_or_else(|| format!("rustctrl[{}]", std::process::id()));
    if node_id.is_empty()
        || node_id.len() > 64
        || node_id.contains('\0')
        || identity_dir.as_os_str().is_empty()
    {
        return Err("invalid QKP client identity or node label".into());
    }
    Ok(Some(QkpClientConfig {
        identity_dir,
        trusted_pubs: options.qkp_trusted_pubs.clone(),
        node_id,
        peer_pin,
    }))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::from(0);
    }
    let options = match parse_args(&argv) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("qihse-browser: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(options) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("qihse-browser: {message}");
            ExitCode::from(2)
        }
    }
}

fn select_operator_password(explicit: Option<String>, ambient: Option<String>) -> Option<String> {
    explicit
        .filter(|password| !password.is_empty())
        .or_else(|| ambient.filter(|password| !password.is_empty()))
}

fn run(mut options: Options) -> Result<u8, String> {
    if options.api_v1 {
        if options.extra_actions.is_some()
            || options.allow_password_only
            || options.password.is_some()
            || options.dump.is_some()
            || options.user.is_some()
            || options.pattern.is_some()
            || !options.thermal_nodes.is_empty()
        {
            return Err("--api-v1 forbids dump mode, ambient operator credentials, extra actions, thermal mappings and password-only mode".into());
        }
        options.require_login = true;
    }
    let qkp = qkp_options(&options)?;
    if options.nodes.is_empty() {
        if let (Ok(host), Ok(port)) = (
            std::env::var("QIHSE_NODE0_HOST"),
            std::env::var("QIHSE_NODE0_PORT"),
        ) {
            if !host.is_empty() && !port.is_empty() {
                options.nodes.push(format!("{host}:{port}"));
            }
        }
    }
    if options.nodes.is_empty() {
        return Err("no seed nodes: pass --node host:port (or set QIHSE_NODE0_HOST/PORT)".into());
    }
    let seeds: Vec<NodeSpec> = options
        .nodes
        .iter()
        .map(|node| NodeSpec::parse(node))
        .collect::<Result<_, _>>()
        .map_err(|error| format!("bad node address: {error}"))?;
    let thermal_nodes: Vec<(String, usize)> = options
        .thermal_nodes
        .iter()
        .map(|mapping| {
            let (label, address) = mapping
                .split_once('=')
                .ok_or("--thermal-node expects LABEL=HOST:PORT")?;
            let index = seeds
                .iter()
                .position(|seed| seed.addr() == address)
                .ok_or("--thermal-node address must match one --node seed")?;
            Ok((label.to_owned(), index))
        })
        .collect::<Result<_, &str>>()?;
    if let Some(mode) = options.dump.clone() {
        return run_dump(&options, seeds, &mode);
    }

    let operator_password = if options.api_v1 {
        None
    } else {
        select_operator_password(
            options.password.clone(),
            std::env::var("QIHSE_OPERATOR_PASSWORD").ok(),
        )
    };
    let config = BridgeConfig {
        seeds,
        thermal_nodes,
        port: options.port.unwrap_or(8090),
        bind: options.bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
        require_webauthn: true,
        allow_password_only: options.allow_password_only,
        credentials_path: options
            .credentials
            .clone()
            .unwrap_or_else(|| PathBuf::from("browser-credentials.json")),
        mode: if options.require_login {
            BridgeMode::Login
        } else {
            BridgeMode::Operator
        },
        operator_password,
        extra_actions: options.extra_actions.clone(),
        dashboard_dist: options
            .dashboard_dist
            .clone()
            .unwrap_or_else(|| PathBuf::from("dashboard/dist")),
        rp_id: "localhost".into(),
        timeout_ms: options.timeout_ms.unwrap_or(fleet::DEFAULT_TIMEOUT_MS),
        qkp,
    };
    match if options.api_v1 {
        Bridge::bind_v1(config)
    } else {
        Bridge::bind(config)
    } {
        Ok(bridge) => bridge.serve(),
        // Python's `raise SystemExit(message)` exits 1.
        Err(error) => {
            eprintln!("qihse-browser: {error}");
            Ok(1)
        }
    }
}

const MAX_DUMP_BYTES: usize = 1024 * 1024;

fn render_dump_json(value: &Value) -> Result<String, String> {
    let output = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    if output.len() > MAX_DUMP_BYTES {
        return Err("dump exceeds 1 MiB output cap; narrow the request".into());
    }
    Ok(output)
}

fn render_dump_keys(listing: &KeyListing) -> Result<String, String> {
    if let Some((node, error)) = listing.node_errors.first() {
        return Err(format!(
            "node {node} key listing failed: {}",
            api_error(error)
        ));
    }
    let mut output = String::new();
    for entry in &listing.keys {
        let line = format!("{}\t{}\n", entry.node, entry.key);
        if output
            .len()
            .checked_add(line.len())
            .is_none_or(|len| len > MAX_DUMP_BYTES)
        {
            return Err("key listing exceeds 1 MiB output cap; refine --pattern".into());
        }
        output.push_str(&line);
    }
    Ok(output)
}

/// Headless dump — scripts, CI and quick terminal status. No HTTP, no
/// WebAuthn: credentials come from `--password`/`QIHSE_OPERATOR_PASSWORD`; all
/// data still flows through authenticated controllers.
fn run_dump(options: &Options, seeds: Vec<NodeSpec>, mode: &str) -> Result<u8, String> {
    let password = select_operator_password(
        options.password.clone(),
        std::env::var("QIHSE_OPERATOR_PASSWORD").ok(),
    )
    .unwrap_or_default();
    if password.is_empty() {
        eprintln!("qihse-browser: no password: pass --password or set QIHSE_OPERATOR_PASSWORD");
        return Ok(2);
    }
    let mut fleet = SessionFleet::new(
        seeds,
        options.user.clone().unwrap_or_else(|| "GODMODE_OP".into()),
        password,
    )
    .map_err(|error| error.to_string())?
    .with_timeout(options.timeout_ms.unwrap_or(8_000))
    .with_qkp(qkp_options(options)?);
    if let Err(error) = fleet.connect_seed() {
        match render_dump_json(&json!({ "error": api_error(&error) })) {
            Ok(output) => println!("{output}"),
            Err(message) => eprintln!("qihse-browser: {message}"),
        }
        return Ok(1);
    }
    let result = match mode {
        "overview" => serde_json::to_value(fleet::snapshot(&mut fleet)),
        "cluster" => serde_json::to_value(json!({
            "topology": fleet::topology(&mut fleet),
            "owners": fleet::slot_owners(&mut fleet),
        })),
        "federation" => Ok(fleet.federation()),
        "keys" => match browse(
            &mut fleet,
            options.pattern.as_deref().unwrap_or("*"),
            None,
            MAX_KEYS_PER_NODE,
        ) {
            Ok(listing) => {
                let output = match render_dump_keys(&listing) {
                    Ok(output) => output,
                    Err(error) => {
                        eprintln!("qihse-browser: {error}");
                        return Ok(1);
                    }
                };
                print!("{output}");
                if listing.truncated {
                    eprintln!("-- truncated (cap reached; refine --pattern)");
                }
                fleet.close();
                return Ok(0);
            }
            Err(error) => {
                eprintln!("qihse-browser: {}", api_error(&error));
                return Ok(1);
            }
        },
        other => {
            eprintln!(
                "qihse-browser: unknown dump mode {other:?} (overview|cluster|federation|keys)"
            );
            return Ok(2);
        }
    };
    fleet.close();
    let value: Value = result.unwrap_or_else(
        |error| json!({ "error": { "error_class": "INTERNAL", "message": error.to_string() } }),
    );
    match render_dump_json(&value) {
        Ok(output) => {
            println!("{output}");
            Ok(0)
        }
        Err(error) => {
            eprintln!("qihse-browser: {error}");
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cli_password_falls_back_to_nonempty_environment_in_both_modes() {
        assert_eq!(
            select_operator_password(Some("".into()), Some("env-secret".into())).as_deref(),
            Some("env-secret")
        );
        assert_eq!(
            select_operator_password(Some("cli-secret".into()), Some("env-secret".into()))
                .as_deref(),
            Some("cli-secret")
        );
        assert_eq!(
            select_operator_password(Some("".into()), Some("".into())),
            None
        );
        assert_eq!(
            select_operator_password(None, Some("env-secret".into())).as_deref(),
            Some("env-secret")
        );
    }

    #[test]
    fn dump_mode_is_validated_before_seed_or_password_access() {
        for mode in ["overview", "cluster", "federation", "keys"] {
            assert_eq!(
                parse_args(&[format!("--dump={mode}")])
                    .unwrap()
                    .dump
                    .as_deref(),
                Some(mode)
            );
        }
        for args in [
            vec!["--dump=typo".into()],
            vec!["--dump".into(), "typo".into()],
        ] {
            assert!(parse_args(&args).unwrap_err().contains("invalid --dump"));
        }
        assert!(parse_args(&["--dump".into()])
            .unwrap_err()
            .contains("needs a value"));
    }

    #[test]
    fn qkp_options_require_identity_trust_and_both_pin_halves() {
        let options = parse_args(&["--qkp-trusted-pub=server.pem".into()]).unwrap();
        assert!(qkp_options(&options)
            .unwrap_err()
            .contains("--qkp-identity-dir"));
        let options = parse_args(&["--qkp-identity-dir=client".into()]).unwrap();
        assert!(qkp_options(&options)
            .unwrap_err()
            .contains("--qkp-trusted-pub"));
        let options = parse_args(&[
            "--qkp-identity-dir=client".into(),
            "--qkp-trusted-pub=server.pem".into(),
            "--qkp-peer-node-id=node".into(),
        ])
        .unwrap();
        assert!(qkp_options(&options).unwrap_err().contains("requires"));
        let options = parse_args(&[
            "--qkp-identity-dir=client".into(),
            "--qkp-trusted-pub=server.pem".into(),
            "--qkp-peer-node-id=node".into(),
            "--qkp-peer-pub=server.pem".into(),
        ])
        .unwrap();
        assert_eq!(
            qkp_options(&options).unwrap().unwrap().peer_pin.unwrap().0,
            "node"
        );
    }

    #[test]
    fn dump_keys_reports_node_errors_without_partial_output() {
        use qihse_rs::python_browser::keyspace::KeyEntry;
        use qihse_rs::python_browser::BrowserError;
        let listing = KeyListing {
            keys: vec![KeyEntry {
                node: 0,
                key: "visible".into(),
            }],
            truncated: true,
            node_errors: vec![(
                1,
                BrowserError::Server {
                    class: "NOPERM".into(),
                    message: "denied".into(),
                },
            )],
        };
        assert!(render_dump_keys(&listing).unwrap_err().contains("NOPERM"));
    }

    #[test]
    fn dump_keys_output_cap_is_enforced_before_printing() {
        use qihse_rs::python_browser::keyspace::KeyEntry;
        let listing = KeyListing {
            keys: vec![KeyEntry {
                node: 0,
                key: "x".repeat(MAX_DUMP_BYTES),
            }],
            truncated: false,
            node_errors: vec![],
        };
        assert!(render_dump_keys(&listing)
            .unwrap_err()
            .contains("output cap"));
        let small = KeyListing {
            keys: vec![KeyEntry {
                node: 1,
                key: "public".into(),
            }],
            truncated: false,
            node_errors: vec![],
        };
        assert_eq!(render_dump_keys(&small).unwrap(), "1\tpublic\n");
        assert!(
            render_dump_json(&json!({ "status": "x".repeat(MAX_DUMP_BYTES) }))
                .unwrap_err()
                .contains("output cap")
        );
        assert!(render_dump_json(&json!({ "status": "ok" }))
            .unwrap()
            .contains("ok"));
    }

    #[test]
    fn v1_cli_rejects_legacy_dump_before_network_access() {
        for extra in [
            "--dump=keys",
            "--user=GODMODE_OP",
            "--pattern=*",
            "--password=ambient",
            "--allow-password-only",
            "--extra-actions=custom.json",
        ] {
            let options = parse_args(&["--api-v1".into(), extra.into()]).unwrap();
            assert!(
                run(options).unwrap_err().contains("--api-v1 forbids"),
                "{extra}"
            );
        }
        let options = parse_args(&["--api-v1".into()]).unwrap();
        assert!(!options.require_login); // forced during run, never operator scope
    }
}

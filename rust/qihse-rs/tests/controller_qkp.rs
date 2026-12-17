//! Real local engine QKP1 authorization boundary (not an emulated handshake).
use qihse_rs::controller::{ControllerClient, ControllerConfig, Credentials, Reply};
use qihse_rs::qkp::QkpClientConfig;
use std::ffi::{c_char, CString};
use std::fs;
use std::io::BufRead;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[link(name = "qihse")]
extern "C" {
    fn qihse_pqc_keygen(dir: *const c_char) -> bool;
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_ports() -> (u16, u16) {
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        first.local_addr().unwrap().port(),
        second.local_addr().unwrap().port(),
    )
}
fn keygen(dir: &Path) {
    fs::create_dir(dir).unwrap();
    let path = CString::new(dir.to_str().unwrap()).unwrap();
    assert!(unsafe { qihse_pqc_keygen(path.as_ptr()) });
}
fn config(port: u16, identity: &Path, server_pub: &Path) -> ControllerConfig {
    let mut config = ControllerConfig::new(
        "127.0.0.1",
        port,
        Credentials::Password {
            username: "GODMODE_OP".into(),
            password: "RustQkpPass1234!".into(),
        },
    );
    config.timeout = Duration::from_secs(20);
    config.qkp = Some(QkpClientConfig {
        identity_dir: identity.to_path_buf(),
        trusted_pubs: vec![server_pub.to_path_buf()],
        node_id: "rust-test-client".into(),
        peer_pin: Some(("rust-test-server".into(), server_pub.to_path_buf())),
    });
    config
}

#[test]
fn low_clearance_cannot_disclose_classified_data_over_qkp() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let fixture = repo.join("tests/rust_controller_qkp_fixture");
    assert!(
        fixture.is_file(),
        "build the negative fixture with make test-controller-qkp"
    );
    let root = repo
        .join("build")
        .join(format!("rust-qkp-low-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let srv = root.join("server");
    let cli = root.join("client");
    let data = root.join("data");
    keygen(&srv);
    keygen(&cli);
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let log = fs::File::create(root.join("fixture.log")).unwrap();
    let mut server = Server(
        Command::new(fixture)
            .arg(&srv)
            .arg(cli.join("qihse_dsa_pub.pem"))
            .arg(&data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line.trim().parse().unwrap_or_else(|_| {
        panic!(
            "fixture startup failed; see {}",
            root.join("fixture.log").display()
        )
    });
    let mut low = config(port, &cli, &srv.join("qihse_dsa_pub.pem"));
    low.credentials = Credentials::Password {
        username: "rust_qkp_low".into(),
        password: "LowRustQkpPass123!".into(),
    };
    let mut client = ControllerClient::connect(&low).expect("low principal AUTH over QKP");
    assert_eq!(
        client.call(&[b"GET", b"rust:qkp:secret"]).unwrap(),
        Reply::Nil,
        "direct key lookup must not disclose classified bytes"
    );
    let keys = client.call(&[b"KEYS", b"rust:qkp:*"]).unwrap();
    assert!(
        !format!("{keys:?}").contains("rust:qkp:secret"),
        "enumeration leaked classified key"
    );
    assert_eq!(client.call(&[b"GET", b"rust:qkp:sci"]).unwrap(), Reply::Nil);
    assert!(
        !format!("{:?}", client.call(&[b"KEYS", b"rust:qkp:*"]).unwrap()).contains("rust:qkp:sci"),
        "enumeration leaked SCI key"
    );
    let mut tenant = low.clone();
    tenant.credentials = Credentials::Password {
        username: "rust_qkp_tenant".into(),
        password: "TenantRustQkpPass123!".into(),
    };
    let mut tenant = ControllerClient::connect(&tenant).expect("tenant AUTH over QKP");
    let tenant_bus = tenant.call(&[b"INTROSPECTION", b"BUS"]);
    assert!(
        tenant_bus.is_err(),
        "tenant must not inspect system BUS: {tenant_bus:?}"
    );
    drop(tenant);
    let mut high = ControllerClient::connect(&config(port, &cli, &srv.join("qihse_dsa_pub.pem")))
        .expect("system operator AUTH over QKP");
    assert!(
        matches!(high.call(&[b"GET", b"rust:qkp:secret"]).unwrap(), Reply::Bulk(bytes) if bytes == b"RUST-QKP-HIGH-SECRET")
    );
    assert!(
        matches!(high.call(&[b"GET", b"rust:qkp:sci"]).unwrap(), Reply::Bulk(bytes) if bytes == b"RUST-QKP-SCI-SECRET")
    );
    let bus = high
        .call(&[b"INTROSPECTION", b"BUS"])
        .expect("system BUS available");
    assert!(
        matches!(bus, Reply::Array(values) if values.len() == 12 && values.iter().all(|value| matches!(value, Reply::Int(n) if *n >= 0)))
    );
    drop(high);
    drop(client);
    drop(server);
    // Keep the private audit/data fixture and its log for diagnosis.
}

#[test]
fn real_qkp_pins_auth_and_negative_peers() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let daemon = repo.join("qihse-cluster-daemon");
    assert!(
        daemon.is_file(),
        "build local engine first: make qihse-cluster-daemon"
    );
    let root = repo
        .join("build")
        .join(format!("rust-controller-qkp-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let srv = root.join("server");
    let cli = root.join("client");
    let rogue = root.join("rogue");
    keygen(&srv);
    keygen(&cli);
    keygen(&rogue);
    let srv_pub = srv.join("qihse_dsa_pub.pem");
    let cli_pub = cli.join("qihse_dsa_pub.pem");
    let rogue_pub = rogue.join("qihse_dsa_pub.pem");
    let (port, bus) = free_ports();
    let log = fs::File::create(root.join("daemon.log")).unwrap();
    let mut server = Server(
        Command::new(daemon)
            .args([
                "--index",
                "0",
                "--bind",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--bus-port",
                &bus.to_string(),
                "--dir",
                srv.to_str().unwrap(),
                "--operator-password",
                "RustQkpPass1234!",
                "--pqc-identity-dir",
                srv.to_str().unwrap(),
                "--pqc-node-id",
                "rust-test-server",
                "--pqc-trusted-pub",
                srv_pub.to_str().unwrap(),
                "--pqc-trusted-pub",
                cli_pub.to_str().unwrap(),
                "--pqc-require",
            ])
            .env("QIHSE_DATA_DIR", &srv)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < deadline && server.0.try_wait().unwrap().is_none(),
            "local engine startup failed; see {}",
            root.join("daemon.log").display()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut client =
        ControllerClient::connect(&config(port, &cli, &srv_pub)).expect("pinned QKP AUTH");
    assert!(client
        .call(&[b"SET", b"rust-qkp-test", b"sealed-only"])
        .unwrap()
        .is_ok());
    assert!(
        matches!(client.call(&[b"GET", b"rust-qkp-test"]).unwrap(), Reply::Bulk(data) if data == b"sealed-only")
    );

    // Server rejects the untrusted client even though that client trusts H1.
    assert!(ControllerClient::connect(&config(port, &rogue, &srv_pub)).is_err());
    // No trust anchor is not an invitation to cleartext or TOFU.
    let mut unpinned = config(port, &cli, &srv_pub);
    unpinned.qkp.as_mut().unwrap().trusted_pubs.clear();
    assert!(ControllerClient::connect(&unpinned).is_err());
    let mut wrong_trust = config(port, &cli, &srv_pub);
    wrong_trust.qkp.as_mut().unwrap().trusted_pubs = vec![rogue_pub.clone()];
    assert!(ControllerClient::connect(&wrong_trust).is_err());
    let mut wrong_label = config(port, &cli, &srv_pub);
    wrong_label
        .qkp
        .as_mut()
        .unwrap()
        .peer_pin
        .as_mut()
        .unwrap()
        .0 = "impostor".into();
    assert!(ControllerClient::connect(&wrong_label).is_err());
    let mut wrong_pub = config(port, &cli, &srv_pub);
    wrong_pub.qkp.as_mut().unwrap().peer_pin.as_mut().unwrap().1 = rogue_pub;
    assert!(ControllerClient::connect(&wrong_pub).is_err());

    #[cfg(feature = "python-port")]
    {
        let binary = env!("CARGO_BIN_EXE_qihse-browser");
        let base = [
            "--dump",
            "keys",
            "--node",
            &format!("127.0.0.1:{port}"),
            "--password",
            "RustQkpPass1234!",
            "--qkp-identity-dir",
            cli.to_str().unwrap(),
            "--qkp-trusted-pub",
            srv_pub.to_str().unwrap(),
            "--qkp-peer-node-id",
            "rust-test-server",
        ];
        let ok = Command::new(binary)
            .args(base)
            .args(["--qkp-peer-pub", srv_pub.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "sealed CLI failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let rogue_pin = rogue.join("qihse_dsa_pub.pem");
        let denied = Command::new(binary)
            .args(base)
            .args(["--qkp-peer-pub", rogue_pin.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            !denied.status.success(),
            "mismatched CLI pin must be refused"
        );
    }

    drop(client);
    drop(server);
    // Keep the private audit fixture and daemon log for diagnosis.
}

#[cfg(feature = "python-port")]
#[test]
fn seeded_qkp_fleet_keeps_principals_pins_and_transport_boundaries() {
    use qihse_rs::python_browser::fleet::{
        moved_retarget, AuthenticatedFleet, NodeSpec, SessionFleet,
    };

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let fixture = repo.join("tests/rust_controller_qkp_fixture");
    assert!(
        fixture.is_file(),
        "build the real engine fixture with make tests/rust_controller_qkp_fixture"
    );
    let root = repo
        .join("build")
        .join(format!("rust-qkp-fleet-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let server_dir = root.join("server");
    let client_dir = root.join("client");
    let rogue_dir = root.join("rogue");
    keygen(&server_dir);
    keygen(&client_dir);
    keygen(&rogue_dir);
    let server_pub = server_dir.join("qihse_dsa_pub.pem");
    let client_pub = client_dir.join("qihse_dsa_pub.pem");
    let mut servers = Vec::new();
    let mut seeds = Vec::new();
    for index in 0..2 {
        let data = root.join(format!("data-{index}"));
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        let log = fs::File::create(root.join(format!("fixture-{index}.log"))).unwrap();
        let mut server = Server(
            Command::new(&fixture)
                .arg(&server_dir)
                .arg(&client_pub)
                .arg(&data)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(log)
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        std::io::BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port: u16 = line.trim().parse().unwrap_or_else(|_| {
            panic!(
                "fixture {index} startup failed; see {}",
                root.join(format!("fixture-{index}.log")).display()
            )
        });
        seeds.push(NodeSpec::parse(&format!("127.0.0.1:{port}")).unwrap());
        servers.push(server);
    }
    let qkp = config(seeds[0].port, &client_dir, &server_pub).qkp.unwrap();
    let mut operator = SessionFleet::new(
        seeds.clone(),
        "GODMODE_OP".into(),
        "RustQkpPass1234!".into(),
    )
    .unwrap()
    .with_qkp(Some(qkp.clone()));
    assert_eq!(operator.connect_seed().unwrap(), 0);
    for index in 0..2 {
        assert!(
            matches!(operator.call(index, &[b"GET", b"rust:qkp:secret"]).unwrap(),
            Reply::Bulk(bytes) if bytes == b"RUST-QKP-HIGH-SECRET")
        );
    }
    let mut low = SessionFleet::new(
        seeds.clone(),
        "rust_qkp_low".into(),
        "LowRustQkpPass123!".into(),
    )
    .unwrap()
    .with_qkp(Some(qkp.clone()));
    assert_eq!(low.connect_seed().unwrap(), 0);
    for index in 0..2 {
        assert_eq!(
            low.call(index, &[b"GET", b"rust:qkp:secret"]).unwrap(),
            Reply::Nil
        );
        let keys = low.call(index, &[b"KEYS", b"rust:qkp:*"]).unwrap();
        assert!(!format!("{keys:?}").contains("rust:qkp:secret"));
    }
    let mut invalid = SessionFleet::new(
        seeds.clone(),
        "rust_qkp_low".into(),
        "incorrect password".into(),
    )
    .unwrap()
    .with_qkp(Some(qkp.clone()));
    assert!(
        matches!(
            invalid.connect_seed(),
            Err(qihse_rs::python_browser::BrowserError::Server { .. })
        ),
        "AUTH refusal must remain a server denial, not fail over"
    );
    assert!(
        invalid.is_closed(),
        "AUTH refusal must close the fleet, not fail over"
    );

    let mut wrong_pin = qkp.clone();
    wrong_pin.peer_pin.as_mut().unwrap().1 = rogue_dir.join("qihse_dsa_pub.pem");
    for seed in &seeds {
        let mut pinned = SessionFleet::new(
            vec![seed.clone()],
            "GODMODE_OP".into(),
            "RustQkpPass1234!".into(),
        )
        .unwrap()
        .with_qkp(Some(wrong_pin.clone()));
        assert!(
            pinned.connect_seed().is_err(),
            "each seed must enforce the signing-key pin"
        );
    }

    // A topology-advertised address is not a seed, even when it is loopback.
    let unseeded = TcpListener::bind("127.0.0.1:0").unwrap();
    unseeded.set_nonblocking(true).unwrap();
    let advertised = unseeded.local_addr().unwrap();
    assert_eq!(moved_retarget(&seeds, &format!("1234 {advertised}")), None);
    assert_eq!(
        moved_retarget(&seeds, &format!("1234 {}", seeds[1].addr())),
        Some(1)
    );
    // The mock-fleet redirect tests exercise the no-dial branch; the real daemon does not emit MOVED.

    let mut plaintext = config(seeds[0].port, &client_dir, &server_pub);
    plaintext.qkp = None;
    plaintext.timeout = Duration::from_secs(2);
    assert!(
        ControllerClient::connect(&plaintext).is_err(),
        "PQC-required fixture rejects plaintext AUTH"
    );
    // A failed sealed handshake must not silently reconnect using plaintext.
    let mut no_trust = config(seeds[0].port, &client_dir, &server_pub);
    no_trust.qkp.as_mut().unwrap().trusted_pubs.clear();
    assert!(ControllerClient::connect(&no_trust).is_err());
    drop(low);
    drop(operator);
    drop(servers);
    // Retain private data/audit directories and fixture logs for the operator.
}

//! Rust-only QIHSE mesh discovery helper.
//! P1: encrypted multicast candidate observation only. Does NOT perform MEET,
//! TLS handshakes, enrollment, replication, client API dispatch or CT actions.
use openssl::rand::rand_bytes;
use qihse_mesh::{
    create_discovery_key, load_discovery_key, random_id, seal, system_time_ms, Beacon,
    CandidateGate, NonceSequence, DEFAULT_GROUP, DEFAULT_PORT, MAX_DATAGRAM,
};
use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant};

const ANNOUNCE_BASE: Duration = Duration::from_secs(10);
const CANDIDATE_LIMIT: usize = 256;

fn usage() -> &'static str {
    "Usage:\n  qihse-mesh-discovery keygen --key-file FILE\n  qihse-mesh-discovery run --key-file FILE --cluster-id UUID-HEX32 --interface IPV4 --fed-port PORT [--epoch N]\n\nP1 observe-only: UDP multicast QDISC1 with AES-256-GCM; no authorization, MEET or writes.\nThe key file is exactly 32 raw bytes, chmod 0600, never the operator password.\nBound to a specific configured LAN interface address; no implicit interface scan.\n"
}

#[derive(Debug)]
struct Config {
    key_file: PathBuf,
    cluster_id: [u8; 16],
    interface: Ipv4Addr,
    fed_port: u16,
    epoch: u32,
}
fn uuid_hex(s: &str) -> Option<[u8; 16]> {
    let mut value = [0u8; 16];
    let bytes = s.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    for (i, slot) in value.iter_mut().enumerate() {
        *slot = digit(bytes[2 * i])? << 4 | digit(bytes[2 * i + 1])?;
    }
    if value == [0; 16] {
        None
    } else {
        Some(value)
    }
}
fn parse_options(
    args: impl Iterator<Item = String>,
) -> std::result::Result<HashMap<String, String>, String> {
    let args: Vec<String> = args.collect();
    if args.len() % 2 != 0 {
        return Err("each option requires a value".into());
    }
    let mut options = HashMap::new();
    for pair in args.chunks_exact(2) {
        let key = &pair[0];
        if !matches!(
            key.as_str(),
            "--key-file" | "--cluster-id" | "--interface" | "--fed-port" | "--epoch"
        ) {
            return Err(format!("unknown option: {key}"));
        }
        if pair[1].is_empty() || options.insert(key.clone(), pair[1].clone()).is_some() {
            return Err(format!("duplicate or empty option: {key}"));
        }
    }
    Ok(options)
}
fn parse_run(opts: &HashMap<String, String>) -> std::result::Result<Config, String> {
    let required = |k: &str| opts.get(k).ok_or_else(|| format!("missing {k}"));
    let key_file = PathBuf::from(required("--key-file")?);
    let cluster_id =
        uuid_hex(required("--cluster-id")?).ok_or("cluster ID must be 32 nonzero hex digits")?;
    let interface = Ipv4Addr::from_str(required("--interface")?)
        .map_err(|_| "interface must be a literal IPv4 address")?;
    if !interface.is_private() || interface.is_loopback() {
        return Err(
            "interface must be a LAN IPv4 address (multicast is not Internet discovery)".into(),
        );
    }
    let fed_port = required("--fed-port")?
        .parse::<u16>()
        .map_err(|_| "invalid federation port")?;
    if fed_port == 0 {
        return Err("federation port must be nonzero".into());
    }
    let epoch = opts
        .get("--epoch")
        .map(String::as_str)
        .unwrap_or("1")
        .parse::<u32>()
        .map_err(|_| "invalid epoch")?;
    if epoch == 0 {
        return Err("epoch must be nonzero".into());
    }
    Ok(Config {
        key_file,
        cluster_id,
        interface,
        fed_port,
        epoch,
    })
}
fn jitter() -> Result<Duration, Box<dyn Error>> {
    let mut b = [0u8; 2];
    rand_bytes(&mut b)?;
    Ok(Duration::from_millis((u16::from_be_bytes(b) % 1001) as u64))
}
fn run(cfg: Config) -> Result<(), Box<dyn Error>> {
    let key = load_discovery_key(&cfg.key_file)?;
    let own_boot = random_id()?;
    let mut gate = CandidateGate::new(cfg.cluster_id, cfg.epoch, key, own_boot)?;
    let mut nonces = NonceSequence::new()?;
    // On Linux, bind to the multicast GROUP, not INADDR_ANY. Join only the
    // explicitly permitted interface. A separate socket transmits with this
    // interface's source address, TTL=1, never a broadcast scan.
    let recv = UdpSocket::bind(SocketAddrV4::new(DEFAULT_GROUP, DEFAULT_PORT))?;
    recv.join_multicast_v4(&DEFAULT_GROUP, &cfg.interface)?;
    recv.set_read_timeout(Some(Duration::from_millis(250)))?;
    let send = UdpSocket::bind(SocketAddrV4::new(cfg.interface, 0))?;
    send.set_multicast_ttl_v4(1)?;
    send.set_multicast_loop_v4(false)?;

    let mut buf = [0u8; MAX_DATAGRAM];
    let mut observed: HashMap<std::net::SocketAddr, Instant> = HashMap::new();
    let mut announce_at = Instant::now();
    eprintln!(
        "QDISC1 listen {}:{} interface {} epoch {} (observe-only; no admission)",
        DEFAULT_GROUP, DEFAULT_PORT, cfg.interface, cfg.epoch
    );

    loop {
        let now = Instant::now();
        if now >= announce_at {
            let (nonce, sequence) = nonces.next_nonce()?;
            let beacon = Beacon {
                cluster_id: cfg.cluster_id,
                boot_id: own_boot,
                advert_id: random_id()?,
                fed_port: cfg.fed_port,
                ttl_seconds: 30,
                sequence,
                sent_ms: system_time_ms()?,
            };
            let wire = seal(&key, cfg.epoch, nonce, &beacon)?;
            if let Err(e) = send.send_to(&wire, SocketAddrV4::new(DEFAULT_GROUP, DEFAULT_PORT)) {
                // LAN loss must not stop the local database. This helper retries;
                // it cannot cause QIHSE itself to fail a local read or write.
                eprintln!("QDISC1 multicast send unavailable: {e}");
            }
            announce_at = now + ANNOUNCE_BASE + jitter()?;
        }
        match recv.recv_from(&mut buf) {
            Ok((len, src)) => {
                let now_ms = system_time_ms()?;
                match gate.receive(src, &buf[..len], now_ms) {
                    Ok(Some(candidate)) => {
                        let now = Instant::now();
                        observed.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
                        if !observed.contains_key(&candidate.endpoint) {
                            if observed.len() >= CANDIDATE_LIMIT {
                                continue;
                            }
                            observed.insert(candidate.endpoint, now);
                            eprintln!(
                                "QDISC1 untrusted candidate {} (TTL {}s) — not admitted",
                                candidate.endpoint, candidate.ttl_seconds
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {} // hostile/replay/malformed datagrams: silent bounded drops
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => return Err(Box::new(e)),
        }
    }
}
fn main() {
    let mut args = env::args().skip(1);
    let cmd = args.next();
    let outcome: Result<(), Box<dyn Error>> = (|| {
        let opts = parse_options(args).map_err(|e| format!("{e}\n{}", usage()))?;
        match cmd.as_deref() {
            Some("keygen") => {
                if opts.len() != 1 {
                    return Err(usage().into());
                }
                let file = opts.get("--key-file").ok_or(usage())?;
                create_discovery_key(&PathBuf::from(file))?;
                println!("QDISC1 key written with 0600 permissions; distribute via authorized secret provisioning");
                Ok(())
            }
            Some("run") => run(parse_run(&opts).map_err(|e| format!("{e}\n{}", usage()))?),
            _ => Err(usage().into()),
        }
    })();
    if let Err(e) = outcome {
        eprintln!("{e}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_explicit_interface_and_cluster() {
        let mut o = HashMap::new();
        o.insert("--key-file".into(), "./k".into());
        o.insert(
            "--cluster-id".into(),
            "00112233445566778899aabbccddeeff".into(),
        );
        o.insert("--interface".into(), "192.168.0.25".into());
        o.insert("--fed-port".into(), "17100".into());
        assert!(parse_run(&o).is_ok());
        o.insert("--interface".into(), "127.0.0.1".into());
        assert!(parse_run(&o).is_err());
        o.insert("--interface".into(), "8.8.8.8".into());
        assert!(parse_run(&o).is_err());
        o.insert("--interface".into(), "192.168.0.25".into());
        o.insert(
            "--cluster-id".into(),
            "00000000000000000000000000000000".into(),
        );
        assert!(parse_run(&o).is_err());
        // UTF-8 input must reject, never panic on a non-character boundary.
        o.insert(
            "--cluster-id".into(),
            "é111111111111111111111111111111".into(),
        );
        assert!(parse_run(&o).is_err());
    }
    #[test]
    fn reject_duplicates_unknown_options() {
        assert!(parse_options(
            ["--epoch".into(), "1".into(), "--epoch".into(), "2".into()].into_iter()
        )
        .is_err());
        assert!(parse_options(["--password".into(), "bad".into()].into_iter()).is_err());
    }
}

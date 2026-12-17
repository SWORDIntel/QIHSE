//! QDISC1: encrypted *candidate hints*, NEVER cluster admission.
//!
//! This module deliberately has no database, membership, QKP, MEET, slot,
//! replication or principal mutation dependency. A successfully decrypted
//! beacon only tells a caller that an endpoint MIGHT be worth authenticating
//! over the existing federation mTLS trust path in a later phase.
//!
//! QDISC1 uses OpenSSL AES-256-GCM, not the legacy QIHSE XOR/HMAC bus veil.
//! It is a group-key confidentiality layer, NOT individual-node identity.
//! P1 is observe-only: no connection or other write is performed.

use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, Crypter, Mode};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod control;
pub mod membership;
#[cfg(feature = "native-federation")]
pub mod native;
pub mod peer;
pub mod placement;
pub mod provisioning;
pub mod reconcile;
pub mod rollout;

pub const MAGIC: [u8; 4] = *b"QDS1";
pub const VERSION: u8 = 1;
pub const TYPE_BEACON: u8 = 1;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 24;
pub const PAYLOAD_LEN: usize = 64;
pub const FRAME_LEN: usize = HEADER_LEN + PAYLOAD_LEN + TAG_LEN;
pub const MAX_DATAGRAM: usize = 1200;
pub const MAX_BEACON_TTL_S: u16 = 60;
pub const MAX_CLOCK_AGE_MS: u64 = 90_000;
pub const MAX_CLOCK_FUTURE_MS: u64 = 15_000;
pub const MAX_REPLAY_ENTRIES: usize = 1024;
pub const DEFAULT_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 42);
pub const DEFAULT_PORT: u16 = 17142;

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Crypto(openssl::error::ErrorStack),
    Io(io::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid QDISC1 packet/configuration: {s}"),
            Self::Crypto(e) => write!(f, "QDISC1 cryptography error: {e}"),
            Self::Io(e) => write!(f, "QDISC1 I/O error: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<openssl::error::ErrorStack> for Error {
    fn from(e: openssl::error::ErrorStack) -> Self {
        Self::Crypto(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Raw 32-byte key: no passwords, hex parsing, fallback or operator-password reuse.
/// Reject symlinks, shared links, non-regular files and group/world-readable files.
pub fn load_discovery_key(path: &Path) -> Result<[u8; KEY_LEN]> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.permissions().mode() & 0o077 != 0 {
        return Err(Error::Invalid(
            "key must be a private, regular, single-link file",
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(Error::Invalid("key owner must be root or the running user"));
    }
    if meta.len() != KEY_LEN as u64 {
        return Err(Error::Invalid("key must contain exactly 32 raw bytes"));
    }
    let mut key = [0u8; KEY_LEN];
    file.read_exact(&mut key)?;
    Ok(key)
}

/// Explicit provisioning helper; refuses to overwrite an existing identity key.
pub fn create_discovery_key(path: &Path) -> Result<()> {
    let mut key = [0u8; KEY_LEN];
    rand_bytes(&mut key)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let result = file.write_all(&key).and_then(|_| file.sync_all());
    key.fill(0);
    if let Err(e) = result {
        // Do not leave a truncated secret that could later be misprovisioned.
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(Error::Io(e));
    }
    Ok(())
}

pub fn system_time_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("wall clock before Unix epoch"))?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Invalid("clock overflow"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Beacon {
    pub cluster_id: [u8; 16],
    /// Random ephemeral per-start marker; NEVER an enrolled identity.
    pub boot_id: [u8; 16],
    /// Random per-advertisement marker to avoid publishing a stable node ID.
    pub advert_id: [u8; 16],
    pub fed_port: u16,
    pub ttl_seconds: u16,
    pub sequence: u32,
    pub sent_ms: u64,
}
impl Beacon {
    fn encode(&self) -> [u8; PAYLOAD_LEN] {
        let mut p = [0u8; PAYLOAD_LEN];
        p[..16].copy_from_slice(&self.cluster_id);
        p[16..32].copy_from_slice(&self.boot_id);
        p[32..48].copy_from_slice(&self.advert_id);
        p[48..50].copy_from_slice(&self.fed_port.to_be_bytes());
        p[50..52].copy_from_slice(&self.ttl_seconds.to_be_bytes());
        p[52..56].copy_from_slice(&self.sequence.to_be_bytes());
        p[56..64].copy_from_slice(&self.sent_ms.to_be_bytes());
        p
    }
    fn decode(p: &[u8]) -> Result<Self> {
        if p.len() != PAYLOAD_LEN {
            return Err(Error::Invalid("payload size"));
        }
        let mut cluster_id = [0u8; 16];
        let mut boot_id = [0u8; 16];
        let mut advert_id = [0u8; 16];
        cluster_id.copy_from_slice(&p[..16]);
        boot_id.copy_from_slice(&p[16..32]);
        advert_id.copy_from_slice(&p[32..48]);
        let b = Self {
            cluster_id,
            boot_id,
            advert_id,
            fed_port: u16::from_be_bytes([p[48], p[49]]),
            ttl_seconds: u16::from_be_bytes([p[50], p[51]]),
            sequence: u32::from_be_bytes(p[52..56].try_into().unwrap()),
            sent_ms: u64::from_be_bytes(p[56..64].try_into().unwrap()),
        };
        if b.cluster_id == [0; 16]
            || b.boot_id == [0; 16]
            || b.advert_id == [0; 16]
            || b.fed_port == 0
            || b.ttl_seconds == 0
            || b.ttl_seconds > MAX_BEACON_TTL_S
        {
            return Err(Error::Invalid("invalid identifier, port or TTL"));
        }
        Ok(b)
    }
}

/// Collision-resistant nonces: random 64-bit per-process prefix + 32-bit
/// monotonically increasing sequence. Refuses counter rollover.
pub struct NonceSequence {
    prefix: [u8; 8],
    next: u32,
}
impl NonceSequence {
    pub fn new() -> Result<Self> {
        let mut prefix = [0u8; 8];
        rand_bytes(&mut prefix)?;
        Ok(Self { prefix, next: 0 })
    }
    pub fn next_nonce(&mut self) -> Result<([u8; NONCE_LEN], u32)> {
        if self.next == u32::MAX {
            return Err(Error::Invalid("nonce sequence exhausted"));
        }
        self.next += 1;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&self.prefix);
        nonce[8..].copy_from_slice(&self.next.to_be_bytes());
        Ok((nonce, self.next))
    }
}

pub fn random_id() -> Result<[u8; 16]> {
    let mut id = [0u8; 16];
    rand_bytes(&mut id)?;
    Ok(id)
}

fn cipher() -> Cipher {
    Cipher::aes_256_gcm()
}

/// Seal one fixed-size beacon. Header is authenticated AAD, and the nonce is
/// inside it. The group key is never an individual identity credential.
pub fn seal(
    key: &[u8; KEY_LEN],
    epoch: u32,
    nonce: [u8; NONCE_LEN],
    b: &Beacon,
) -> Result<[u8; FRAME_LEN]> {
    if epoch == 0
        || b.fed_port == 0
        || b.ttl_seconds == 0
        || b.ttl_seconds > MAX_BEACON_TTL_S
        || b.cluster_id == [0; 16]
        || b.boot_id == [0; 16]
        || b.advert_id == [0; 16]
    {
        return Err(Error::Invalid("invalid beacon fields"));
    }
    if u32::from_be_bytes(nonce[8..].try_into().unwrap()) != b.sequence || b.sequence == 0 {
        return Err(Error::Invalid("nonce sequence mismatch"));
    }
    let mut out = [0u8; FRAME_LEN];
    out[..4].copy_from_slice(&MAGIC);
    out[4] = VERSION;
    out[5] = TYPE_BEACON;
    out[6..10].copy_from_slice(&epoch.to_be_bytes());
    out[10..22].copy_from_slice(&nonce);
    out[22..24].copy_from_slice(&(PAYLOAD_LEN as u16).to_be_bytes());

    let mut enc = Crypter::new(cipher(), Mode::Encrypt, key, Some(&nonce))?;
    enc.pad(false);
    enc.aad_update(&out[..HEADER_LEN])?;
    let plaintext = b.encode();
    let mut ciphertext = [0u8; PAYLOAD_LEN + 16];
    let mut n = enc.update(&plaintext, &mut ciphertext)?;
    n += enc.finalize(&mut ciphertext[n..])?;
    if n != PAYLOAD_LEN {
        return Err(Error::Invalid("unexpected GCM length"));
    }
    out[HEADER_LEN..HEADER_LEN + PAYLOAD_LEN].copy_from_slice(&ciphertext[..PAYLOAD_LEN]);
    enc.get_tag(&mut out[HEADER_LEN + PAYLOAD_LEN..])?;
    Ok(out)
}

pub struct Opened {
    pub beacon: Beacon,
    pub nonce: [u8; NONCE_LEN],
    pub epoch: u32,
}

/// Authenticated decryption only; do not persist or act on the returned hint
/// without the separate replay, source-policy and mTLS authority gates.
pub fn open(
    key: &[u8; KEY_LEN],
    expected_epoch: u32,
    expected_cluster: [u8; 16],
    wire: &[u8],
    now_ms: u64,
) -> Result<Opened> {
    if wire.len() != FRAME_LEN || wire.len() > MAX_DATAGRAM {
        return Err(Error::Invalid("frame length"));
    }
    if wire[..4] != MAGIC || wire[4] != VERSION || wire[5] != TYPE_BEACON {
        return Err(Error::Invalid("magic/version/type"));
    }
    let epoch = u32::from_be_bytes(wire[6..10].try_into().unwrap());
    if epoch != expected_epoch || epoch == 0 {
        return Err(Error::Invalid("unknown discovery key epoch"));
    }
    let declared = u16::from_be_bytes([wire[22], wire[23]]) as usize;
    if declared != PAYLOAD_LEN {
        return Err(Error::Invalid("ciphertext length mismatch"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&wire[10..22]);
    let mut dec = Crypter::new(cipher(), Mode::Decrypt, key, Some(&nonce))?;
    dec.pad(false);
    dec.aad_update(&wire[..HEADER_LEN])?;
    dec.set_tag(&wire[HEADER_LEN + PAYLOAD_LEN..])?;
    let mut plaintext = [0u8; PAYLOAD_LEN + 16];
    let mut n = dec.update(&wire[HEADER_LEN..HEADER_LEN + PAYLOAD_LEN], &mut plaintext)?;
    n += dec.finalize(&mut plaintext[n..])?; // invalid tag must refuse
    if n != PAYLOAD_LEN {
        return Err(Error::Invalid("plaintext size"));
    }
    let b = Beacon::decode(&plaintext[..PAYLOAD_LEN])?;
    plaintext.fill(0);
    if b.cluster_id != expected_cluster {
        return Err(Error::Invalid("foreign cluster"));
    }
    if b.sequence == 0 || nonce[8..] != b.sequence.to_be_bytes() {
        return Err(Error::Invalid("nonce/counter mismatch"));
    }
    if b.sent_ms > now_ms.saturating_add(MAX_CLOCK_FUTURE_MS)
        || now_ms.saturating_sub(b.sent_ms) > MAX_CLOCK_AGE_MS
        || now_ms.saturating_sub(b.sent_ms) > u64::from(b.ttl_seconds) * 1000
    {
        return Err(Error::Invalid("stale or future beacon"));
    }
    Ok(Opened {
        beacon: b,
        nonce,
        epoch,
    })
}

/// No trust fields or administrative actions exist in this type by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub endpoint: SocketAddr,
    pub observed_at_ms: u64,
    pub ttl_seconds: u16,
}

/// Strict observe-only ingress; never makes outbound connections or writes data.
pub struct CandidateGate {
    cluster_id: [u8; 16],
    epoch: u32,
    key: [u8; KEY_LEN],
    own_boot: [u8; 16],
    replay: HashMap<(u32, [u8; NONCE_LEN]), Instant>,
    window_started: Instant,
    window_count: u32,
}
impl CandidateGate {
    pub fn new(
        cluster_id: [u8; 16],
        epoch: u32,
        key: [u8; KEY_LEN],
        own_boot: [u8; 16],
    ) -> Result<Self> {
        if cluster_id == [0; 16] || own_boot == [0; 16] || epoch == 0 {
            return Err(Error::Invalid("missing cluster, epoch or boot ID"));
        }
        Ok(Self {
            cluster_id,
            epoch,
            key,
            own_boot,
            replay: HashMap::new(),
            window_started: Instant::now(),
            window_count: 0,
        })
    }
    pub fn receive(
        &mut self,
        src: SocketAddr,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<Option<Candidate>> {
        if wire.len() > MAX_DATAGRAM {
            return Err(Error::Invalid("oversized datagram"));
        }
        let ip = match src.ip() {
            IpAddr::V4(v4) if v4.is_private() && !v4.is_loopback() => v4,
            _ => return Err(Error::Invalid("source not an approved LAN IPv4 address")),
        };
        let now = Instant::now();
        if now.duration_since(self.window_started) >= Duration::from_secs(1) {
            self.window_started = now;
            self.window_count = 0;
        }
        if self.window_count >= 64 {
            return Err(Error::Invalid("ingress rate limit"));
        }
        self.window_count += 1;
        let opened = open(&self.key, self.epoch, self.cluster_id, wire, now_ms)?;
        if opened.beacon.boot_id == self.own_boot {
            return Ok(None);
        }
        self.replay.retain(|_, timestamp| {
            now.duration_since(*timestamp) < Duration::from_secs(MAX_BEACON_TTL_S as u64)
        });
        let token = (opened.epoch, opened.nonce);
        if self.replay.contains_key(&token) {
            return Err(Error::Invalid("replayed nonce"));
        }
        if self.replay.len() >= MAX_REPLAY_ENTRIES {
            return Err(Error::Invalid("replay table full"));
        }
        self.replay.insert(token, now);
        // No advertised destination IP is trusted. The kernel-observed source
        // provides the only candidate address; the port remains a mere hint.
        Ok(Some(Candidate {
            endpoint: SocketAddr::new(IpAddr::V4(ip), opened.beacon.fed_port),
            observed_at_ms: now_ms,
            ttl_seconds: opened.beacon.ttl_seconds,
        }))
    }
}
impl Drop for CandidateGate {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(now: u64) -> (Beacon, [u8; KEY_LEN], [u8; NONCE_LEN]) {
        (
            Beacon {
                cluster_id: [1; 16],
                boot_id: [2; 16],
                advert_id: [3; 16],
                fed_port: 17401,
                ttl_seconds: 30,
                sequence: 1,
                sent_ms: now,
            },
            [9; KEY_LEN],
            [0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 1],
        )
    }
    #[test]
    fn roundtrip_gcm_aad_and_tamper() {
        let (b, key, nonce) = sample(1_700_000_000_000);
        let frame = seal(&key, 7, nonce, &b).unwrap();
        assert_eq!(frame.len(), FRAME_LEN);
        assert_eq!(open(&key, 7, [1; 16], &frame, b.sent_ms).unwrap().beacon, b);
        for index in [0, 4, 5, 7, 11, 22, 24, 45, FRAME_LEN - 1] {
            let mut changed = frame;
            changed[index] ^= 1;
            assert!(
                open(&key, 7, [1; 16], &changed, b.sent_ms).is_err(),
                "tamper at {index}"
            );
        }
        assert!(open(&[8; KEY_LEN], 7, [1; 16], &frame, b.sent_ms).is_err());
        assert!(open(&key, 8, [1; 16], &frame, b.sent_ms).is_err());
        assert!(open(&key, 7, [4; 16], &frame, b.sent_ms).is_err());
        assert!(open(&key, 7, [1; 16], &frame, b.sent_ms + MAX_CLOCK_AGE_MS + 1).is_err());
        assert!(open(&key, 7, [1; 16], &frame, b.sent_ms + 30_001).is_err());
        assert!(open(
            &key,
            7,
            [1; 16],
            &frame,
            b.sent_ms - MAX_CLOCK_FUTURE_MS - 1
        )
        .is_err());
        assert!(open(&key, 7, [1; 16], &frame[..FRAME_LEN - 1], b.sent_ms).is_err());
    }
    #[test]
    fn deterministic_aes_gcm_interop_vector() {
        // Independently generated with AESGCM(key).encrypt(nonce, payload, header)
        // using the 24-byte QDISC1 header as AAD and 64-byte exact payload.
        // Locks down network byte order, offset and 16-byte tag placement.
        let (beacon, key, nonce) = sample(1_700_000_000_000);
        let frame = seal(&key, 7, nonce, &beacon).unwrap();
        let hex = frame.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex,
            concat!(
                "514453310101000000070001020304050607000000010040",
                "d3ab61e51c691d6a244ae7f8462c72427dbe9627e6e19b15d41f29cdebd5992f",
                "63270cc0d8f738e2776f4c728ca7fd2ba98a101068f5d7f6331269c0deeb2cc0",
                "fc5f0fe63db53925e942c3e03736dc2c"
            )
        );
    }
    #[test]
    fn observe_only_replay_deny_self_and_lan_filter() {
        let (b, key, nonce) = sample(1_700_000_000_000);
        let frame = seal(&key, 7, nonce, &b).unwrap();
        let mut gate = CandidateGate::new([1; 16], 7, key, [5; 16]).unwrap();
        let src = SocketAddr::from(([192, 168, 1, 42], 60000));
        let candidate = gate.receive(src, &frame, b.sent_ms).unwrap().unwrap();
        assert_eq!(
            candidate.endpoint,
            SocketAddr::from(([192, 168, 1, 42], 17401))
        );
        assert!(gate.receive(src, &frame, b.sent_ms).is_err());
        let mut other = CandidateGate::new([1; 16], 7, key, [5; 16]).unwrap();
        assert!(other
            .receive(SocketAddr::from(([127, 0, 0, 1], 60000)), &frame, b.sent_ms)
            .is_err());
        assert!(other
            .receive(SocketAddr::from(([8, 8, 8, 8], 60000)), &frame, b.sent_ms)
            .is_err());
        let mut self_gate = CandidateGate::new([1; 16], 7, key, b.boot_id).unwrap();
        assert!(self_gate.receive(src, &frame, b.sent_ms).unwrap().is_none());
    }
    #[test]
    fn rejects_zero_fields_and_nonce_mismatch() {
        let (mut b, key, nonce) = sample(1_700_000_000_000);
        b.fed_port = 0;
        assert!(seal(&key, 7, nonce, &b).is_err());
        b.fed_port = 17401;
        b.ttl_seconds = 61;
        assert!(seal(&key, 7, nonce, &b).is_err());
        b.ttl_seconds = 30;
        b.sequence = 2;
        assert!(seal(&key, 7, nonce, &b).is_err());
    }
    #[test]
    fn nonce_generator_increments() {
        let mut seq = NonceSequence::new().unwrap();
        let (a, sa) = seq.next_nonce().unwrap();
        let (b, sb) = seq.next_nonce().unwrap();
        assert_eq!(sa, 1);
        assert_eq!(sb, 2);
        assert_ne!(a, b);
        assert_eq!(&a[..8], &b[..8]);
    }
    #[test]
    fn rejects_permissive_keyfile() {
        use std::fs;
        let mut name = [0u8; 8];
        rand_bytes(&mut name).unwrap();
        let path =
            std::env::temp_dir().join(format!("qihse-qdisc-key-{}", u64::from_be_bytes(name)));
        fs::write(&path, [1u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_discovery_key(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_discovery_key(&path).unwrap(), [1u8; 32]);
        fs::remove_file(path).unwrap();
    }
}

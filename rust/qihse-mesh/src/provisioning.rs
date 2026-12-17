//! P5: read-only, fail-closed provisioning preflight in Rust.
//!
//! The federation CA's private key and enrollment decisions remain outside
//! QIHSE. This module cannot approve a pending identity, mint a node cert,
//! rotate the CRL, create a distributed user, or write a deployment secret.

use crate::{load_discovery_key, Error};
use openssl::asn1::Asn1Time;
use openssl::pkey::PKey;
use openssl::sha::sha384;
use openssl::x509::{X509NameRef, X509};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MANIFEST_MAGIC: &str = "QIHSE-MESH-ENROLLMENT-V1";
pub const MAX_MANIFEST_BYTES: usize = 4096;
pub const MAX_CERT_BYTES: usize = 16384;
pub const MAX_KEY_BYTES: usize = 16384;

#[derive(Clone, Debug)]
pub struct EnrollmentConfig {
    pub cluster: [u8; 16],
    pub node: [u8; 16],
    pub epoch: u64,
    pub interface: Ipv4Addr,
    pub federation_port: u16,
    pub ca_cert: PathBuf,
    pub ca_fingerprint: [u8; 48],
    pub node_cert: PathBuf,
    pub node_key: PathBuf,
    pub discovery_key: PathBuf,
}
#[derive(Debug)]
pub enum PreflightError {
    Invalid(&'static str),
    Io(std::io::Error),
    Crypto(openssl::error::ErrorStack),
}
impl std::fmt::Display for PreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid enrollment: {s}"),
            Self::Io(e) => write!(f, "enrollment I/O: {e}"),
            Self::Crypto(e) => write!(f, "enrollment X509: {e}"),
        }
    }
}
impl std::error::Error for PreflightError {}
impl From<std::io::Error> for PreflightError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<openssl::error::ErrorStack> for PreflightError {
    fn from(e: openssl::error::ErrorStack) -> Self {
        Self::Crypto(e)
    }
}
impl From<Error> for PreflightError {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => Self::Io(e),
            Error::Crypto(e) => Self::Crypto(e),
            Error::Invalid(s) => Self::Invalid(s),
        }
    }
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let x = s.as_bytes();
    if x.len() != N * 2 {
        return None;
    }
    fn dec(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let mut out = [0; N];
    for i in 0..N {
        out[i] = (dec(x[2 * i])? << 4) | dec(x[2 * i + 1])?;
    }
    Some(out)
}
fn path_value(s: &str) -> Option<PathBuf> {
    if s.is_empty() || s.len() > 1024 || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(PathBuf::from(s))
}
/// Strict key=value parser; unknown/duplicate lines, malformed UUIDs,
/// embedded control bytes and defaults for authorization fields are refused.
pub fn parse_enrollment(bytes: &[u8]) -> Result<EnrollmentConfig, PreflightError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(PreflightError::Invalid("manifest size"));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| PreflightError::Invalid("manifest UTF-8"))?;
    let mut iter = s.lines();
    if iter.next() != Some(MANIFEST_MAGIC) {
        return Err(PreflightError::Invalid("manifest magic"));
    }
    let mut f = HashMap::<&str, &str>::new();
    for line in iter {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or(PreflightError::Invalid("bad field"))?;
        if !matches!(
            k,
            "cluster"
                | "node"
                | "epoch"
                | "interface"
                | "federation_port"
                | "ca_cert"
                | "ca_fingerprint"
                | "node_cert"
                | "node_key"
                | "discovery_key"
        ) || v.is_empty()
            || f.insert(k, v).is_some()
        {
            return Err(PreflightError::Invalid("unknown/duplicate field"));
        }
    }
    let required = |k: &str| {
        f.get(k)
            .copied()
            .ok_or(PreflightError::Invalid("missing field"))
    };
    let cluster =
        parse_hex::<16>(required("cluster")?).ok_or(PreflightError::Invalid("cluster hex"))?;
    let node = parse_hex::<16>(required("node")?).ok_or(PreflightError::Invalid("node hex"))?;
    let ca_fingerprint = parse_hex::<48>(required("ca_fingerprint")?)
        .ok_or(PreflightError::Invalid("CA fingerprint hex"))?;
    let epoch = required("epoch")?
        .parse::<u64>()
        .map_err(|_| PreflightError::Invalid("epoch"))?;
    let interface = required("interface")?
        .parse::<Ipv4Addr>()
        .map_err(|_| PreflightError::Invalid("interface address"))?;
    let federation_port = required("federation_port")?
        .parse::<u16>()
        .map_err(|_| PreflightError::Invalid("federation port"))?;
    if cluster == [0; 16]
        || node == [0; 16]
        || ca_fingerprint == [0; 48]
        || epoch == 0
        || federation_port == 0
        || !interface.is_private()
        || interface.is_loopback()
    {
        return Err(PreflightError::Invalid(
            "unconfigured trust domain or endpoint",
        ));
    }
    Ok(EnrollmentConfig {
        cluster,
        node,
        epoch,
        interface,
        federation_port,
        ca_fingerprint,
        ca_cert: path_value(required("ca_cert")?).ok_or(PreflightError::Invalid("CA path"))?,
        node_cert: path_value(required("node_cert")?)
            .ok_or(PreflightError::Invalid("cert path"))?,
        node_key: path_value(required("node_key")?)
            .ok_or(PreflightError::Invalid("node key path"))?,
        discovery_key: path_value(required("discovery_key")?)
            .ok_or(PreflightError::Invalid("discovery key path"))?,
    })
}
fn read_bounded(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>, PreflightError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.len() as usize > limit || m.len() == 0 {
        return Err(PreflightError::Invalid("invalid file size/type/link count"));
    }
    if private
        && (m.permissions().mode() & 0o077 != 0
            || (m.uid() != unsafe { libc::geteuid() } && m.uid() != 0))
    {
        return Err(PreflightError::Invalid("private key permissions/ownership"));
    }
    let mut b = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut b)?;
    if b.len() > limit {
        return Err(PreflightError::Invalid("file grew while read"));
    }
    Ok(b)
}
fn node_cn(node: [u8; 16]) -> String {
    let h = node.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        "QIHSE node {}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}
fn node_subject_matches(
    subject: &X509NameRef,
    node: [u8; 16],
) -> Result<Option<bool>, openssl::error::ErrorStack> {
    let mut names = subject.entries_by_nid(openssl::nid::Nid::COMMONNAME);
    let Some(name) = names.next() else {
        return Ok(None);
    };
    Ok(Some(
        names.next().is_none() && name.data().to_string()? == node_cn(node),
    ))
}
#[derive(Debug)]
pub struct PreflightReport {
    pub node: [u8; 16],
    pub cluster: [u8; 16],
    pub epoch: u64,
    pub federation_port: u16,
    pub interface: Ipv4Addr,
}
/// Verify an ALREADY issued node certificate and its local private key.
/// This does not query the live QIHSE enrollment registry or the current CRL:
/// both are mandatory in P2 at each authenticated session.
pub fn preflight(c: &EnrollmentConfig) -> Result<PreflightReport, PreflightError> {
    // Validate the independent discovery group key before attempting network.
    let _key = load_discovery_key(&c.discovery_key)?;
    let ca = X509::from_pem(&read_bounded(&c.ca_cert, MAX_CERT_BYTES, false)?)?;
    let node = X509::from_pem(&read_bounded(&c.node_cert, MAX_CERT_BYTES, false)?)?;
    let ca_pub = ca.public_key()?;
    if !ca.verify(&ca_pub)? || !node.verify(&ca_pub)? {
        return Err(PreflightError::Invalid("CA/node certificate signature"));
    }
    let raw_pub = ca_pub.raw_public_key()?;
    if sha384(&raw_pub) != c.ca_fingerprint {
        return Err(PreflightError::Invalid("CA public-key pin mismatch"));
    }
    if node.issuer_name().to_der()? != ca.subject_name().to_der()? {
        return Err(PreflightError::Invalid("wrong certificate issuer"));
    }
    let now = Asn1Time::days_from_now(0)?;
    if ca.not_before().compare(&now)? == std::cmp::Ordering::Greater
        || ca.not_after().compare(&now)? != std::cmp::Ordering::Greater
        || node.not_before().compare(&now)? == std::cmp::Ordering::Greater
        || node.not_after().compare(&now)? != std::cmp::Ordering::Greater
    {
        return Err(PreflightError::Invalid("expired/not-yet-valid certificate"));
    }
    if !node_subject_matches(node.subject_name(), c.node)?
        .ok_or(PreflightError::Invalid("missing node CN"))?
    {
        return Err(PreflightError::Invalid("node certificate UUID mismatch"));
    }
    let serial = node
        .serial_number()
        .to_bn()?
        .to_dec_str()?
        .to_string()
        .parse::<u64>()
        .map_err(|_| PreflightError::Invalid("certificate serial"))?;
    if serial
        != c.epoch
            .checked_add(1)
            .ok_or(PreflightError::Invalid("epoch overflow"))?
    {
        return Err(PreflightError::Invalid(
            "certificate enrollment epoch mismatch",
        ));
    }
    let private_bytes = read_bounded(&c.node_key, MAX_KEY_BYTES, true)?;
    let private = PKey::private_key_from_pem(&private_bytes)?;
    if !node.public_key()?.public_eq(&private) {
        return Err(PreflightError::Invalid(
            "node private key does not match certificate",
        ));
    }
    Ok(PreflightReport {
        node: c.node,
        cluster: c.cluster,
        epoch: c.epoch,
        federation_port: c.federation_port,
        interface: c.interface,
    })
}
/// Read the manifest without following a symlink; its contents are paths and
/// fingerprints, not passwords or the CA private key.
pub fn read_enrollment(path: &Path) -> Result<EnrollmentConfig, PreflightError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() as usize > MAX_MANIFEST_BYTES {
        return Err(PreflightError::Invalid("manifest type/size"));
    }
    let mut bytes = Vec::new();
    f.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    parse_enrollment(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> String {
        format!("{MANIFEST_MAGIC}\ncluster={}\nnode={}\nepoch=5\ninterface=192.168.1.30\nfederation_port=17401\nca_cert=./ca.pem\nca_fingerprint={}\nnode_cert=./node.pem\nnode_key=./node.key\ndiscovery_key=./qdisc.key\n",
            "01".repeat(16),"02".repeat(16),"03".repeat(48))
    }
    #[test]
    fn valid_manifest_and_strict_unknown_duplicate_refusal() {
        let s = sample();
        let c = parse_enrollment(s.as_bytes()).unwrap();
        assert_eq!(c.epoch, 5);
        assert_eq!(c.federation_port, 17401);
        assert!(parse_enrollment(format!("{s}epoch=6\n").as_bytes()).is_err());
        assert!(parse_enrollment(format!("{s}admin=true\n").as_bytes()).is_err());
        assert!(parse_enrollment(s.replace("192.168.1.30", "8.8.8.8").as_bytes()).is_err());
        assert!(parse_enrollment(s.replace("epoch=5", "epoch=0").as_bytes()).is_err());
        assert!(parse_enrollment(s.replace("node=02", "node=é2").as_bytes()).is_err());
    }
    #[test]
    fn uuid_subject_name_is_stable() {
        let expected = node_cn([0x11; 16]);
        assert_eq!(expected, "QIHSE node 11111111-1111-1111-1111-111111111111");
        let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
        subject
            .append_entry_by_nid(openssl::nid::Nid::COMMONNAME, &expected)
            .unwrap();
        assert_eq!(
            node_subject_matches(&subject.build(), [0x11; 16]).unwrap(),
            Some(true)
        );
        let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
        subject
            .append_entry_by_nid(
                openssl::nid::Nid::COMMONNAME,
                &format!("{expected}\0other-node"),
            )
            .unwrap();
        assert_eq!(
            node_subject_matches(&subject.build(), [0x11; 16]).unwrap(),
            Some(false)
        );
        let subject = openssl::x509::X509NameBuilder::new().unwrap().build();
        assert_eq!(node_subject_matches(&subject, [0x11; 16]).unwrap(), None);
    }
}

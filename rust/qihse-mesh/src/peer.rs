//! P2: a discovery candidate is not a node identity or authority.
//!
//! A connector MUST complete existing QIHSE mutual TLS validation and return
//! an enrolled/revocation-checked peer identity. The concrete C bridge lives
//! in native.rs under the opt-in native-federation feature. The supervisor
//! does not issue database operations, trust enrollments, MEET or slot updates.

use crate::Candidate;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_IN_FLIGHT: usize = 4;
pub const MAX_PENDING_ENDPOINTS: usize = 128;
const BASE_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 16]);
impl NodeId {
    pub fn new(bytes: [u8; 16]) -> Option<Self> {
        if bytes == [0; 16] {
            None
        } else {
            Some(Self(bytes))
        }
    }
    pub fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeTrust {
    Trusted,
    TrustedDegraded,
    LocalOnly,
    Quarantined,
    Revoked,
    Unknown,
}
impl RuntimeTrust {
    pub fn federation_read(self) -> bool {
        matches!(self, Self::Trusted | Self::TrustedDegraded)
    }
    pub fn federation_write(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenPeer {
    pub node: NodeId,
    pub trust: RuntimeTrust,
}

/// The only way into an admitted peer. Evidence MUST come from certificate
/// verification against the existing federation CA, fingerprint-to-enrollment
/// lookup, CRL and runtime trust. The concrete native bridge performs these.
///
/// Backend implementations are in the trusted computing base and must be
/// reviewed; a hand-written/mock backend is suitable only in unit tests.
pub trait VerifiedLink {
    fn verified_peer(&self) -> Result<ProvenPeer, PeerError>;
    /// Re-reads current enrollment and runtime trust. Called before each
    /// future privileged stream/operation, not only at connection setup.
    fn recheck(&mut self) -> Result<ProvenPeer, PeerError>;
}

/// A backend must not interpret a successful TCP or unauthenticated TLS
/// connection as a proven peer.
pub trait FederationConnector {
    type Link: VerifiedLink;
    fn connect_verified(
        &mut self,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Link, PeerError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerError {
    UntrustedHint,
    Backoff,
    Capacity,
    Transport,
    Unverified,
    WrongNode,
    Revoked,
}
impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PeerError {}

/// This handle intentionally has no generic data/query method. P3/P4 must
/// separately bind a current principal and namespace policy before acting.
pub struct AdmittedPeer<L: VerifiedLink> {
    identity: NodeId,
    endpoint: SocketAddr,
    transport: L,
}
impl<L: VerifiedLink> AdmittedPeer<L> {
    pub fn identity(&self) -> NodeId {
        self.identity
    }
    /// The actual destination whose TLS peer identity was verified.
    /// Never treat an address supplied by third-party gossip as this binding.
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    #[cfg(feature = "native-federation")]
    pub(crate) fn transport_mut(&mut self) -> &mut L {
        &mut self.transport
    }
    pub fn current_trust(&mut self) -> Result<RuntimeTrust, PeerError> {
        let current = self.transport.recheck()?;
        if current.node != self.identity {
            return Err(PeerError::WrongNode);
        }
        if !current.trust.federation_read() {
            return Err(PeerError::Revoked);
        }
        Ok(current.trust)
    }
}

/// Bounded reconnect budget; a hostile beacon cannot force an unbounded
/// outbound scan or consume local database workers indefinitely.
pub struct CandidateDialBudget {
    attempts: HashMap<SocketAddr, (u8, Instant)>,
}
impl Default for CandidateDialBudget {
    fn default() -> Self {
        Self::new()
    }
}
impl CandidateDialBudget {
    pub fn new() -> Self {
        Self {
            attempts: HashMap::new(),
        }
    }
    pub fn ready(&mut self, endpoint: SocketAddr, now: Instant) -> bool {
        self.attempts
            .get(&endpoint)
            .map(|(_, until)| now >= *until)
            .unwrap_or(true)
    }
    pub fn failed(&mut self, endpoint: SocketAddr, now: Instant) -> Result<(), PeerError> {
        if !self.attempts.contains_key(&endpoint) && self.attempts.len() >= MAX_PENDING_ENDPOINTS {
            return Err(PeerError::Capacity);
        }
        let exp = self.attempts.get(&endpoint).map(|(n, _)| *n).unwrap_or(0);
        let seconds = (BASE_BACKOFF.as_secs() << exp.min(5)).min(MAX_BACKOFF.as_secs());
        self.attempts.insert(
            endpoint,
            (exp.saturating_add(1), now + Duration::from_secs(seconds)),
        );
        Ok(())
    }
    pub fn succeeded(&mut self, endpoint: SocketAddr) {
        self.attempts.remove(&endpoint);
    }
}

fn valid_candidate(candidate: &Candidate) -> bool {
    if candidate.ttl_seconds == 0 || candidate.ttl_seconds > 60 || candidate.endpoint.port() == 0 {
        return false;
    }
    match candidate.endpoint.ip() {
        IpAddr::V4(ip) => {
            (ip.is_private() && !ip.is_loopback())
                || (ip.is_loopback() && cfg!(all(test, mesh_native_fixture)))
        }
        IpAddr::V6(_) => false, // P2 IPv4 only, matching QDISC1 v1
    }
}

/// A QDISC1 candidate is a dial hint and must pass *all* of these gates.
/// Application authorization remains a separate future P3/P4 operation.
pub fn authenticate_candidate<B: FederationConnector>(
    backend: &mut B,
    hint: &Candidate,
    our_node: NodeId,
) -> Result<AdmittedPeer<B::Link>, PeerError> {
    if !valid_candidate(hint) {
        return Err(PeerError::UntrustedHint);
    }
    let mut transport = backend.connect_verified(hint.endpoint, CONNECT_TIMEOUT)?;
    let proved = transport.verified_peer()?;
    if proved.node == our_node {
        return Err(PeerError::WrongNode);
    }
    if !proved.trust.federation_read() {
        return Err(PeerError::Revoked);
    }
    let current = transport.recheck()?;
    if current.node != proved.node {
        return Err(PeerError::WrongNode);
    }
    if !current.trust.federation_read() {
        return Err(PeerError::Revoked);
    }
    Ok(AdmittedPeer {
        identity: proved.node,
        endpoint: hint.endpoint,
        transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Clone)]
    struct FakeLink {
        node: NodeId,
        trust: RuntimeTrust,
        next: RuntimeTrust,
    }
    impl VerifiedLink for FakeLink {
        fn verified_peer(&self) -> Result<ProvenPeer, PeerError> {
            Ok(ProvenPeer {
                node: self.node,
                trust: self.trust,
            })
        }
        fn recheck(&mut self) -> Result<ProvenPeer, PeerError> {
            Ok(ProvenPeer {
                node: self.node,
                trust: self.next,
            })
        }
    }
    struct FakeConnector {
        template: FakeLink,
        calls: AtomicUsize,
    }
    impl FederationConnector for FakeConnector {
        type Link = FakeLink;
        fn connect_verified(&mut self, _: SocketAddr, _: Duration) -> Result<FakeLink, PeerError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.template.clone())
        }
    }
    fn hint() -> Candidate {
        Candidate {
            endpoint: "192.168.4.9:17401".parse().unwrap(),
            observed_at_ms: 1,
            ttl_seconds: 30,
        }
    }
    #[test]
    fn a_hint_never_authenticates_itself() {
        let mut b = FakeConnector {
            template: FakeLink {
                node: NodeId::new([2; 16]).unwrap(),
                trust: RuntimeTrust::Trusted,
                next: RuntimeTrust::Trusted,
            },
            calls: AtomicUsize::new(0),
        };
        let mut h = hint();
        h.endpoint = "8.8.8.8:17401".parse().unwrap();
        assert!(matches!(
            authenticate_candidate(&mut b, &h, NodeId::new([1; 16]).unwrap()),
            Err(PeerError::UntrustedHint)
        ));
        assert_eq!(b.calls.load(Ordering::SeqCst), 0);
        let mut ok =
            authenticate_candidate(&mut b, &hint(), NodeId::new([1; 16]).unwrap()).unwrap();
        assert_eq!(ok.identity().as_bytes(), [2; 16]);
        assert_eq!(ok.current_trust().unwrap(), RuntimeTrust::Trusted);
    }
    #[test]
    #[cfg(not(mesh_native_fixture))]
    fn production_candidates_reject_loopback_before_dial() {
        let mut b = FakeConnector {
            template: FakeLink {
                node: NodeId::new([2; 16]).unwrap(),
                trust: RuntimeTrust::Trusted,
                next: RuntimeTrust::Trusted,
            },
            calls: AtomicUsize::new(0),
        };
        let mut h = hint();
        h.endpoint = "127.0.0.1:17401".parse().unwrap();
        assert!(matches!(
            authenticate_candidate(&mut b, &h, NodeId::new([1; 16]).unwrap()),
            Err(PeerError::UntrustedHint)
        ));
        assert_eq!(b.calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn revocation_and_unknown_peer_fail_closed() {
        for state in [
            RuntimeTrust::Revoked,
            RuntimeTrust::Unknown,
            RuntimeTrust::Quarantined,
            RuntimeTrust::LocalOnly,
        ] {
            let mut b = FakeConnector {
                template: FakeLink {
                    node: NodeId::new([2; 16]).unwrap(),
                    trust: RuntimeTrust::Trusted,
                    next: state,
                },
                calls: AtomicUsize::new(0),
            };
            assert!(matches!(
                authenticate_candidate(&mut b, &hint(), NodeId::new([1; 16]).unwrap()),
                Err(PeerError::Revoked)
            ));
        }
    }
    #[test]
    fn reject_self_and_limit_retry_state() {
        let mut b = FakeConnector {
            template: FakeLink {
                node: NodeId::new([1; 16]).unwrap(),
                trust: RuntimeTrust::Trusted,
                next: RuntimeTrust::Trusted,
            },
            calls: AtomicUsize::new(0),
        };
        assert!(matches!(
            authenticate_candidate(&mut b, &hint(), NodeId::new([1; 16]).unwrap()),
            Err(PeerError::WrongNode)
        ));
        let now = Instant::now();
        let mut backoff = CandidateDialBudget::new();
        assert!(backoff.ready(hint().endpoint, now));
        backoff.failed(hint().endpoint, now).unwrap();
        assert!(!backoff.ready(hint().endpoint, now));
        backoff.succeeded(hint().endpoint);
        assert!(backoff.ready(hint().endpoint, now));
    }
}

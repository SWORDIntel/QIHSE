//! P3: authenticated *observations* of enrolled federation peers.
//! An observation NEVER creates a voter, enrollment, trust grant, authority
//! epoch or cluster slot. Approved membership is sourced from QIHSE's durable
//! scoped trust registry, not from network gossip or this cache.

use crate::control::{ConfirmedPeer, ControlError, Envelope, Kind};
use crate::peer::{NodeId, VerifiedLink};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const MAX_OBSERVED_PEERS: usize = 256;
pub const MAX_PEER_IDS: usize = 64;
const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub cluster: [u8; 16],
    pub enrolled_epoch: u64,
    pub read_federation: bool,
    pub write_federation: bool,
    /// Never inferred from read/write permission, network discovery or
    /// capabilities; actual voter membership belongs to scoped consensus.
    pub voter: bool,
}

/// Implement against the CURRENT durable signed/enrolled federation identity
/// and grant store. NULL user, unknown node, stale/revoked epoch and missing
/// scope must fail closed; do not implement using a gossip map or a cached
/// certificate-only admission decision.
pub trait GrantRegistry {
    fn current_grant(&self, node: NodeId) -> Option<Grant>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipError {
    Control,
    NotEnrolled,
    Scope,
    WrongCluster,
    Stale,
    Endpoint,
    Capacity,
}
impl From<ControlError> for MembershipError {
    fn from(_: ControlError) -> Self {
        Self::Control
    }
}
impl std::fmt::Display for MembershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for MembershipError {}

#[derive(Clone, Debug)]
pub struct Observation {
    pub node: NodeId,
    pub endpoint: SocketAddr,
    pub epoch: u64,
    pub generation: u64,
    pub last_seen: Instant,
    pub capabilities: u32,
}

/// This is an ephemeral endpoint cache. It is intentionally impossible to
/// write to the enrolled identity registry or to modify cluster routing here.
pub struct MembershipView {
    cluster: [u8; 16],
    observations: HashMap<NodeId, Observation>,
}
impl MembershipView {
    pub fn new(cluster: [u8; 16]) -> Option<Self> {
        if cluster == [0; 16] {
            None
        } else {
            Some(Self {
                cluster,
                observations: HashMap::new(),
            })
        }
    }
    pub fn count(&self) -> usize {
        self.observations.len()
    }
    pub fn snapshot(&self) -> Vec<Observation> {
        self.observations.values().cloned().collect()
    }
    pub fn expire(&mut self, now: Instant) {
        self.observations
            .retain(|_, obs| now.duration_since(obs.last_seen) < MAX_OBSERVATION_AGE);
    }
    /// Accept only THIS TLS-verified node's OWN reachable endpoint, and only
    /// after current durable enrollment+scope+epoch checks. No transitive
    /// IP/address injection, split-brain routing or voter-set modification.
    pub fn observe_own_endpoint<L: VerifiedLink, R: GrantRegistry>(
        &mut self,
        peer: &mut ConfirmedPeer<L>,
        frame: &[u8],
        grants: &R,
        now: Instant,
    ) -> Result<(), MembershipError> {
        let envelope = peer.receive(frame)?;
        if envelope.kind != Kind::OwnEndpoint || envelope.payload.len() != 10 {
            return Err(MembershipError::Endpoint);
        }
        let id = peer.peer_id();
        let grant = grants
            .current_grant(id)
            .ok_or(MembershipError::NotEnrolled)?;
        if grant.cluster != self.cluster {
            return Err(MembershipError::WrongCluster);
        }
        if grant.enrolled_epoch != envelope.epoch || grant.enrolled_epoch == 0 {
            return Err(MembershipError::Stale);
        }
        if !grant.read_federation || !peer.current_trust()?.federation_read() {
            return Err(MembershipError::Scope);
        }
        let ip = Ipv4Addr::new(
            envelope.payload[0],
            envelope.payload[1],
            envelope.payload[2],
            envelope.payload[3],
        );
        let port = u16::from_be_bytes([envelope.payload[4], envelope.payload[5]]);
        let capabilities = u32::from_be_bytes([
            envelope.payload[6],
            envelope.payload[7],
            envelope.payload[8],
            envelope.payload[9],
        ]);
        if !ip.is_private()
            || ip.is_loopback()
            || port == 0
            || peer.endpoint() != SocketAddr::new(IpAddr::V4(ip), port)
        {
            return Err(MembershipError::Endpoint);
        }
        if let Some(old) = self.observations.get(&id) {
            if old.epoch > grant.enrolled_epoch
                || (old.epoch == grant.enrolled_epoch && old.generation > envelope.generation)
            {
                return Err(MembershipError::Stale);
            }
        }
        if !self.observations.contains_key(&id) && self.observations.len() >= MAX_OBSERVED_PEERS {
            return Err(MembershipError::Capacity);
        }
        self.observations.insert(
            id,
            Observation {
                node: id,
                endpoint: SocketAddr::new(IpAddr::V4(ip), port),
                epoch: envelope.epoch,
                generation: envelope.generation,
                last_seen: now,
                capabilities,
            },
        );
        Ok(())
    }
    /// Peer-ID hints contain *no endpoints*. Every ID is checked against the
    /// local current grant store; a remote cannot approve or revoke anyone.
    pub fn parse_peer_ids<R: GrantRegistry>(
        &self,
        env: &Envelope,
        grants: &R,
    ) -> Result<Vec<NodeId>, MembershipError> {
        if env.kind != Kind::PeerIds || env.cluster != self.cluster || env.payload.len() < 2 {
            return Err(MembershipError::Control);
        }
        let count = u16::from_be_bytes([env.payload[0], env.payload[1]]) as usize;
        if count > MAX_PEER_IDS || env.payload.len() != 2 + 16 * count {
            return Err(MembershipError::Capacity);
        }
        let mut approved = Vec::new();
        for id_bytes in env.payload[2..].chunks_exact(16) {
            let bytes: [u8; 16] = id_bytes.try_into().map_err(|_| MembershipError::Control)?;
            let id = NodeId::new(bytes).ok_or(MembershipError::Control)?;
            if let Some(grant) = grants.current_grant(id) {
                if grant.cluster == self.cluster
                    && grant.enrolled_epoch > 0
                    && grant.read_federation
                    && !approved.contains(&id)
                {
                    approved.push(id);
                }
            }
        }
        Ok(approved)
    }
}

/// Stable digest of *locally authorized* membership identities. This is a
/// comparison hint, not a replacement for enrolled records. Sorting removes
/// HashMap iteration nondeterminism. Does not encode secret scopes or keys.
pub fn grant_digest<R: GrantRegistry>(
    cluster: [u8; 16],
    entries: &[NodeId],
    grants: &R,
) -> [u8; 48] {
    let mut canonical = entries.to_vec();
    canonical.sort_unstable();
    canonical.dedup();
    let mut bytes = Vec::with_capacity(16 + canonical.len() * 24);
    bytes.extend_from_slice(&cluster);
    for id in canonical {
        if let Some(g) = grants.current_grant(id) {
            if g.cluster == cluster && g.enrolled_epoch > 0 && g.read_federation {
                bytes.extend_from_slice(&id.as_bytes());
                bytes.extend_from_slice(&g.enrolled_epoch.to_be_bytes());
            }
        }
    }
    openssl::sha::sha384(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control;
    use crate::peer::{
        authenticate_candidate, FederationConnector, PeerError, ProvenPeer, RuntimeTrust,
    };
    use crate::Candidate;
    #[derive(Clone)]
    struct TestLink(NodeId);
    impl VerifiedLink for TestLink {
        fn verified_peer(&self) -> Result<ProvenPeer, PeerError> {
            Ok(ProvenPeer {
                node: self.0,
                trust: RuntimeTrust::Trusted,
            })
        }
        fn recheck(&mut self) -> Result<ProvenPeer, PeerError> {
            self.verified_peer()
        }
    }
    struct Connector(NodeId);
    impl FederationConnector for Connector {
        type Link = TestLink;
        fn connect_verified(&mut self, _: SocketAddr, _: Duration) -> Result<TestLink, PeerError> {
            Ok(TestLink(self.0))
        }
    }
    struct Registry(Grant);
    impl GrantRegistry for Registry {
        fn current_grant(&self, node: NodeId) -> Option<Grant> {
            if node == NodeId::new([2; 16]).unwrap() {
                Some(self.0)
            } else {
                None
            }
        }
    }
    fn confirmed() -> ConfirmedPeer<TestLink> {
        let our = NodeId::new([1; 16]).unwrap();
        let peer = NodeId::new([2; 16]).unwrap();
        let hint = Candidate {
            endpoint: "192.168.3.4:17401".parse().unwrap(),
            observed_at_ms: 1,
            ttl_seconds: 30,
        };
        let p = authenticate_candidate(&mut Connector(peer), &hint, our).unwrap();
        let hello = control::Envelope {
            kind: Kind::Hello,
            request: [9; 16],
            cluster: [3; 16],
            sender: our,
            receiver: peer,
            epoch: 5,
            generation: 0,
            payload: vec![8; 16],
        };
        let ack = control::Envelope {
            kind: Kind::HelloAck,
            sender: peer,
            receiver: our,
            ..hello.clone()
        };
        ConfirmedPeer::establish(p, our, [3; 16], &hello, &ack.encode().unwrap()).unwrap()
    }
    fn frame() -> Vec<u8> {
        control::Envelope {
            kind: Kind::OwnEndpoint,
            request: [7; 16],
            cluster: [3; 16],
            sender: NodeId::new([2; 16]).unwrap(),
            receiver: NodeId::new([1; 16]).unwrap(),
            epoch: 5,
            generation: 2,
            payload: vec![192, 168, 3, 4, 0x43, 0xf9, 0, 0, 0, 1],
        }
        .encode()
        .unwrap()
    }
    #[test]
    fn only_current_enrolled_verified_self_endpoint() {
        let mut peer = confirmed();
        let now = Instant::now();
        let mut v = MembershipView::new([3; 16]).unwrap();
        let grants = Registry(Grant {
            cluster: [3; 16],
            enrolled_epoch: 5,
            read_federation: true,
            write_federation: false,
            voter: false,
        });
        assert!(v
            .observe_own_endpoint(&mut peer, &frame(), &grants, now)
            .is_ok());
        assert_eq!(v.count(), 1);
        let mut bad = control::Envelope::parse(&frame()).unwrap();
        bad.payload[3] = 99;
        assert!(v
            .observe_own_endpoint(&mut peer, &bad.encode().unwrap(), &grants, now)
            .is_err());
        let revoked = Registry(Grant {
            read_federation: false,
            ..grants.0
        });
        assert!(v
            .observe_own_endpoint(&mut peer, &frame(), &revoked, now)
            .is_err());
        let stale = Registry(Grant {
            enrolled_epoch: 6,
            ..grants.0
        });
        assert!(v
            .observe_own_endpoint(&mut peer, &frame(), &stale, now)
            .is_err());
        assert!(!grants.0.voter); // no voter acquisition via peer discovery
    }
    #[test]
    fn peer_ids_are_only_filtered_hints() {
        let grants = Registry(Grant {
            cluster: [3; 16],
            enrolled_epoch: 5,
            read_federation: true,
            write_federation: false,
            voter: false,
        });
        let view = MembershipView::new([3; 16]).unwrap();
        let mut e = control::Envelope::parse(&frame()).unwrap();
        e.kind = Kind::PeerIds;
        e.payload = vec![0, 2];
        e.payload.extend_from_slice(&[2; 16]);
        e.payload.extend_from_slice(&[77; 16]);
        assert_eq!(
            view.parse_peer_ids(&e, &grants).unwrap(),
            vec![NodeId::new([2; 16]).unwrap()]
        );
        e.payload[1] = 65;
        assert!(view.parse_peer_ids(&e, &grants).is_err());
    }
    #[test]
    fn membership_digest_is_order_invariant() {
        let grants = Registry(Grant {
            cluster: [3; 16],
            enrolled_epoch: 5,
            read_federation: true,
            write_federation: false,
            voter: false,
        });
        let a = NodeId::new([2; 16]).unwrap();
        let b = NodeId::new([17; 16]).unwrap();
        assert_eq!(
            grant_digest([3; 16], &[a, b], &grants),
            grant_digest([3; 16], &[b, a, a], &grants)
        );
    }
}

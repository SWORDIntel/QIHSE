//! P4: least-privilege per-namespace rejoin scheduling.
//!
//! This module plans and admits work; it does not copy raw records, bypass
//! QIHSE's user contexts or publish CT ownership. Actual transfer must be
//! delegated to the existing F3/F8 manifest+rejoin driver on the authenticated
//! session with its own access checks. A "completed" transport message alone
//! is NEVER evidence of a durable, digest-verified replica.

use crate::control::{ConfirmedPeer, ControlError};
use crate::membership::{GrantRegistry, MAX_OBSERVED_PEERS};
use crate::peer::{NodeId, RuntimeTrust, VerifiedLink};
use std::collections::{HashSet, VecDeque};

pub const MAX_QUEUED_SYNC: usize = 128;
pub const MAX_NAMESPACE_NAME: usize = 63;
pub const MAX_SYNC_PER_PEER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consistency {
    Local,
    Eventual,
    Causal,
    Quorum,
    Linearizable,
}
impl Consistency {
    pub fn disconnected_writable(self) -> bool {
        matches!(self, Self::Local | Self::Eventual | Self::Causal)
    }
    pub fn automatic_reconcile(self) -> bool {
        matches!(self, Self::Eventual | Self::Causal)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Pull,
    Push,
}

#[derive(Debug, Clone)]
pub struct NamespacePolicy {
    pub namespace: String,
    pub class: Consistency,
    pub tenant: u32,
    pub maximum_classification: u16,
    pub required_sci: u16,
    /// Requires an explicit operator-approved share list; empty = deny all.
    pub peers: HashSet<NodeId>,
    pub allow_pull: bool,
    pub allow_push: bool,
}

/// An authenticated user/service principal resolved by QIHSE, NOT from a
/// remote client's unverified claims. The transfer backend must re-resolve
/// its original principal and enforce cell-level labels on every operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalBounds {
    pub tenant: u32,
    pub classification: u16,
    pub sci: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncError {
    Unauthenticated,
    NoGrant,
    NoPolicy,
    Classification,
    Scope,
    StrongNamespace,
    Capacity,
    Duplicate,
    Backend,
}
impl From<ControlError> for SyncError {
    fn from(_: ControlError) -> Self {
        Self::Unauthenticated
    }
}
impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SyncError {}

/// Backed by authenticated QIHSE operator policy (never raw gossip). This
/// check must use the *current* native principal context, scopes, tenant,
/// classification and SCI. If anything fails, it returns false.
pub trait CurrentSyncAuthority {
    fn may_sync(&self, peer: NodeId, namespace: &str, tenant: u32, direction: Direction) -> bool;
}
/// Backend must call existing qihse_rejoin_driver_* with an mTLS session,
/// peer identity, explicit qihse_user_t* and a namespace-specific policy.
/// It must verify checksums and persist cursors and tombstones before ACK.
/// This is a privileged adapter boundary, not a license to use a mock in prod.
pub trait VerifiedRejoinBackend {
    fn run_verified(&mut self, task: &SyncTask) -> Result<VerifiedResult, SyncError>;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedResult {
    pub peer: NodeId,
    pub namespace: String,
    pub events: u64,
    pub verified_cursor: u64,
    pub verified_root: [u8; 48],
    /// This is a *report* from the C rejoin driver; the Rust scheduler must
    /// not use it to publish exclusive ownership or change slot routing.
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTask {
    peer: NodeId,
    namespace: String,
    tenant: u32,
    direction: Direction,
}
impl SyncTask {
    pub fn peer(&self) -> NodeId {
        self.peer
    }
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    pub fn tenant(&self) -> u32 {
        self.tenant
    }
    pub fn direction(&self) -> Direction {
        self.direction
    }
}

pub struct ReconcileQueue {
    queued: VecDeque<SyncTask>,
    active: HashSet<(NodeId, String)>,
}
impl Default for ReconcileQueue {
    fn default() -> Self {
        Self::new()
    }
}
impl ReconcileQueue {
    pub fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            active: HashSet::new(),
        }
    }
    pub fn queued(&self) -> usize {
        self.queued.len()
    }
    /// Pure LOCAL stores never leave the host, and a lack of peers never
    /// blocks LOCAL database read/write paths.
    pub fn admit<L: VerifiedLink, G: GrantRegistry, A: CurrentSyncAuthority>(
        &mut self,
        peer: &mut ConfirmedPeer<L>,
        policy: &NamespacePolicy,
        bounds: PrincipalBounds,
        grants: &G,
        authority: &A,
        direction: Direction,
    ) -> Result<(), SyncError> {
        let trust = peer.current_trust()?;
        if !trust.federation_read() {
            return Err(SyncError::Unauthenticated);
        }
        let peer_id = peer.peer_id();
        let grant = grants.current_grant(peer_id).ok_or(SyncError::NoGrant)?;
        if !grant.read_federation
            || grant.cluster != peer.cluster_id()
            || grant.enrolled_epoch == 0
            || grant.enrolled_epoch != peer.enrollment_epoch()
        {
            return Err(SyncError::NoGrant);
        }
        if direction == Direction::Push
            && (!grant.write_federation || trust != RuntimeTrust::Trusted)
        {
            return Err(SyncError::NoGrant);
        }
        if !policy.class.automatic_reconcile() {
            return Err(SyncError::StrongNamespace);
        }
        if policy.namespace.is_empty()
            || policy.namespace.len() > MAX_NAMESPACE_NAME
            || policy.namespace.bytes().any(|b| {
                !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
            })
        {
            return Err(SyncError::NoPolicy);
        }
        if !policy.peers.contains(&peer_id)
            || (direction == Direction::Pull && !policy.allow_pull)
            || (direction == Direction::Push && !policy.allow_push)
        {
            return Err(SyncError::NoPolicy);
        }
        if policy.tenant != bounds.tenant
            || bounds.classification < policy.maximum_classification
            || (policy.required_sci & !bounds.sci) != 0
        {
            return Err(SyncError::Classification);
        }
        if !authority.may_sync(peer_id, &policy.namespace, bounds.tenant, direction) {
            return Err(SyncError::Scope);
        }
        let key = (peer_id, policy.namespace.clone());
        if self
            .queued
            .iter()
            .any(|t| t.peer == peer_id && t.namespace == policy.namespace)
            || self.active.contains(&key)
        {
            return Err(SyncError::Duplicate);
        }
        if self.queued.len() >= MAX_QUEUED_SYNC
            || self.queued.iter().filter(|t| t.peer == peer_id).count() >= MAX_SYNC_PER_PEER
            || self.active.len() >= MAX_OBSERVED_PEERS
        {
            return Err(SyncError::Capacity);
        }
        self.queued.push_back(SyncTask {
            peer: peer_id,
            namespace: policy.namespace.clone(),
            tenant: policy.tenant,
            direction,
        });
        Ok(())
    }
    /// A scheduled task cannot authorize itself. The actual native adapter
    /// rechecks the current security context and authenticated peer on its
    /// connection immediately before transferring *each* chunk.
    /// This starts an active task requiring explicit completion, not an iterator.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<SyncTask> {
        let task = self.queued.pop_front()?;
        self.active.insert((task.peer, task.namespace.clone()));
        Some(task)
    }
    /// Completion only releases the scheduler slot. This method does NOT
    /// advance stored replication cursors, trust, or ownership.
    pub fn complete(&mut self, task: &SyncTask) {
        self.active.remove(&(task.peer, task.namespace.clone()));
    }
    pub fn cancel_peer(&mut self, peer: NodeId) {
        self.queued.retain(|t| t.peer != peer);
        self.active.retain(|(id, _)| *id != peer);
    }
    /// This is merely an advisory report; a different peer/namespace, missing
    /// checksum or incomplete transfer must not be accepted as "healthy".
    pub fn validate_result(task: &SyncTask, result: &VerifiedResult) -> Result<(), SyncError> {
        if !result.completed
            || result.peer != task.peer
            || result.namespace != task.namespace
            || result.verified_root == [0; 48]
        {
            return Err(SyncError::Backend);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Envelope, Kind};
    use crate::membership::Grant;
    use crate::peer::{authenticate_candidate, FederationConnector, PeerError, ProvenPeer};
    use crate::Candidate;
    use std::net::SocketAddr;
    use std::time::Duration;
    #[derive(Clone)]
    struct Link(NodeId);
    impl VerifiedLink for Link {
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
        type Link = Link;
        fn connect_verified(&mut self, _: SocketAddr, _: Duration) -> Result<Link, PeerError> {
            Ok(Link(self.0))
        }
    }
    struct Grants;
    impl GrantRegistry for Grants {
        fn current_grant(&self, id: NodeId) -> Option<Grant> {
            if id.as_bytes() == [2; 16] {
                Some(Grant {
                    cluster: [3; 16],
                    enrolled_epoch: 5,
                    read_federation: true,
                    write_federation: true,
                    voter: false,
                })
            } else {
                None
            }
        }
    }
    struct Auth(bool);
    impl CurrentSyncAuthority for Auth {
        fn may_sync(&self, _: NodeId, _: &str, _: u32, _: Direction) -> bool {
            self.0
        }
    }
    fn verified() -> ConfirmedPeer<Link> {
        let self_id = NodeId::new([1; 16]).unwrap();
        let other = NodeId::new([2; 16]).unwrap();
        let hint = Candidate {
            endpoint: "192.168.1.5:17401".parse().unwrap(),
            observed_at_ms: 0,
            ttl_seconds: 30,
        };
        let link = authenticate_candidate(&mut Connector(other), &hint, self_id).unwrap();
        let hello = Envelope {
            kind: Kind::Hello,
            request: [4; 16],
            cluster: [3; 16],
            sender: self_id,
            receiver: other,
            epoch: 5,
            generation: 0,
            payload: vec![8; 16],
        };
        let reply = Envelope {
            kind: Kind::HelloAck,
            sender: other,
            receiver: self_id,
            ..hello.clone()
        };
        ConfirmedPeer::establish(link, self_id, [3; 16], &hello, &reply.encode().unwrap()).unwrap()
    }
    fn policy(cls: Consistency) -> NamespacePolicy {
        let mut peers = HashSet::new();
        peers.insert(NodeId::new([2; 16]).unwrap());
        NamespacePolicy {
            namespace: "aimem/events".into(),
            class: cls,
            tenant: 7,
            maximum_classification: 80,
            required_sci: 0b0011,
            peers,
            allow_pull: true,
            allow_push: false,
        }
    }
    fn bounds() -> PrincipalBounds {
        PrincipalBounds {
            tenant: 7,
            classification: 80,
            sci: 0b1111,
        }
    }
    #[test]
    fn isolation_and_strong_namespaces_fail_closed() {
        let mut queue = ReconcileQueue::new();
        let mut peer = verified();
        assert!(queue
            .admit(
                &mut peer,
                &policy(Consistency::Local),
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Pull
            )
            .is_err());
        assert!(queue
            .admit(
                &mut peer,
                &policy(Consistency::Linearizable),
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Pull
            )
            .is_err());
        assert!(Consistency::Local.disconnected_writable());
        assert!(!Consistency::Linearizable.disconnected_writable());
        assert_eq!(queue.queued(), 0);
    }
    #[test]
    fn enforces_tenant_classification_sci_and_live_scope() {
        let mut queue = ReconcileQueue::new();
        let mut peer = verified();
        let p = policy(Consistency::Eventual);
        for b in [
            PrincipalBounds {
                tenant: 8,
                ..bounds()
            },
            PrincipalBounds {
                classification: 79,
                ..bounds()
            },
            PrincipalBounds {
                sci: 0b0001,
                ..bounds()
            },
        ] {
            assert!(queue
                .admit(&mut peer, &p, b, &Grants, &Auth(true), Direction::Pull)
                .is_err());
        }
        assert!(queue
            .admit(
                &mut peer,
                &p,
                bounds(),
                &Grants,
                &Auth(false),
                Direction::Pull
            )
            .is_err());
        assert!(queue
            .admit(
                &mut peer,
                &p,
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Push
            )
            .is_err());
        assert!(queue
            .admit(
                &mut peer,
                &p,
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Pull
            )
            .is_ok());
        assert!(queue
            .admit(
                &mut peer,
                &p,
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Pull
            )
            .is_err());
        let task = queue.next().unwrap();
        assert_eq!(task.namespace(), "aimem/events");
        assert!(ReconcileQueue::validate_result(
            &task,
            &VerifiedResult {
                peer: task.peer(),
                namespace: task.namespace().into(),
                events: 5,
                verified_cursor: 17,
                verified_root: [0; 48],
                completed: true,
            }
        )
        .is_err());
        queue.complete(&task);
    }
    #[test]
    fn cancellation_does_not_change_authority() {
        let mut queue = ReconcileQueue::new();
        let mut peer = verified();
        let p = policy(Consistency::Causal);
        queue
            .admit(
                &mut peer,
                &p,
                bounds(),
                &Grants,
                &Auth(true),
                Direction::Pull,
            )
            .unwrap();
        queue.cancel_peer(peer.peer_id());
        assert_eq!(queue.queued(), 0);
    }
}

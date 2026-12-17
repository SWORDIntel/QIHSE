//! P3: canonical bounded control-plane envelopes over QIHSE's existing
//! authenticated federation TLS transport. This is NOT a new encryption or
//! membership authority. Never parse untrusted UDP QDISC1 input as control.
//!
//! A successful TLS client handshake alone is insufficient: the caller must
//! send a HELLO and receive the matching HELLO_ACK from the TLS-verified
//! remote node before enabling any further control interaction.

use crate::peer::{AdmittedPeer, NodeId, PeerError, VerifiedLink};
use std::convert::TryInto;

pub const MAGIC: [u8; 4] = *b"QMSC";
pub const VERSION: u8 = 1;
pub const HEADER_BYTES: usize = 92;
pub const MAX_CONTROL_PAYLOAD: usize = 16 * 1024;
pub const MAX_CONTROL_FRAME: usize = HEADER_BYTES + MAX_CONTROL_PAYLOAD;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    HelloAck = 2,
    MembershipDigest = 3,
    OwnEndpoint = 4,
    PeerIds = 5,
    Goodbye = 6,
    NamespaceDigest = 7,
}
impl Kind {
    pub fn parse(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Hello),
            2 => Some(Self::HelloAck),
            3 => Some(Self::MembershipDigest),
            4 => Some(Self::OwnEndpoint),
            5 => Some(Self::PeerIds),
            6 => Some(Self::Goodbye),
            7 => Some(Self::NamespaceDigest),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ControlError {
    Invalid(&'static str),
    Peer(PeerError),
    #[cfg(feature = "native-federation")]
    Frame(crate::native::NativeFrameError),
}
impl From<PeerError> for ControlError {
    fn from(e: PeerError) -> Self {
        Self::Peer(e)
    }
}
impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ControlError {}

/// Canonical wire header:
/// magic[4], version[1], kind[1], flags_be[2]=0, len_be[4],
/// request UUID[16], cluster UUID[16], sender UUID[16], receiver UUID[16],
/// epoch_be[8], generation_be[8] => 92 bytes.
///
/// Identity fields are bound to the current TLS-verified peer by
/// decode_from_peer(). An arbitrary buffer is never proof of identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub kind: Kind,
    pub request: [u8; 16],
    pub cluster: [u8; 16],
    pub sender: NodeId,
    pub receiver: NodeId,
    pub epoch: u64,
    pub generation: u64,
    pub payload: Vec<u8>,
}
impl Envelope {
    fn valid(&self) -> bool {
        self.request != [0; 16]
            && self.cluster != [0; 16]
            && self.epoch != 0
            && self.payload.len() <= MAX_CONTROL_PAYLOAD
    }
    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        if !self.valid() {
            return Err(ControlError::Invalid("invalid envelope"));
        }
        let mut v = Vec::with_capacity(HEADER_BYTES + self.payload.len());
        v.extend_from_slice(&MAGIC);
        v.push(VERSION);
        v.push(self.kind as u8);
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.request);
        v.extend_from_slice(&self.cluster);
        v.extend_from_slice(&self.sender.as_bytes());
        v.extend_from_slice(&self.receiver.as_bytes());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.generation.to_be_bytes());
        debug_assert_eq!(v.len(), HEADER_BYTES);
        v.extend_from_slice(&self.payload);
        Ok(v)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() < HEADER_BYTES || bytes.len() > MAX_CONTROL_FRAME {
            return Err(ControlError::Invalid("frame size"));
        }
        if bytes[..4] != MAGIC || bytes[4] != VERSION || bytes[6] != 0 || bytes[7] != 0 {
            return Err(ControlError::Invalid("magic/version/flags"));
        }
        let kind = Kind::parse(bytes[5]).ok_or(ControlError::Invalid("message type"))?;
        let len = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if len > MAX_CONTROL_PAYLOAD || bytes.len() != HEADER_BYTES + len {
            return Err(ControlError::Invalid("payload length"));
        }
        let request: [u8; 16] = bytes[12..28].try_into().unwrap();
        let cluster: [u8; 16] = bytes[28..44].try_into().unwrap();
        let sender = NodeId::new(bytes[44..60].try_into().unwrap())
            .ok_or(ControlError::Invalid("zero sender"))?;
        let receiver = NodeId::new(bytes[60..76].try_into().unwrap())
            .ok_or(ControlError::Invalid("zero receiver"))?;
        let epoch = u64::from_be_bytes(bytes[76..84].try_into().unwrap());
        let generation = u64::from_be_bytes(bytes[84..92].try_into().unwrap());
        let item = Self {
            kind,
            request,
            cluster,
            sender,
            receiver,
            epoch,
            generation,
            payload: bytes[HEADER_BYTES..].to_vec(),
        };
        if !item.valid() {
            return Err(ControlError::Invalid("invalid values"));
        }
        Ok(item)
    }
}

/// This entry point *rechecks* the current native trust decision and pins the
/// entire envelope to the verified mTLS identity and the intended local
/// node/cluster. Even valid mTLS peers cannot spoof another node's payload.
pub fn decode_from_peer<L: VerifiedLink>(
    peer: &mut AdmittedPeer<L>,
    local: NodeId,
    cluster: [u8; 16],
    frame: &[u8],
) -> Result<Envelope, ControlError> {
    peer.current_trust()?;
    let e = Envelope::parse(frame)?;
    if e.sender != peer.identity() || e.receiver != local || e.cluster != cluster {
        return Err(ControlError::Invalid("identity/cluster binding"));
    }
    Ok(e)
}

/// A positive application-level acceptance on the authenticated TLS channel.
/// The ACK must echo the random challenge bytes and request UUID from HELLO.
/// A match is necessary but not sufficient for any future data operation.
pub fn confirm_hello<L: VerifiedLink>(
    peer: &mut AdmittedPeer<L>,
    local: NodeId,
    cluster: [u8; 16],
    hello: &Envelope,
    response: &[u8],
) -> Result<(), ControlError> {
    if hello.kind != Kind::Hello
        || hello.sender != local
        || hello.receiver != peer.identity()
        || hello.cluster != cluster
        || hello.payload.len() != 16
    {
        return Err(ControlError::Invalid("invalid HELLO challenge"));
    }
    let ack = decode_from_peer(peer, local, cluster, response)?;
    if ack.kind != Kind::HelloAck
        || ack.request != hello.request
        || ack.payload != hello.payload
        || ack.epoch != hello.epoch
    {
        return Err(ControlError::Invalid("HELLO acknowledgment mismatch"));
    }
    Ok(())
}

/// Generate a fresh, channel-scoped 128-bit challenge and independent
/// request ID. Caller must actually send it on the SAME verified TLS session
/// before accepting its corresponding application-level ACK.
pub fn hello(
    local: NodeId,
    remote: NodeId,
    cluster: [u8; 16],
    epoch: u64,
) -> Result<Envelope, ControlError> {
    let request = crate::random_id().map_err(|_| ControlError::Invalid("request RNG failed"))?;
    let nonce = crate::random_id().map_err(|_| ControlError::Invalid("challenge RNG failed"))?;
    if cluster == [0; 16] || epoch == 0 {
        return Err(ControlError::Invalid("invalid identity epoch"));
    }
    Ok(Envelope {
        kind: Kind::Hello,
        request,
        cluster,
        sender: local,
        receiver: remote,
        epoch,
        generation: 0,
        payload: nonce.to_vec(),
    })
}

/// Only a completed, *application-acknowledged* TLS session has this type.
/// Future membership APIs accept this wrapper, never an arbitrary UDP hint or
/// a bare TLS connection. Per-message recheck is mandatory.
pub struct ConfirmedPeer<L: VerifiedLink> {
    inner: AdmittedPeer<L>,
    local: NodeId,
    cluster: [u8; 16],
    epoch: u64,
}
impl<L: VerifiedLink> ConfirmedPeer<L> {
    pub fn establish(
        mut peer: AdmittedPeer<L>,
        local: NodeId,
        cluster: [u8; 16],
        sent: &Envelope,
        authenticated_ack: &[u8],
    ) -> Result<Self, ControlError> {
        confirm_hello(&mut peer, local, cluster, sent, authenticated_ack)?;
        Ok(Self {
            inner: peer,
            local,
            cluster,
            epoch: sent.epoch,
        })
    }
    pub fn peer_id(&self) -> NodeId {
        self.inner.identity()
    }
    pub fn cluster_id(&self) -> [u8; 16] {
        self.cluster
    }
    pub fn enrollment_epoch(&self) -> u64 {
        self.epoch
    }
    pub fn endpoint(&self) -> std::net::SocketAddr {
        self.inner.endpoint()
    }
    pub fn current_trust(&mut self) -> Result<crate::peer::RuntimeTrust, ControlError> {
        Ok(self.inner.current_trust()?)
    }
    pub fn receive(&mut self, frame: &[u8]) -> Result<Envelope, ControlError> {
        let decoded = decode_from_peer(&mut self.inner, self.local, self.cluster, frame)?;
        if decoded.epoch != self.epoch {
            return Err(ControlError::Invalid("session epoch changed; renegotiate"));
        }
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::{authenticate_candidate, FederationConnector, ProvenPeer, RuntimeTrust};
    use crate::Candidate;
    use std::net::SocketAddr;
    use std::time::Duration;
    #[derive(Clone)]
    struct MockLink(NodeId);
    impl VerifiedLink for MockLink {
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
    struct MockConnector(NodeId);
    impl FederationConnector for MockConnector {
        type Link = MockLink;
        fn connect_verified(&mut self, _: SocketAddr, _: Duration) -> Result<MockLink, PeerError> {
            Ok(MockLink(self.0))
        }
    }
    fn sample() -> Envelope {
        Envelope {
            kind: Kind::Hello,
            request: [9; 16],
            cluster: [3; 16],
            sender: NodeId::new([1; 16]).unwrap(),
            receiver: NodeId::new([2; 16]).unwrap(),
            epoch: 42,
            generation: 9,
            payload: vec![6; 16],
        }
    }
    #[test]
    fn canonical_roundtrip_strict_bounds() {
        let a = sample();
        let encoded = a.encode().unwrap();
        assert_eq!(encoded.len(), HEADER_BYTES + 16);
        assert_eq!(Envelope::parse(&encoded).unwrap(), a);
        for (offset, val) in [(0, 0), (4, 2), (5, 99), (6, 1), (11, 200)] {
            let mut bad = encoded.clone();
            bad[offset] = val;
            assert!(Envelope::parse(&bad).is_err(), "tamper at {offset}");
        }
        let mut bad = encoded.clone();
        bad[12..28].fill(0);
        assert!(Envelope::parse(&bad).is_err(), "zero request ID");
        assert!(Envelope::parse(&encoded[..encoded.len() - 1]).is_err());
        let mut huge = a;
        huge.payload = vec![0; MAX_CONTROL_PAYLOAD + 1];
        assert!(huge.encode().is_err());
    }
    #[test]
    fn verified_source_binding_and_application_acceptance() {
        let our = NodeId::new([1; 16]).unwrap();
        let remote = NodeId::new([2; 16]).unwrap();
        let cand = Candidate {
            endpoint: "192.168.1.5:17401".parse().unwrap(),
            observed_at_ms: 0,
            ttl_seconds: 30,
        };
        let mut p = authenticate_candidate(&mut MockConnector(remote), &cand, our).unwrap();
        let hello = sample();
        let mut ack = hello.clone();
        ack.kind = Kind::HelloAck;
        ack.sender = remote;
        ack.receiver = our;
        let valid = ack.encode().unwrap();
        assert!(confirm_hello(&mut p, our, [3; 16], &hello, &valid).is_ok());
        ack.sender = our;
        assert!(confirm_hello(&mut p, our, [3; 16], &hello, &ack.encode().unwrap()).is_err());
        ack.sender = remote;
        ack.payload[0] ^= 1;
        assert!(confirm_hello(&mut p, our, [3; 16], &hello, &ack.encode().unwrap()).is_err());
    }
}

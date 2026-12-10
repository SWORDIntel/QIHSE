//! Optional native adapter to QIHSE's EXISTING federation mTLS verifier.
//!
//! No standalone Rust certificate database, TOFU, cleartext fallback or
//! duplicated CA validation. The C library owns exact cryptographic checks
//! against its enrolled identity store, CRL and runtime trust policy.
//!
//! This cannot construct that C context: its owner must already have created
//! qihse_fed_tls_server_t with a verified CA and non-NULL authorized store +
//! principal. There is no bypass or synthetic operator identity here.
//!
//! NOT a P3 application protocol: TLS 1.3 initiator completion is not proof
//! that the remote endpoint accepted the local client certificate. Never
//! authorize a mutation until a positive application-layer acknowledgment.

use crate::peer::{FederationConnector, NodeId, PeerError, ProvenPeer, RuntimeTrust, VerifiedLink};
use std::ffi::{c_char, c_int, c_void, CString};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::ptr::NonNull;
use std::time::Duration;

#[repr(C)]
struct RawUuid { bytes: [u8;16] }

#[link(name = "qihse")]
extern "C" {
    fn qihse_federation_tls_connect_to(
        ctx: *mut c_void, host: *const c_char, port: u16,
        timeout_ms: c_int, verdict: *mut c_int
    ) -> *mut c_void;
    fn qihse_federation_tls_session_destroy(session: *mut c_void);
    fn qihse_federation_tls_peer_identity(
        session: *const c_void, node: *mut RawUuid, trust: *mut c_int
    ) -> bool;
    fn qihse_federation_tls_session_recheck(
        session: *mut c_void, trust: *mut c_int
    ) -> c_int;
    fn qihse_federation_tls_session_peer_gone(
        session: *mut c_void, timeout_ms: c_int
    ) -> bool;
}

fn decode_trust(n: c_int) -> Result<RuntimeTrust,PeerError> {
    match n {
        0 => Ok(RuntimeTrust::Unknown),
        1 => Ok(RuntimeTrust::Trusted),
        2 => Ok(RuntimeTrust::TrustedDegraded),
        3 => Ok(RuntimeTrust::LocalOnly),
        4 => Ok(RuntimeTrust::Quarantined),
        5 => Ok(RuntimeTrust::Revoked),
        _ => Err(PeerError::Unverified),
    }
}

/// Handle to a C-created trust-bearing federation TLS context.
///
/// # Safety
/// `raw` MUST be a valid non-null `qihse_fed_tls_server_t*` created with
/// an authorized, live store+principal by the exact linked libqihse revision.
/// The owner must not free it, its store or the principal until this connector
/// and all returned sessions are dropped. The connector is not Send/Sync.
pub struct NativeFederationConnector<'a> {
    context: NonNull<c_void>,
    _borrow: PhantomData<&'a mut c_void>,
}
impl<'a> NativeFederationConnector<'a> {
    pub unsafe fn from_qihse_context(raw: *mut c_void) -> Result<Self,PeerError> {
        Ok(Self { context: NonNull::new(raw).ok_or(PeerError::Unverified)?,
            _borrow: PhantomData })
    }
}
pub struct NativeFederationLink<'a> {
    session: NonNull<c_void>,
    _borrow: PhantomData<&'a mut c_void>,
}
impl Drop for NativeFederationLink<'_> {
    fn drop(&mut self) { unsafe { qihse_federation_tls_session_destroy(self.session.as_ptr()) } }
}
impl VerifiedLink for NativeFederationLink<'_> {
    fn verified_peer(&self) -> Result<ProvenPeer,PeerError> {
        let mut id=RawUuid { bytes:[0;16] };
        let mut state:c_int=-1;
        let good=unsafe {
            qihse_federation_tls_peer_identity(self.session.as_ptr(),&mut id,&mut state)
        };
        if !good { return Err(PeerError::Unverified); }
        let node=NodeId::new(id.bytes).ok_or(PeerError::Unverified)?;
        Ok(ProvenPeer { node, trust:decode_trust(state)? })
    }
    fn recheck(&mut self) -> Result<ProvenPeer,PeerError> {
        let mut trust:c_int=-1;
        let verdict=unsafe {
            qihse_federation_tls_session_recheck(self.session.as_ptr(),&mut trust)
        };
        if verdict!=0 { return Err(PeerError::Revoked); }
        // Re-read identity after revocation check, not an IP-address hint.
        self.verified_peer().map(|mut peer| {
            peer.trust=decode_trust(trust).unwrap_or(RuntimeTrust::Unknown);
            peer
        })
    }
}
impl<'a> FederationConnector for NativeFederationConnector<'a> {
    type Link=NativeFederationLink<'a>;
    fn connect_verified(&mut self, endpoint:SocketAddr, timeout:Duration)
        -> Result<Self::Link,PeerError> {
        let ip=match endpoint.ip() {
            IpAddr::V4(v4) if v4.is_private() && !v4.is_loopback() => v4,
            _ => return Err(PeerError::UntrustedHint),
        };
        let host=CString::new(ip.to_string()).map_err(|_|PeerError::UntrustedHint)?;
        let max_timeout=timeout.as_millis().min(10_000).max(1) as c_int;
        let mut verdict:c_int=-1;
        let raw=unsafe {
            qihse_federation_tls_connect_to(self.context.as_ptr(),host.as_ptr(),
                                            endpoint.port(),max_timeout,&mut verdict)
        };
        if verdict!=0 || raw.is_null() {
            // The native API returns NULL on failure and owns its allocation;
            // an unexpected non-NULL failure must still be freed.
            if !raw.is_null() { unsafe { qihse_federation_tls_session_destroy(raw) } }
            return Err(PeerError::Transport);
        }
        let session=NonNull::new(raw).ok_or(PeerError::Transport)?;
        // This check is only a best-effort peer-close observation; the P3
        // application-level acceptance exchange is still mandatory.
        if unsafe { qihse_federation_tls_session_peer_gone(session.as_ptr(),50) } {
            unsafe { qihse_federation_tls_session_destroy(session.as_ptr()) };
            return Err(PeerError::Transport);
        }
        Ok(NativeFederationLink { session, _borrow:PhantomData })
    }
}

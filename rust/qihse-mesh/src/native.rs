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
//! TLS 1.3 initiator completion is not proof that the remote endpoint accepted
//! the local client certificate. P3 HELLO/ACK on the same session is mandatory
//! before any control interaction; it does not authorize data mutations.

use crate::control::{self, ConfirmedPeer, ControlError, MAX_CONTROL_FRAME};
use crate::peer::{
    AdmittedPeer, FederationConnector, NodeId, PeerError, ProvenPeer, RuntimeTrust, VerifiedLink,
};
use std::ffi::{c_char, c_int, c_void, CString};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::ptr::NonNull;
use std::time::Duration;

#[repr(C)]
struct RawUuid {
    bytes: [u8; 16],
}

#[link(name = "qihse")]
extern "C" {
    fn qihse_federation_tls_connect_to(
        ctx: *mut c_void,
        host: *const c_char,
        port: u16,
        timeout_ms: c_int,
        verdict: *mut c_int,
    ) -> *mut c_void;
    fn qihse_federation_tls_session_destroy(session: *mut c_void);
    fn qihse_federation_tls_peer_identity(
        session: *const c_void,
        node: *mut RawUuid,
        trust: *mut c_int,
    ) -> bool;
    fn qihse_federation_tls_session_recheck(session: *mut c_void, trust: *mut c_int) -> c_int;
    fn qihse_federation_tls_session_peer_gone(session: *mut c_void, timeout_ms: c_int) -> bool;
    fn qihse_federation_tls_control_write(
        session: *mut c_void,
        frame: *const u8,
        length: usize,
        timeout_ms: c_int,
    ) -> c_int;
    fn qihse_federation_tls_control_read(
        session: *mut c_void,
        frame: *mut u8,
        capacity: usize,
        length: *mut usize,
        timeout_ms: c_int,
    ) -> c_int;
}

const CONTROL_TIMEOUT_MS: c_int = 10000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeFrameError {
    Closed,
    Timeout,
    Invalid,
    Untrusted,
    Io,
}
impl NativeFrameError {
    fn from_code(code: c_int) -> Result<(), Self> {
        match code {
            0 => Ok(()),
            1 => Err(Self::Closed),
            2 => Err(Self::Timeout),
            3 => Err(Self::Invalid),
            4 => Err(Self::Untrusted),
            _ => Err(Self::Io),
        }
    }
}

fn decode_trust(n: c_int) -> Result<RuntimeTrust, PeerError> {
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
    /// # Safety
    /// `raw` must be a live authorized QIHSE federation TLS context from the
    /// matching native library; its store and principal must outlive every link.
    pub unsafe fn from_qihse_context(raw: *mut c_void) -> Result<Self, PeerError> {
        Ok(Self {
            context: NonNull::new(raw).ok_or(PeerError::Unverified)?,
            _borrow: PhantomData,
        })
    }
}
pub struct NativeFederationLink<'a> {
    session: NonNull<c_void>,
    _borrow: PhantomData<&'a mut c_void>,
}
impl NativeFederationLink<'_> {
    fn write_control(&mut self, frame: &[u8]) -> Result<(), NativeFrameError> {
        NativeFrameError::from_code(unsafe {
            qihse_federation_tls_control_write(
                self.session.as_ptr(),
                frame.as_ptr(),
                frame.len(),
                CONTROL_TIMEOUT_MS,
            )
        })
    }
    fn read_control(&mut self) -> Result<Vec<u8>, NativeFrameError> {
        let mut frame = vec![0; MAX_CONTROL_FRAME];
        let mut length = 0usize;
        NativeFrameError::from_code(unsafe {
            qihse_federation_tls_control_read(
                self.session.as_ptr(),
                frame.as_mut_ptr(),
                frame.len(),
                &mut length,
                CONTROL_TIMEOUT_MS,
            )
        })?;
        if !(control::HEADER_BYTES..=MAX_CONTROL_FRAME).contains(&length) {
            return Err(NativeFrameError::Invalid);
        }
        frame.truncate(length);
        Ok(frame)
    }
}

/// Send a fresh HELLO and require its authenticated ACK on this very session.
/// No control interaction is authorized by an unacknowledged TLS handshake.
pub fn exchange_hello<'a>(
    mut peer: AdmittedPeer<NativeFederationLink<'a>>,
    local: NodeId,
    cluster: [u8; 16],
    epoch: u64,
) -> Result<ConfirmedPeer<NativeFederationLink<'a>>, ControlError> {
    let sent = control::hello(local, peer.identity(), cluster, epoch)?;
    peer.current_trust()?;
    peer.transport_mut()
        .write_control(&sent.encode()?)
        .map_err(ControlError::Frame)?;
    let ack = peer
        .transport_mut()
        .read_control()
        .map_err(ControlError::Frame)?;
    ConfirmedPeer::establish(peer, local, cluster, &sent, &ack)
}

impl Drop for NativeFederationLink<'_> {
    fn drop(&mut self) {
        unsafe { qihse_federation_tls_session_destroy(self.session.as_ptr()) }
    }
}
impl VerifiedLink for NativeFederationLink<'_> {
    fn verified_peer(&self) -> Result<ProvenPeer, PeerError> {
        let mut id = RawUuid { bytes: [0; 16] };
        let mut state: c_int = -1;
        let good = unsafe {
            qihse_federation_tls_peer_identity(self.session.as_ptr(), &mut id, &mut state)
        };
        if !good {
            return Err(PeerError::Unverified);
        }
        let node = NodeId::new(id.bytes).ok_or(PeerError::Unverified)?;
        Ok(ProvenPeer {
            node,
            trust: decode_trust(state)?,
        })
    }
    fn recheck(&mut self) -> Result<ProvenPeer, PeerError> {
        let mut trust: c_int = -1;
        let verdict =
            unsafe { qihse_federation_tls_session_recheck(self.session.as_ptr(), &mut trust) };
        if verdict != 0 {
            return Err(PeerError::Revoked);
        }
        // Re-read identity after revocation check, not an IP-address hint.
        let mut peer = self.verified_peer()?;
        peer.trust = decode_trust(trust)?;
        Ok(peer)
    }
}
impl<'a> FederationConnector for NativeFederationConnector<'a> {
    type Link = NativeFederationLink<'a>;
    fn connect_verified(
        &mut self,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Link, PeerError> {
        let ip = match endpoint.ip() {
            IpAddr::V4(v4)
                if (v4.is_private() && !v4.is_loopback())
                    || (v4.is_loopback() && cfg!(all(test, mesh_native_fixture))) =>
            {
                v4
            }
            _ => return Err(PeerError::UntrustedHint),
        };
        let host = CString::new(ip.to_string()).map_err(|_| PeerError::UntrustedHint)?;
        let max_timeout = timeout.as_millis().clamp(1, 10_000) as c_int;
        let mut verdict: c_int = -1;
        let raw = unsafe {
            qihse_federation_tls_connect_to(
                self.context.as_ptr(),
                host.as_ptr(),
                endpoint.port(),
                max_timeout,
                &mut verdict,
            )
        };
        if verdict != 0 || raw.is_null() {
            // The native API returns NULL on failure and owns its allocation;
            // an unexpected non-NULL failure must still be freed.
            if !raw.is_null() {
                unsafe { qihse_federation_tls_session_destroy(raw) }
            }
            return Err(PeerError::Transport);
        }
        let session = NonNull::new(raw).ok_or(PeerError::Transport)?;
        // This check is only a best-effort peer-close observation; the P3
        // application-level acceptance exchange is still mandatory.
        if unsafe { qihse_federation_tls_session_peer_gone(session.as_ptr(), 50) } {
            unsafe { qihse_federation_tls_session_destroy(session.as_ptr()) };
            return Err(PeerError::Transport);
        }
        Ok(NativeFederationLink {
            session,
            _borrow: PhantomData,
        })
    }
}

#[cfg(all(test, mesh_native_fixture))]
mod integration {
    use super::*;
    use crate::{peer::authenticate_candidate, Candidate};
    use std::ffi::CStr;

    #[link(name = "qihse_mesh_fixture")]
    extern "C" {
        fn qihse_mesh_fixture_run(
            probe: extern "C" fn(
                *mut c_void,
                *const c_char,
                u16,
                *const u8,
                *const u8,
                c_int,
            ) -> c_int,
        ) -> c_int;
        fn qihse_mesh_fixture_revoke_server() -> bool;
    }

    extern "C" fn probe(
        context: *mut c_void,
        host: *const c_char,
        port: u16,
        expected: *const u8,
        local: *const u8,
        mode: c_int,
    ) -> c_int {
        // Never unwind through the C fixture, even if the native adapter regresses.
        std::panic::catch_unwind(|| probe_inner(context, host, port, expected, local, mode))
            .unwrap_or(99)
    }

    fn probe_inner(
        context: *mut c_void,
        host: *const c_char,
        port: u16,
        expected: *const u8,
        local: *const u8,
        mode: c_int,
    ) -> c_int {
        if context.is_null() || host.is_null() || expected.is_null() || local.is_null() {
            return 1;
        }
        let Ok(host) = (unsafe { CStr::from_ptr(host) }).to_str() else {
            return 2;
        };
        let Ok(endpoint) = format!("{host}:{port}").parse::<SocketAddr>() else {
            return 3;
        };
        let mut bytes = [0; 16];
        bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(expected, 16) });
        let Some(remote) = NodeId::new(bytes) else {
            return 4;
        };
        let own = if mode == 3 {
            remote
        } else if mode >= 6 {
            let mut local_bytes = [0; 16];
            local_bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(local, 16) });
            let Some(own) = NodeId::new(local_bytes) else {
                return 5;
            };
            own
        } else {
            NodeId::new([255; 16]).unwrap()
        };
        let hint = Candidate {
            endpoint,
            observed_at_ms: 1,
            ttl_seconds: 30,
        };
        let Ok(mut connector) = (unsafe { NativeFederationConnector::from_qihse_context(context) })
        else {
            return 6;
        };
        match authenticate_candidate(&mut connector, &hint, own) {
            Ok(mut link) => match mode {
                0 if link.identity() == remote
                    && link.endpoint() == endpoint
                    && link.current_trust() == Ok(RuntimeTrust::Trusted) =>
                {
                    0
                }
                4 if unsafe { qihse_mesh_fixture_revoke_server() }
                    && link.current_trust() == Err(PeerError::Revoked) =>
                {
                    0
                }
                6..=11 => {
                    if mode == 10 && !unsafe { qihse_mesh_fixture_revoke_server() } {
                        return 8;
                    }
                    let result = exchange_hello(link, own, [3; 16], 42);
                    match (mode, result) {
                        (6, Ok(_))
                        | (7, Err(ControlError::Invalid("identity/cluster binding")))
                        | (8, Err(ControlError::Invalid("HELLO acknowledgment mismatch")))
                        | (9, Err(ControlError::Frame(NativeFrameError::Closed)))
                        | (10, Err(ControlError::Peer(PeerError::Revoked)))
                        | (11, Err(ControlError::Frame(NativeFrameError::Timeout))) => 0,
                        (mode, result) => {
                            eprintln!("control mode {mode}: {:?}", result.err());
                            7
                        }
                    }
                }
                _ => 7,
            },
            Err(PeerError::WrongNode) if mode == 3 => 0,
            Err(PeerError::Transport) if mode == 1 || mode == 2 || mode == 5 => 0,
            _ => 7,
        }
    }

    #[test]
    fn native_verified_link_over_real_federation_tls() {
        assert_eq!(unsafe { qihse_mesh_fixture_run(probe) }, 0);
    }
}

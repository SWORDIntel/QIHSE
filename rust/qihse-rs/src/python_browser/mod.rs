//! Port of `python/qihse/browser` — the operator browser (the API display
//! surface): an authenticated fleet viewer, keyspace browser, federation pane,
//! guarded-action allowlist, WebAuthn relying party and loopback HTTP bridge.
//!
//! Authority model, unchanged from the Python package:
//!
//! * The bridge process holds NO ambient node credentials. Credentials arrive
//!   per login and live only in that session's fleet, which is torn down on
//!   idle timeout or logout.
//! * Every read and every guarded action executes over controllers
//!   authenticated as the logged-in principal.
//! * The SERVER enforces authentication, the system-domain gate,
//!   classification and replay; the bridge relays typed refusals
//!   (NOAUTH/NOPERM/...) and never fabricates success or emptiness.
//!
//! Slot hashing lives here; the fleet, keyspace, actions, WebAuthn and bridge
//! modules mirror the Python files of the same names.

pub mod actions;
pub mod bridge;
pub mod contract;
pub mod fleet;
pub mod http;
pub mod keyspace;
pub mod thermal;
pub mod v2;
pub mod webauthn;

use std::time::{SystemTime, UNIX_EPOCH};

pub use actions::{prepare_action, ActionArgs, ActionError, ActionRegistry, Arg, PreparedAction};
pub use fleet::{api_error, ApiError, AuthenticatedFleet, NodeSpec, SessionFleet};
pub use keyspace::{browse, census, fetch, key_meta, KeyEntry, KeyListing};

pub const SLOT_COUNT: u16 = 16_384;
pub const MAX_KEYS_PER_NODE: usize = 5000;
pub const PREVIEW_BYTES: usize = 4096;

/// Wall-clock seconds, the Rust counterpart of Python's `time.time()`.
pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug)]
pub enum BrowserError {
    BadArg(String),
    UnknownAction,
    Server { class: String, message: String },
    Controller(crate::controller::ControllerError),
    WrongReply(&'static str),
    UnseededOwner,
}

impl std::fmt::Display for BrowserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadArg(message) => f.write_str(message),
            Self::WrongReply(message) => f.write_str(message),
            Self::UnknownAction => f.write_str("action is not in the allowlist"),
            Self::Server { class, message } => write!(f, "{class}: {message}"),
            Self::Controller(error) => write!(f, "{error}"),
            Self::UnseededOwner => f.write_str("slot owner is not a seeded node"),
        }
    }
}

impl std::error::Error for BrowserError {}

impl From<crate::controller::ControllerError> for BrowserError {
    fn from(error: crate::controller::ControllerError) -> Self {
        match error {
            crate::controller::ControllerError::Server { class, message } => {
                Self::Server { class, message }
            }
            other => Self::Controller(other),
        }
    }
}

impl BrowserError {
    /// A server refusal for the session's own principal (`NOPERM`/`NOAUTH`).
    /// It is final: never fail over to another node and never render it as
    /// empty data.
    pub fn is_authoritative(&self) -> bool {
        matches!(self, Self::Server { class, .. } if class == "NOPERM" || class == "NOAUTH")
    }

    /// The connection died before or during the exchange (the Python fleet
    /// retries exactly once on these).
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            Self::Controller(
                crate::controller::ControllerError::Transport(_)
                    | crate::controller::ControllerError::Timeout
                    | crate::controller::ControllerError::Closed
            )
        )
    }
}

pub fn crc16(input: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in input {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub fn hash_tag(key: &[u8]) -> &[u8] {
    if let Some(start) = key.iter().position(|b| *b == b'{') {
        if let Some(end) = key[start + 1..].iter().position(|b| *b == b'}') {
            if end != 0 {
                return &key[start + 1..start + 1 + end];
            }
        }
    }
    key
}

pub fn keyslot(key: &[u8]) -> u16 {
    crc16(hash_tag(key)) % SLOT_COUNT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_hash_matches_documented_vectors() {
        assert_eq!(crc16(b"123456789"), 0x31c3);
        assert_eq!(keyslot(b"foo"), 12182);
        assert_eq!(keyslot(b"bar"), 5061);
        assert_eq!(keyslot(b"{user}.following"), keyslot(b"user"));
        assert_eq!(SLOT_COUNT, 16_384);
    }
}

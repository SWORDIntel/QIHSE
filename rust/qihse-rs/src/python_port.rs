//! Opt-in facade for the implemented subset of `python/qihse/__init__.py`.
//! Module names distinguish native storage and vector types from legacy crate
//! APIs; imports here do not switch the Python package or any C data plane.
//! `StorageUser` is a non-owning C principal: authentication and every storage
//! operation taking it are unsafe until auth-table lifetime/epoch is enforced.

pub use crate::python_peripheral::{
    parse_ipmi, HardwareProfile, HardwareProfiler, ThermalTelemetry, UwpCodec, UwpError,
};
pub use crate::python_remote::{AIMEMClient, DurableReceipt, MemoryHit, RecallMode, Scope};
pub use crate::python_storage::{
    Durability, EventRecord, EventScope, StorageDocument, StorageEventStream, StorageKv,
    StorageTimeSeries, StorageUser,
};
pub use crate::python_vector::{
    AnchorIndex, FTSIndex, FTSResult, KeystoneClass, NativeVectorDB, NeuralClassifier, Principal,
    VectorQuery, VectorResult,
};

/// `python/qihse/browser/__init__.py` exposes keyslot, SLOT_COUNT, NodeSpec,
/// SessionFleet. The Rust port of the whole browser package lives under this
/// path: authenticated fleet, keyspace, guarded actions, WebAuthn relying
/// party and the loopback HTTP bridge (`python -m qihse.browser`).
pub mod browser {
    pub use crate::python_browser::keyspace::{
        browse, census, fetch, key_meta, FetchDetail, KeyEntry, KeyListing, KeyMeta,
    };
    pub use crate::python_browser::{
        actions, bridge, fleet, http, keyspace, prepare_action, webauthn, AuthenticatedFleet,
        BrowserError,
    };
    pub use crate::python_browser::{keyslot, NodeSpec, SessionFleet, SLOT_COUNT};
}

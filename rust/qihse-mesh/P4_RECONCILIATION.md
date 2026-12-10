# P4 — authorized per-namespace automatic reconciliation

> **Status: partial.** Rust policy and scheduling code is committed, but the C F3/F8 anti-entropy execution bridge and multi-host data convergence are not yet integrated or tested.

The `reconcile.rs` API requires a `ConfirmedPeer` (P3 application-accepted, current mTLS enrollment), a current `GrantRegistry`, an explicit per-namespace replication policy, current authenticated principal labels (tenant, clearance, SCI) and a **current** `CurrentSyncAuthority` decision. A one-time successful TLS handshake cannot impersonate a tenant or bypass late revocation: the scheduler rechecks trust and enrollment epoch. A missing scope, mismatched trust domain/epoch, absent peer from the namespace's explicit allowlist, unavailable principal, inadequate classification or SCI, non-shareable LOCAL, QUORUM or LINEARIZABLE class, and a request to push under read-only policy all refuse before scheduling.

The `ReconcileQueue` is bounded (128 pending, four per peer), deduplicates concurrent tasks and cancels a disconnected/revoked peer's tasks without touching the local WAL. It exposes no context-free data read/write and **never** changes CT slot routing, issues a quorum write or claims durable completion on its own.

## Required execution bridge (not yet implemented)

Provide a Rust-native adapter for `VerifiedRejoinBackend` which calls the current QIHSE `qihse_rejoin_driver_begin/step/run` and `qihse_repl_sync_*` via a narrow C FFI. The native C routine is the source of truth for authenticated `qihse_user_t`, classification/SCI/tenant checks, durable delta/tombstone sequence and range checksum. It must compare both peer UUID and exact certificate with the P3 session, recheck the grant on every transfer, and refuse any unverified receive or checksum mismatch.

Persist the native cursor and source/ACK journal using QIHSE's existing store/WAL rather than adding another file-based database. An ACK is valid **only after fsynced apply + SHA-384 range verification**. A partition leaves pending events queued while LOCAL operations continue, and strong namespaces fail closed. Recover after interruption using existing F8 persisted rejoin progress. Unknown conflict policies produce explicit conflict objects; no silent LWW of credentials or exclusive ownership.

This PR **does not** claim that the queued tasks have run or that actual data was synchronized. `VerifiedResult` is a diagnostic report expected only from the trusted native backend; it confers no routing or authority. The current test mocks are unit fixtures and cannot replace integration with the authoritative C APIs.

## Tests

Added mock tests for an unauthorized tenant, insufficient classification/SCI, missing live scope, forbidden push, denied LOCAL/strong namespace auto-sync, duplicate work, zero checksum and cancellation. Authenticated low-clearance-to-high-data **actual adapter** tests are required before merge, including direct-ID, range, export, snapshot and tombstone paths.

Run on a real QIHSE build host:

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
make test-federation-repl test-federation-rejoin test-federation-f8
make test TEST_JOBS=32
```

Validation was not executed in the connector-only environment. Do not change deployed CT1 pins or use QDISC1 beacons as replication authority.

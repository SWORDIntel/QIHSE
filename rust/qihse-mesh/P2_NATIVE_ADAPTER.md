# P2: Rust peer identity lifecycle — development contract

> **Status:** proposed integration adapter, code committed but NOT compiled or exercised here. **Do not deploy to a live cluster.** This PR is stacked on QDISC1 P1 (#25).

The Rust `peer` module converts a QDISC1 `Candidate` (unauthenticated, possibly forged) into a restricted `AdmittedPeer` handle only after the `FederationConnector` backend returns evidence from a mutual TLS handshake plus a fresh check against the QIHSE federation identity/revocation/runtime trust registry. That handle intentionally exposes no query, membership, slot, CT1/CT2, or replication operations. A verified link is **not** authorization for the connection's future application RPCs.

`native` (behind `native-federation`) reuses existing `qihse_federation_tls_connect_to`, `qihse_federation_tls_peer_identity`, `qihse_federation_tls_session_peer_gone` and `qihse_federation_tls_session_recheck` via a narrow Rust FFI. No new trust store, CA or operator credentials. The caller **must** provide a live `qihse_fed_tls_server_t*` configured by the native QIHSE engine with its existing authorization store and principal; constructing that context belongs to the existing C host and is not silently invented by Rust. `from_qihse_context` is unsafe for that reason. Feature off by default; no ABI changes to C.

Build/test with a matching C native lib and Rust toolchain:

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
RUSTFLAGS="-L native=." cargo check --manifest-path rust/qihse-mesh/Cargo.toml --features native-federation
```

The `cargo check` example is not an end-to-end mTLS test: a native integration fixture must create the federation CA, *enrolled* source/destination identities, a revocation registry and runtime trust evidence with the existing test harness and exercise both positive and negative connection cases. The C `qihse_federation_tls_connect_to` API explicitly cautions that an initiating TLS 1.3 handshake can complete before the server has accepted the client's certificate. **A positive application-level acknowledgment is required before any state-changing work.** Until P3 implements that protocol, this connector remains a verified-link building block rather than an automatically joining daemon.

Negative scenarios: untrusted IPv4 endpoints, no certificate/unknown fingerprint, pending/revoked/expired identity, CRL failure, isolated/LOCAL_ONLY/QUARANTINED trust, self-node identity, trust changes on a live connection, simultaneous dials, and route/address hijacking. The code tests pure lifecycle cases with a mock; C-backed integration cases are **outstanding**.

**Acceptance for P2 complete:** actual Rust-to-C compiled native bridge and real two-node handshake on a disposable fixture; current-store revocation immediately refuses; no cleartext fallback, no synthetic Operator; valid link cannot mutate data without scoped RPC authorization. Expose this linkage only once real integration tests pass.

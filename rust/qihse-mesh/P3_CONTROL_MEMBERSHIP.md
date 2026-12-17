# P3 — Rust authenticated control framing and membership observations

> **Local integration only.** The Rust codec and in-memory verified-peer membership view now include a disposable, loopback-only HELLO/ACK proof over the **same** real C federation mTLS session. There is **no daemon-owned control worker, native durable grant adapter or consensus mutation bridge**. Do not mark membership convergence operational or deploy against the live CT cluster.

## Added contracts

- `control.rs`: strict canonical `QMSC` version-1 frame (92-byte header, max 16 KiB payload), typed HELLO/HELLO_ACK, membership digest, OWN_ENDPOINT, peer-id hint and namespace digest classes; no unknown critical flags, size mismatch or foreign identity.
- `decode_from_peer` rechecks the current native trust of the already TLS-verified peer and compares claimed sender, receiver and cluster IDs against the actual verified connection. It does **not** create authorization.
- `hello` generates a random challenge and request UUID; `ConfirmedPeer::establish` requires the matching authenticated HELLO_ACK before a membership API can receive messages. This addresses the QIHSE TLS 1.3 client-handshake acceptance asymmetry.
- `membership.rs`: `GrantRegistry` is the **current durable enrolled trust store** boundary, not a cache. OWN_ENDPOINT must originate from the verified node, match its actual TLS dial destination, and have a current grant/epoch/scope. Other IDs are filtered read-only hints. No API changes voters, certificates, scopes, slots or group membership.
- Deterministic SHA-384 digest of sorted locally approved node UUID/epoch records. This is a comparison hint, not a signed authority or a replacement for the actual F5 enrollment registry.

## Production integration required before completion

The opt-in `native-federation` bridge uses `qihse_federation_tls_control_write/read` for a single QMSC frame on the existing verified TLS session; the native owner bounds frames to 92 + 16384 bytes and each TLS frame to a 1–10000 ms deadline (synchronous trust-store rechecks may take longer), rechecks current trust, and reports closed, timeout, malformed and revoked distinctly. `native::exchange_hello` sends a fresh challenge and validates an ACK on that same session, binding the exact enrolled sender/receiver identity and cluster. This is **not** a daemon control worker or a general data channel. Integrate the verified C identity and grant registry with an explicit principal; no synthetic operator context or plaintext fallback. The P3 `GrantRegistry` trait's implementations are a privileged trust boundary and must deny NULL, revoked, pending or stale epochs. Native QIHSE C callbacks can be wrapped using Rust FFI after the ABI/ownership/audit contract is reviewed.

Implement reliable, rate-limited HELLO_ACK and own-endpoint exchange after each authenticated TLS session. Negotiate version/cluster and current enrollment epoch, and wire the resulting **observations only** into the existing (non-authoritative) topology hint view. Durable voting/member changes must use the existing scoped consensus and authenticated enrollment flows, not `observe_own_endpoint`. Preserve the existing CT map/recovery gates.

## Tests and outstanding validation

Rust unit tests cover control framing, invalid lengths/types/flags, wrong sender, challenge mismatch, stale enrollment epochs, current grant refusals, endpoint hijacking and order-independent membership digest. `make test-rust-mesh-native` additionally runs a disposable Rust-to-C two-node TLS fixture: enrolled positive HELLO_ACK, spoofed ACK sender, altered challenge, early peer close (explicit `Closed`, not an arbitrary socket error), silent-peer ACK timeout (explicit `Timeout`) and current-store revocation before HELLO. Fixture loopback policy exists only under `cfg(all(test,mesh_native_fixture))`; the native library and Rust executable use a matched checkout `libqihse.so` RPATH. This does not demonstrate a classified-data read path or durable membership convergence. Run:

```sh
cargo test --locked --offline --manifest-path rust/qihse-mesh/Cargo.toml --all-targets --jobs 30
make test-rust-mesh-native
# full suite remains a separate merge gate (not run for this scoped increment):
make test TEST_JOBS=32
```

Still required: daemon-owned control worker, exact principal-bound durable enrollment/grant adapter, two/three-node convergence, revocation during active ACK, replay/forged endpoint, restart/source-IP and mixed-version drills. Repository policy also blocks merging this new protocol adapter until a low-clearance/high-data negative authorization test runs in CI; the HELLO-only fixture has no classified-data read path, so it does not satisfy or waive that gate. No live deployment was performed. Upgrade instructions are in `P3_CONTROL_LOCAL_MIGRATION.md`.

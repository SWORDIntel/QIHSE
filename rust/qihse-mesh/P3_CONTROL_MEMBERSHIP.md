# P3 — Rust authenticated control framing and membership observations

> **Draft.** This PR is stacked on P2. The Rust codec and in-memory verified-peer membership view are implemented; there is **no native control-frame read/write worker or consensus mutation bridge yet**. Do not mark membership convergence operational or deploy against the live CT cluster.

## Added contracts

- `control.rs`: strict canonical `QMSC` version-1 frame (92-byte header, max 16 KiB payload), typed HELLO/HELLO_ACK, membership digest, OWN_ENDPOINT, peer-id hint and namespace digest classes; no unknown critical flags, size mismatch or foreign identity.
- `decode_from_peer` rechecks the current native trust of the already TLS-verified peer and compares claimed sender, receiver and cluster IDs against the actual verified connection. It does **not** create authorization.
- `hello` generates a random challenge and request UUID; `ConfirmedPeer::establish` requires the matching authenticated HELLO_ACK before a membership API can receive messages. This addresses the QIHSE TLS 1.3 client-handshake acceptance asymmetry.
- `membership.rs`: `GrantRegistry` is the **current durable enrolled trust store** boundary, not a cache. OWN_ENDPOINT must originate from the verified node, match its actual TLS dial destination, and have a current grant/epoch/scope. Other IDs are filtered read-only hints. No API changes voters, certificates, scopes, slots or group membership.
- Deterministic SHA-384 digest of sorted locally approved node UUID/epoch records. This is a comparison hint, not a signed authority or a replacement for the actual F5 enrollment registry.

## Production integration required before completion

Implement Rust `ControlChannel` I/O via the existing native mTLS session send/receive APIs **only after** checking their size limits and framing. Integrate the verified C identity and grant registry with an explicit principal; no synthetic operator context or plaintext fallback. The P3 `GrantRegistry` trait's implementations are a privileged trust boundary and must deny NULL, revoked, pending or stale epochs. Native QIHSE C callbacks can be wrapped using Rust FFI after the ABI/ownership/audit contract is reviewed.

Implement reliable, rate-limited HELLO_ACK and own-endpoint exchange after each authenticated TLS session. Negotiate version/cluster and current enrollment epoch, and wire the resulting **observations only** into the existing (non-authoritative) topology hint view. Durable voting/member changes must use the existing scoped consensus and authenticated enrollment flows, not `observe_own_endpoint`. Preserve the existing CT map/recovery gates.

## Tests and outstanding validation

Rust unit tests cover control framing, invalid lengths/types/flags, wrong sender, challenge mismatch, stale enrollment epochs, current grant refusals, endpoint hijacking and order-independent membership digest. These tests were **authored but not executed** in the connected repository environment, which lacks rustc/cargo. Run:

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
make test TEST_JOBS=32
```

Then perform a disposable two/three-node TLS integration, revocation during active connection, replay/forged endpoint tests, process restart with different source IP, mixed versions and no-operator-password default refusal. No live deployment was performed.

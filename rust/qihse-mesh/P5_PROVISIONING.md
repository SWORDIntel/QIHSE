# P5 — Rust-native enrollment preflight and zero-touch provisioning contract

> **Draft / partial.** Read-only Rust preflight implemented; unattended issuance and live daemon startup integration are not implemented here. This PR stacks on P4.

## Principles

New API/CLI tools are **Rust only**. Reuse the existing out-of-process `qihse-federation-ca` and durable F5 node identity store. The database must not gain the CA private key or become an enrollment authority. QDISC1 discovery uses its *own* 32-byte symmetric key, **never** the operator password, CA private key or QKP signing key. A preflight success is NOT proof the node is currently APPROVED: the runtime mTLS/native trust gate (P2) must recheck that before any federation action.

## Read-only preflight

The Rust crate now has `qihse-mesh-preflight --manifest PATH`. It parses an exact-version/field set, denies duplicates, missing or unknown fields, malformed UTF-8 and non-LAN addresses, then checks:

- 32-byte discovery key loaded with no-follow, regular-file, single-link, owner and 0600/0400 controls.
- Federation CA and node certificate PEM, CA self-signature, node signature verified by pinned CA public key, SHA-384 of the CA **raw public key** matching the out-of-band fingerprint supplied by the existing QIHSE CA tool.
- CA and node certificate validity window, exact node CN `QIHSE node <canonical UUID>` including any interior NUL or trailing bytes (both refused), and certificate serial equal to enrollment epoch + 1 (matching the current C issuer).
- Local private key is readable only under strict no-follow/permissions and matches the node certificate's public key.

All failure paths exit nonzero, without printing private keys or network secrets. The tool does **not** open a listener, issue a certificate, contact the cluster, mutate `fednode:` trust records or update the CRL.

Example non-secret manifest (all paths are operator-supplied and relative to the tool's working directory unless absolute locations are deliberately configured):

```text
QIHSE-MESH-ENROLLMENT-V1
cluster=00112233445566778899aabbccddeeff
node=11111111111111111111111111111111
epoch=5
interface=192.168.1.90
federation_port=17401
ca_cert=./keys/ca.pem
ca_fingerprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
node_cert=./keys/node.pem
node_key=./keys/node.key
discovery_key=./keys/qdisc.key
```

The CA fingerprint above is **illustrative only**, not a real trust anchor. Use a true CA public-key fingerprint recorded out of band and the exact node UUID/epoch from the authorized F5 enrollment. Never copy placeholder keys into production.

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
cargo run --manifest-path rust/qihse-mesh/Cargo.toml --bin qihse-mesh-preflight -- --manifest ./node.mesh
```

The current X509 validation uses OpenSSL. Post-quantum ML-DSA verification requires the QIHSE-approved OpenSSL/provider build; failing to load PQ certs must fail closed, NOT transparently downgrade to a legacy signature type.

## Deployment sequence (future integration)

1. Out-of-band operator creates/fixes trust domain and CA, issues and records node identity/epoch/scopes and current CRL. Sign each approved host identity with the actual CA process. No self-sign/self-enrollment from mesh discovery.
2. Provision files via approved secret delivery into host-owned private directories, with secure ownership and no world-readable discovery/private keys.
3. Run this Rust preflight; refuse startup on any pin/epoch/certificate mismatch.
4. Start local QIHSE engine/WAL first; the mesh discovery helper can start/stop independently and must not block local startup.
5. P2/P3 verified handshake + application ACK checks the live current F5 grant, CRL and policy; only then process peer membership/namespace policy.
6. P4 rejoin scheduler runs only namespaces explicitly assigned for sharing, with native cell-level authorization and checksum verification.

## Missing gates

- No automatic CA issuance/renewal or remote enrollment approval API; must remain an external/authorized control.
- No systemd generator or modification of existing cluster services. No runtime install, credential rotation, or firewall updates.
- No joint IPv6/VLAN/host networking drill, SELinux/AppArmor policy test or full supply-chain verification.
- Local offline all-target Rust tests (27) and release build passed on 2026-12-13; no live CA enrollment, mTLS integration or LAN drill was executed. Native-feature `cargo check --locked --offline --features native-federation --all-targets` passed type-check only, not linking or handshake. Strict default-feature and native-feature all-target Clippy pass locally; native-feature lint is a type-check, not a linked mTLS handshake.

The *operator goal* is zero manual **peer coordinates** once a host has been preauthorized; it is **not** zero trust bootstrap or anonymous enrollment.

**Upgrade note:** rebuild the Rust preflight executable with `cargo build --release --locked --offline --manifest-path rust/qihse-mesh/Cargo.toml --jobs 30` before using it to validate previously issued certificates. A certificate CN with an embedded NUL suffix that the old preflight truncated is now rejected; reissue such a certificate from the authorized CA rather than bypass the check. No stored QIHSE data migration or reindex is required.

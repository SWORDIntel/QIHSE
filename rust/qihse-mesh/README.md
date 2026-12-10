# QIHSE encrypted LAN discovery — Rust P1 implementation

**Scope:** P1 of [the zero-touch mesh federation plan](../../docs/plans/qihse_zero_touch_mesh_federation.md). This is an **observe-only Rust networking/API component**. It does not call CLUSTER MEET, add trust records, assign slots, authenticate users, perform replication or auto-join. The legacy C database, federation mTLS and QKP1 remain untouched. No new Python API components are introduced.

## Build and test

~~~bash
make mesh-discovery
make test-mesh-discovery
# Required full QIHSE validation for source changes (host with complete toolchain):
make test TEST_JOBS=32
~~~

The binary is at `rust/qihse-mesh/target/release/qihse-mesh-discovery`. Requires the Rust toolchain, OpenSSL development headers/library and Cargo access to the `openssl` and `libc` crates (or a pre-populated offline Cargo cache). **A Cargo test/build is not proof of authenticated federation admission.** Only P1 packet handling is covered.

## First-use (test LAN, one interface, explicit secrets)

~~~bash
# Run independently on each machine, before provisioning:
cargo run --manifest-path rust/qihse-mesh/Cargo.toml --bin qihse-mesh-discovery -- keygen --key-file ./qdisc.key

# Distribute the SAME 32 raw key bytes securely to the nodes in ONE authorized
# trust domain. Do not publish the key; never use QIHSE_OPERATOR_PASSWORD.
# Use an arbitrary non-zero, 32-hex-character cluster UUID, identical on peers.
cargo run --manifest-path rust/qihse-mesh/Cargo.toml --bin qihse-mesh-discovery -- run \
  --key-file ./qdisc.key --cluster-id 00112233445566778899aabbccddeeff \
  --interface 192.168.1.90 --fed-port 17401 --epoch 1
~~~

Both machines must use different real interface addresses, the **same cluster-id, key and epoch**, and reachable UDP multicast 239.255.71.42:17142 on the selected LAN. Port 17401 in this example is only the *future federation TLS listener's endpoint hint*. QDISC1 does not open that listener, verify it exists or make a TCP connection. It does not start automatically with `qihse-cluster-daemon` yet. The `--interface` value is a numeric IPv4 LAN address already assigned to the host. If no interface is ready, the sidecar may exit; QIHSE's local database continues unaffected.

To provision production secrets, use root-owned 0400/0600 files and systemd credentials or an authorized local secret mechanism. The test command above intentionally uses a relative path and a placeholder cluster UUID. `keygen` refuses to overwrite existing files and writes a raw 32-byte file; it is not an enrollment authority or CA.

## Wire format — QDISC1 v1

Network-byte-order integers; strict exact sizes:

| Offset | Size | Field |
|---|---:|---|
| 0 | 4 | ASCII `QDS1` |
| 4 | 1 | protocol version = 1 |
| 5 | 1 | message type = 1 (beacon) |
| 6 | 4 | discovery key epoch (non-zero) |
| 10 | 12 | GCM nonce: CSPRNG 8-byte boot prefix + big-endian 4-byte sequence |
| 22 | 2 | ciphertext length, exactly 64 |
| 24 | 64 | encrypted payload |
| 88 | 16 | AES-256-GCM tag |

All header bytes [0, 24) are GCM authenticated additional data. Plaintext consists of 16-byte cluster UUID, random 16-byte boot ID, random 16-byte per-advertisement ID, 2-byte advertised federation port, 2-byte TTL (1..60 s), 4-byte matching sequence, and 8-byte Unix milliseconds. A replay cache tracks (key epoch, nonce). A valid beacon must match the local cluster UUID/key epoch and not be older than 90 seconds or more than 15 seconds in the future. Key epochs have **no automatic rotation/overlap yet**; coordinated key rotation is P5 work. TLS and QKP identity validation are **not** replaced with group AEAD.

## Security boundaries

1. **No authority:** the only Rust output is a transient `Candidate { endpoint, observed_at_ms, ttl_seconds }`, and the CLI logs it as untrusted. The listener cannot mutate QIHSE storage, peer lists, user principals or slots.
2. **Encryption:** AES-256-GCM via OpenSSL EVP. Legacy QIHSE XOR veiling is not used. The group key only authenticates membership of *the discovery key group*, not an enrolled device, operator or principal.
3. **Restricted addressing:** a single explicit LAN interface; multicast TTL 1; the source IPv4 must be RFC1918/private and non-loopback; the kernel-observed source address (not attacker-supplied target text) supplies the candidate IP. No public Internet endpoints, reflection replies or unsolicited TCP connections.
4. **Input bounds:** exact 104-byte frame, max 1200-byte receive buffer, global 64-decode-attempts/second budget, at most 1024 replay entries, 256 logged candidates, no unbounded user-controlled decoding allocations.
5. **Replay/clock:** random prefix per launch; monotonic counter; no encryption after nonce counter exhaustion; no cross-epoch admission; observed nonce is rejected if repeated within bounded replay retention. **Limit:** replay cache is process-local; delayed replay beyond cache TTL or after process restart can create a *hint*, but never federation authority.
6. **Secrets:** 32-byte binary key, no fallback to operator password, no symlinks, no hardlinks, mode 0400/0600 (no group/world permission), root or effective-user ownership check. Key material is wiped on explicit drop; perfect zeroization of every OpenSSL/C stack copy is not claimed.
7. **Fail-closed:** wrong version/key/cluster/epoch, GCM tag failure, malicious length, unsupported source and clock skew all reject the candidate. Local database must not wait on discovery to become usable.

## Architectural handoff — P2 (NOT implemented)

P2 must add a Rust-controlled lifecycle that accepts `Candidate` as a **dial hint only** and binds it to the existing `qihse_federation_tls_connect_to` / `qihse_federation_peer_verify` trust pipeline via a narrow C ABI bridge (or migration of that transport to Rust). Only an enrolled certificate UUID, current CRL/revocation, runtime admission, scoped principal and namespace policy may authorize membership or data transfer. Never pass an unverified candidate directly to `qihse_cluster_bus_meet`; that code path mutates the topology's untrusted hint view. On an invalid or revoked peer, abort the secure channel but preserve local database usability.

Additional P2 work: authenticated peer-to-topology binding, candidate-to-peer dedupe, connection backoff, a dedicated Rust control-envelope parser, revocation rechecks, mixed-version handshake tests, no plaintext fallback, and low-clearance/high-classification denial coverage. P3+ add authenticated membership and P4+ add per-namespace replication. CT1/CT2 ownership is outside P1 and must remain explicitly gated.

## Remaining P1 limitations

- Only IPv4 RFC1918 LAN discovery (no IPv6, per-VLAN socket selection or WAN peer discovery).
- Multicast group socket binding behavior and interface isolation need real Linux multi-interface tests before production deployment. A configured interface does **not** constitute firewall enforcement.
- Helper does not yet run under the QIHSE daemon lifecycle; launch it independently. No automatic peer enrollment or session authentication.
- No live cluster or restart/rejoin soak results. Tests are deterministic protocol/unit tests; local network and real workload test evidence is still required.
- Rust dependencies and the complete QIHSE `make test TEST_JOBS=32` require an actual build machine; code checked into GitHub is not a substitute for compiling and running tests.

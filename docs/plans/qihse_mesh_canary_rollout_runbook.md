# QIHSE mesh — staged canary, evidence gates and rollback runbook (P7)

> **Draft / undeployed.** Supporting document for [zero-touch federation](qihse_zero_touch_mesh_federation.md) and stacked PRs #25–#31. The project is NOT yet wired into `qihse-cluster-daemon` as an autonomous mesh. This runbook does not authorize a live cutover, a certificate rotation, a data migration or a CT promotion.

## PR sequence and merge constraints

PRs are *stacked*, **not** independently rebased against `main`. Merge and validate in dependency order:

1. [#25](https://github.com/SWORDIntel/QIHSE/pull/25) QDISC1 Rust AEAD discovery, observe-only, build/test target.
2. [#26](https://github.com/SWORDIntel/QIHSE/pull/26) Rust candidate-to-verified-peer lifecycle and opt-in native TLS bridge.
3. [#27](https://github.com/SWORDIntel/QIHSE/pull/27) Rust canonical QMSC control envelope, HELLO/ACK and enrollment-gated observations.
4. [#28](https://github.com/SWORDIntel/QIHSE/pull/28) Rust scoped sync queue and native rejoin policy boundary.
5. [#29](https://github.com/SWORDIntel/QIHSE/pull/29) Rust read-only CA/cert/key enrollment preflight.
6. [#30](https://github.com/SWORDIntel/QIHSE/pull/30) Rust capacity-aware, proposal-only CT safeguards; no automatic promotion.
7. [#31](https://github.com/SWORDIntel/QIHSE/pull/31) Rollout gate state machine and this runbook.

**These PRs are partial implementation slices**, not a claim that all planned federation stages are complete. P2 lacks daemon-owned native context/session integration, P3 lacks control-frame runtime transport and durable C trust adapter, P4 lacks the C rejoin/sync executor and persisted verified ACK integration, P5 lacks the installer/service activation, P6 cannot act, and P7 cannot deploy. These gaps must be closed with follow-up code/reviews before an automated join or replication claim is made.

## Non-negotiable controls

- New client/control/RPC/API code is Rust, no new Python API subsystem. Existing C storage, native mTLS, CRL, CT authority and transport must remain authoritative.
- Discovery keys are **not** operator passwords, CA private keys, QKP keys, identities or authorization tokens. A valid multicast frame can create a candidate only.
- User/tenant/classification/SCI authorization is rechecked for every classified-capable query/stream/backup/transfer. Unknown and NULL contexts fail closed.
- A node with no network or no trusted peers serves local-authority namespaces. Strong writes require the correct **scoped** quorum; unrelated data access is not blocked.
- Old standalone all-slot owners are never implicitly merged. No slot transfer or successor promotion follows from seeing another host.
- Preserve all existing production static topology, CT1 pins, signed identities, root-only env files, CT2 maintenance fences and independently verified backups until actual migration gates close.
- No new GitHub Actions workflow. Run tests using existing Makefile harness. Observe vs actuation is separately gated.

## 0. Freeze preflight on the actual target machine

Capture live `git rev-parse HEAD` and `git status --porcelain=v1`, binary `sha256sum` and supported native ISA manifest on each host. Check QIHSE's existing `AGENTS.md`, `docs/OPERATIONS.md` and `docs/plans/cluster_recovery_20261109.md`. Inventory node index/slot map, CT1 primary and successor, approved QKP/public-key pins, per-namespace grants, actual C service principal, CRL generation, observed network interfaces, firewall policy and pending ownership recovery. Refuse a host if this inventory contradicts the reviewed build or if it has uncommitted work that would be overwritten.

Take separate **authenticated** full backups and retained deletion deltas from the current main stores and replica services, verify the backup containers and compare record counts/hashes with durable source positions. Do not clear or re-use the previous recovery stores. On a disposable test cluster only, test restore to a new directory before running any mesh experiment.

## 1. Build gate (no automatic activation)

From a clean disposable checkout of the reviewed branch and with the matching native C build/toolchain:

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
RUSTFLAGS="-L native=." cargo check --manifest-path rust/qihse-mesh/Cargo.toml --features native-federation
make test TEST_JOBS=32
```

Additionally execute current native federation, CT and low-clearance/high-data negative tests; the new adapter test must be **wired into the existing aggregate**. Run release build and sanitizer/fuzz cases on the exact deployed binaries. A partial or failed suite is a blocker, not a warning to ignore. The environment used to author these PRs had **no Cargo/rustc**, so no executable outcomes are claimed.

## 2. Progressive canary phases (safe sequence)

| Phase | Enable on disposable canary | Evidence to retain | Rollback |
|---|---|---|---|
| DISABLED | Existing QIHSE only, static peers | Baseline local reads/writes, current map, durable backups | None |
| OBSERVE_ONLY | Separate Rust QDISC1 listener on ONE authorized interface, no dial | Wireshark capture of 104-byte AES-GCM datagrams, CPU/memory, replay/flood counters, no new peer/slot entries | Stop sidecar; local DB unchanged |
| VERIFY_PEERS | Native C-backed verified TLS client on disposable listener, no state mutation | CA/ML-DSA/hybrid TLS group, certificate identity, CRL rejection and live-session revocation, application HELLO/ACK | Disable candidate dialing, keep local WAL |
| MEMBERSHIP_OBSERVE | Identity-bound Rust QMSC observations, digest-only convergence | Current F5 grants, no unsigned endpoint/authority escalation, no voter/slot change | Stop observer; no membership mutation |
| SCOPED_RECONCILIATION | ONLY explicitly authorized EVENTUAL/CAUSAL namespaces | SHA-384 anti-entropy manifests, tenant/SCI negative test, WAL/fsync/cursor/tombstone and crash-resume proof, conflict objects | Drain/cancel sync, keep per-peer durable progress and local writes |

The **Rust Rollout gate** in `rust/qihse-mesh/src/rollout.rs` permits only sequential stages and requires explicit recorded evidence for each transition. It is an in-process advisory state machine, not an OS service manager or trust authority. Boolean test reports do not replace actual fixture data and human review. A running sidecar must not self-enable stages based on its own logs.

## 3. Fault and attack drills

- P1: wrong group key/cluster epoch/TTL, malformed packet, forged advertisement, replay after restart, multi-NIC and VLAN leak, alternate-namespace network, multicast flood and cleartext sniffing.
- P2/P3: unknown/pending/revoked node, missing/invalid CRL, fresh policy downgrade, TLS post-handshake refusal, swapped peer identity, split endpoint/gossip poisoning, simultaneous reconnects, cert/key/CA rotation and failure to form a channel.
- P4: 24-hour partition, disconnected local writes, retries and duplicates, missed tombstones, corrupt content digest, lost ACK after fsync, WAL crash/replay, disk full, low-clearance peer asking for high-classification direct-ID/range/snapshot/export and slow-connection backpressure. Verify LOCAL remains independent and strong namespaces fail closed.
- P6 (future independent work): asymmetric ownership, isolated primary, A→B→C missed ancestry, CT1 successor replacement, capacity imbalance, promotion certificate validation and verified CT2 COPY→PERSIST→SWITCH→GC. No automation should be enabled merely because P1–P4 work.

## 4. Production posture and rollback

**Do not switch the current production daemon to auto mesh** until all P2–P5 runtime integration gaps and negative tests are closed. The only safe development invocation now is the separate discovery observer (`qihse-mesh-discovery`), preferably in a disposable network namespace.

To roll back observe-only, stop the separate Rust helper; do not run a data restore, regenerate keys, edit CRL, change CT ownership or restart QIHSE unnecessarily. For a future P3/P4 rollout, stop new peer dials, drain/cancel transfers safely, retain durable native cursors and WAL, disable mesh at service configuration, restore last reviewed binary/config version and verify authorized local read/write plus the authenticated CT slot map. A committed CT2 transfer can **never** be reverted by flipping a mesh flag; its own signed-receipt recovery and inverse transfer rules apply.

### Evidence of completion for the entire project

An already authorized host starts with *no static peer address list*, automatically finds another authorized host on an approved LAN or explicitly configured overlay, negotiates the native verified TLS/QKP trust, receives positive QMSC application acceptance, checks current membership and scopes, reconciles only permitted namespaces, and remains locally writable without any network. A revoked/unapproved node cannot join, read protected data or claim slots. Measured three-node fail/rejoin and security regression tests pass on heterogeneous native binaries. Until then, maintain the PRs as draft and report stage-level rather than end-to-end completion.

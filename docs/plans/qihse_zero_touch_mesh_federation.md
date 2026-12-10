# QIHSE zero-touch discovery, authenticated mesh join and local-first federation

> **Status: partial implementation — P1 encrypted discovery helper and Rust codec committed, observe-only; not built or integration-tested here. P2–P7 remain planned.** Repository baseline: main at 6e974d6f38cd5215bc8a9264a7de94c4a4a92a9e (2026-12-10). This is an additive migration design, not authorization to deploy, rotate secrets, migrate slots, or alter a live cluster. Delivery state remains governed by ROADMAP.md. This plan must not supersede the security and operational invariants in AGENTS.md.

## 1. Decision and outcome

> **Rust API migration rule (2026-12-10):** New discovery/control-plane APIs, RPC envelopes, SDK entry points, public request/response types and protocol handlers are implemented in **Rust**, not Python. Existing C database and durable-trust primitives are reused through a narrow, reviewed boundary as needed; do not introduce a parallel Python API. The first code slice lives in `rust/qihse-mesh/` (QDISC1 encrypted hint-only multicast with tests). It is not yet a joined cluster or automatic synchronization: subsequent phases will bind candidate hints to the existing authenticated federation TLS and policy mechanisms. Do not mark P2–P7 complete until independently verified.

Turn QIHSE into a **self-discovering, automatically reconnecting, locally sovereign federation**. An already enrolled node starts on a LAN or approved overlay, locates peers without an operator supplying every address, proves its identity automatically, converges permitted membership and namespace state, and rejoins after outages. If no peer is available it remains a valid local database. A brand-new node without a trust grant can be discovered, but **cannot acquire federation authority merely by appearing on the network**.

This is NOT a rewrite of authentication, a new consensus engine, a new database, or a distributed superuser. Implement it as a small lifecycle/orchestration layer around QIHSE's existing cluster bus, overlay discovery, federation identity, TLS/QKP1, replication, rejoin, scoped consensus and CT ownership transfer.

### What the operator experiences

1. Create a cluster trust domain once, offline, using the existing external federation CA. Issue an enrollment voucher/identity and install the discovery key and CA trust anchor on each machine via an authorized provisioning channel.
2. On a provisioned host, enable --mesh-auto with the appropriate trust domain, interface allowlist, and namespace policy. No --node list, expected node count, repeated manual peer pins, or hand-edited routing map should be needed for ordinary approved peer discovery and reconnect.
3. The node listens and advertises in the permitted LAN; optional approved non-LAN bootstrap sources remain available. An enrolled peer is authenticated and admitted using its current certificate, identity record, revocation state, runtime trust and scopes.
4. Approved peers exchange membership and replication-group summaries. They sync only namespaces that the deployment explicitly shares, with authorization and integrity checks at every transfer.
5. An isolated node reads/writes its authorized LOCAL namespaces and permitted EVENTUAL/CAUSAL data. QUORUM/LINEARIZABLE writes fail closed without the requisite scoped authority. When links return it resumes anti-entropy; it does not publish stale slot or lease ownership.

**Definition of zero touch:** zero repetitive manual peer address or session-password entry *after* an administrator has established the trust domain and allowed the node to join. Unrestricted zero-touch admission of arbitrary unknown machines is incompatible with the repository security contract.

## 2. Code and operational baseline (verified in repository, not runtime-tested)

| Current subsystem | Actual implementation/contract | Gap addressed here |
|---|---|---|
| tools/qihse_cluster_daemon.c | Cluster daemon accepts static --node/--slot-range-of and optional --join; topology at startup can be a config-time artifact. | Add a first-class automatic lifecycle to assemble approved topology without static peer arrays. |
| scripts/install_qihse.sh; docs/OPERATIONS.md §1.3 | Installer scans one /24 on fixed ports, prompts for expected peers and generates node-specific units/configuration. | Continuous interface-aware discovery, not installer-time subnet probing or re-running installer after adding hosts. |
| include/qihse_overlay.h; src/spinnaker/qihse_overlay.c | IRC dead-drop uses a shared HMAC secret (currently tied to operator password); DHT FIND/NODES 13/14 are bounded, unauthenticated dial hints. | Add LAN discovery and replace shared-operator-password bootstrap dependency; preserve DHT's hint-only gate. |
| src/spinnaker/qihse_cluster_bus.c; include/qihse_cluster_bus.h | UDP MEET, gossip, node capabilities and signed operational frames; veiling is XOR/HMAC-derived obfuscation, not confidentiality. | Reject hint-to-authority paths and secure any sensitive new multicast/bus payload with real AEAD or established sealed transport. |
| include/qihse_cluster_slot.h | Topology is keyed by a 40-character node ID; federation UUID mapping is derived and explicitly **not proof of identity**. | Bind the advertised address and topology ID to the authenticated certificate UUID; never grant access on the derived UUID alone. |
| include/qihse_federation_mtls.h; src/federation/qihse_federation_transport.c | TLS 1.3 mutual certificate transport, current enrolled-fingerprint lookup, runtime trust decision and a live-session recheck. Existing TLS group is hybrid X25519MLKEM768; QKP1 replication uses its separate existing PQ identity/pinning model. | Automatically select an authorized identity from the signed membership registry rather than configure every address/key pair by hand. |
| include/qihse_federation.h; docs/architecture/federation_security.md | Durable federation node identities, approval, revoke, scoped grants, signed gossip/replay state. | Single bootstrap and enrollment workflow + continuous reconciliation of approved membership. |
| include/qihse_federation_rejoin.h; src/federation/qihse_federation_rejoin.c | Explicit authenticated rejoin driver, manifests, resumable transfer and an ownership publication gate. | Trigger and resume it automatically for eligible peers, with scheduling, retry budgets and authorization checks. |
| docs/architecture/consistency_classes.md; sovereign_nodes.md | LOCAL, EVENTUAL, CAUSAL, QUORUM, LINEARIZABLE with local survivability during isolation. | Preserve independence by namespace, not merely process liveness. |
| docs/OPERATIONS.md §3.2.1 | Deployed CT1 namespace replicas are dedicated read-only processes, single-namespace pullers, with manually paired QKP pins. | Remove manual endpoint assignment only through a separate validated dynamic pinned-identity/role adapter. Do not claim this topology is already self-configuring. |
| docs/plans/cluster_recovery_20261109.md | Uneven three-host deployment; byte/capacity-unaware automatic CT2 balance is disabled; CT1 auto promotion and role recovery remain incomplete. | No automatic relocation/promotion on discovery. Keep these independent safety workstreams gated. |
| docs/OPERATIONS.md §0.1; docs/architecture/auth_persistence.md; daemon_auth_startup() | Legacy user/operator AUTH can be process-local; the separate durable auth authority refuses consensus mode without required freshness/publication interfaces. | Machine-to-machine auto-auth must not silently change or emulate the human principal authority model. |

Documentation has some older/stale statements (especially overlay signatures and rejoin/consensus history). Implementation acceptance is based on current code and executable negative tests, not a document status label.

## 3. Logical architecture

~~~text
                  LAN interface(s) / approved non-LAN hint sources
                          |                 |
                  QDISC1 encrypted       IRC/DHT/seed
                  LAN beacon + probe     (hints ONLY)
                          |                 |
                          +---- peer candidate queue ----+
                                         |
                                 bounded endpoint dial
                                         |
                          existing federation TLS 1.3 / QKP1
                                         |
                             peer identity + CA + CRL
                              enrollment + runtime trust
                                         |
                     authenticated membership/capabilities RPC
                                         |
                     per-namespace replication/authority policy
                       |                 |                |
                 LOCAL sovereign    EVENTUAL/CAUSAL   STRONG scoped
                 never blocked      anti-entropy      quorum/epochs
                       |                 |                |
                       +----------- local QIHSE ---------+
                                        |
                                WAL + durable journal
~~~

Define four distinct planes:

- **Discovery plane:** offers candidates, never grants membership, principal identity, slots, lease, replication or administrative authority.
- **Trust/identity plane:** existing CA, durable APPROVED/PENDING/REVOKED state, certificate UUID/fingerprint and runtime admission; authority comes only from enrolled grants and current decisions.
- **Secure control and data plane:** existing federation TLS/QKP1 plus a versioned QIHSE envelope; per-connection peer authentication and per-operation principal/namespace authorization, with revocation rechecks.
- **Ownership and consistency plane:** QIHSE namespace and CT/consensus contracts decide what can be replicated, routed or committed, separately from reachability.

Do not conflate a discovered endpoint, a topology array index, a federation UUID, a QKP identity, a human principal or a scoped replication member.

## 4. LAN discovery: mDNS-like, but actually encrypted

**mDNS itself is not encrypted and multicast cannot authenticate an unknown host.** Use a small native UDP multicast discovery protocol called QDISC1 for the requested encrypted announcements. Optionally expose a generic DNS-SD/mDNS hint for interoperability, with **no secrets, authorization data or stable node identifiers** in a public TXT record. Prefer an actual encrypted QDISC1 datagram for QIHSE-to-QIHSE discovery.

### QDISC1 proposal

- Scope: allowed LAN/VLAN interfaces only; link-local multicast with explicit TTL/hop limit 1. IPv4 and IPv6 where supported. Never silently bind a sensitive listener to all interfaces. Network namespaces and VLAN membership are policy inputs.
- Default: disabled until an administrator turns on --mesh-auto and provisions the **distinct discovery key** for this trust domain. Do not reuse QIHSE_OPERATOR_PASSWORD, CA private keys, QKP signing keys or database content keys.
- Datagram: versioned fixed header (magic, version, type, epoch, nonce, ciphertext length), AES-256-GCM or another vetted OpenSSL AEAD over canonical bounded fields, with the header authenticated as associated data. Target UDP payload <=1200 bytes; reject unknown versions, length mismatches and unexpected flags before expensive work.
- Discovery key: 256-bit randomly generated cluster-domain key under a root-only 0600 file or approved secret provider, rotated by a separately authorized operation. Key epochs support a short controlled overlap; a revoked member with a leaked group key can still send a beacon, but **cannot establish an approved federation session**. Do not use group AEAD as proof of which individual node sent the beacon.
- Nonces: unique per key epoch (e.g. fresh random boot prefix plus monotonic per-boot sequence); ensure persistence/boot uniqueness and enforce anti-replay by sender hint, nonce and bounded time window. Never recycle nonce/key pairs.
- Inner encrypted announcement: trust-domain UUID, advertised endpoint candidates, protocol/feature versions, short-lived boot identifier, rotating advertisement identifier, intended service, bounded capabilities digest, TTL and HLC/time sample. Actual signed node identity is established over mTLS, not by the beacon.
- Rate limits: at most a few announcements per 10s with jitter; bounded candidate table, global/per-interface/per-source dial budgets, exponential reconnect backoff and fast passive discovery. No automatic LAN-wide port scan in normal operation.
- Receive path: parse cap -> AEAD decrypt -> cluster-domain equality -> replay/rate checks -> endpoint candidate only -> mTLS authorization -> membership. Invalid input must have bounded allocation and CPU cost; never reflect a large payload to its source.
- Source-IP and interface constraints: drop loopback, multicast, unspecified, self and disallowed-range candidates; do not let an attacker redirect dials toward arbitrary public/private victims. Pin the advertised identity only after a valid secure-channel handshake.
- Security/privacy caveat: the group key can be copied from a compromised node, and multicast traffic still reveals timing and group participation to observers. Beacon encryption is defense-in-depth, not an individual host credential or anonymity guarantee.

Optional **unprovisioned-node enrollment** must run as a separate **PENDING** flow: operator-approved QR/CSR/out-of-band challenge or a short-lived, single-use **CA-signed voucher** containing node public key fingerprint, trust-domain UUID, allowed scopes, expiry, unique nonce and revocation handle. Do not reveal the discovery key to random unauthenticated nodes. With a pre-issued voucher the node can be installed unattended; without one it remains locally operational and requests approval.

## 5. Non-LAN discovery

Reuse the existing seed, IRC and DHT paths as alternative **hint suppliers**. Do not build a second authoritative peer registry. Deduplicate candidate hints by authenticated node UUID after handshake; queue bounded per-endpoint attempts before then. A remote host must have a viable network route: **mDNS/multicast does not cross routed subnets by default**, and neither IRC nor DHT guarantees NAT traversal for symmetric NAT, CGNAT, firewalls or blocked UDP.

For WAN, prioritize explicitly authorized WireGuard or routed private overlays. Keep current direct RFC1918/WireGuard replication default and I2P strict opt-in; do not open unrestricted Internet egress as an alleged prerequisite. For external rendezvous, the existing IRC/DHT may still be useful, but the advertised record becomes a disposable hint, never a trust grant. Remove dependence on the operator AUTH password as an IRC HMAC key with migration compatibility only under a controlled flag.

## 6. Connection, authentication and membership lifecycle

Proposed state machine (durable desired state plus ephemeral connection state):

~~~text
LOCAL_READY
  -> DISCOVERING -> CANDIDATE
  -> CONNECTING -> TLS_VERIFIED
  -> ENROLLMENT_CHECK -> TRUST_CHECK -> ADMITTED
  -> MEMBERSHIP_SYNC -> NAMESPACE_PLAN
  -> DATA_SYNC -> CONNECTED
  -> DEGRADED/ISOLATED -> DISCOVERING -> REJOINING -> CONNECTED

Unknown certificate/identity -> PENDING or REJECTED (never ADMITTED)
Revoked/invalid CRL/runtime quarantine -> REJECTED for federation;
                                          LOCAL_READY remains available
~~~

- On first boot, open WAL and local database **before** attempting network reachability. Discovery errors never block LOCAL_READY.
- Dedupe simultaneous connection initiation deterministically using the authenticated UUID pair and boot epochs; do not close the only valid connection until a replacement is verified.
- Use existing federation TLS contexts; the machine presents its provisioned certificate automatically, validates the exact federation CA, validates the peer cert UUID/fingerprint against the durable enrolled record, checks revocation/CRL and runtime trust. Bind trust-domain UUID and the expected peer identity to the completed handshake and to control-plane message AAD/transcript. Never perform TOFU or use the topology-derived UUID as proof.
- Recheck trust and scopes on every new stream/request and periodically on long-running sessions. On revocation or epoch change, terminate active replication/strong-write sessions immediately and discard queued transfers as policy requires. TLS resumption must not bypass current trust verification; initially disable 0-RTT for mutations.
- Make machine authentication automatic **not absent**: reuse a live authenticated peer connection and a scoped, short-lived, channel-bound delegation token for internal operations rather than sending the shared human operator password on each connection. A node certificate authorizes identification, NOT classified read, tenant impersonation or Operator rights.
- Keep the strict qihse_user_t (or typed equivalent) on classified-capable reads, exports, snapshots, iteration and replication. A remote object operation must carry and verify tenant, classification, SCI compartments, allowed namespace, purpose, token expiry, nonce and originating principal. Never map an arbitrary peer to GODMODE_OP.
- For user/admin client connections retain explicit AUTH (or implement a separate future typed credential federation with proper quorum freshness). This project **does not** remove user login or force the unsupported QIHSE_AUTH_MODE=consensus into service.
- After admission exchange signed membership digests, enrolled peer UUIDs, endpoint updates, node capabilities, protocol versions, allowed replication groups and revocation/trust epochs over secure transport. Endpoint changes are accepted only from the authenticated identity and have bounded TTL.
- Durable membership changes, scope grants, CA updates and group changes go through existing authorized QUORUM/consensus policy. Merely learning that a healthy peer exists does not add it to a voter set or alter quorum size.
- For every cluster topology entry maintain: authenticated federation UUID, 40-character bus/node ID binding, endpoints, trust-domain ID, certificate fingerprint, current trust/epoch, protocol capabilities and last observed health. Store authoritative state separate from candidates; store observed capabilities as unattested self-report, never admission evidence.

### Proposed versioned RPC envelope

Use existing TLS/QKP1 as the secure channel; **do not build another TLS or hand-rolled cipher**. A small canonical binary envelope with bounded fields suffices for:
MESH.HELLO, MESH.CAPABILITIES, MESH.MEMBERSHIP_DIGEST, MESH.MEMBERSHIP_DELTA,
MESH.JOIN_PROPOSE, MESH.JOIN_RESULT, MESH.NAMESPACE_SUMMARY, MESH.SYNC_REQUEST,
MESH.SYNC_ACK, MESH.HEALTH, MESH.GOODBYE.

Envelope includes explicit version, message type, payload length, request UUID, connection/boot UUID, authenticated peer UUID, generation/epoch and feature bits. Every write-like operation carries the existing mutation request id and authority context. Reject unknown critical features and unsafe downgrade; negotiate a bounded common version; permit old nodes to remain standalone/legacy without silent trust-policy weakening. Document encoding and byte-for-byte test vectors before implementing handlers.

## 7. Auto-sync must be selective, resumable and safe

1. **Policy first:** discover allowed namespaces and replication groups via authenticated metadata. LOCAL is never indiscriminately exported. EVENTUAL/CAUSAL may sync if an explicit per-namespace/tenant/classification/SCI sharing policy permits. QUORUM/LINEARIZABLE require their existing authority and freshness conditions.
2. **Compare first:** reuse F3 SHA-384 range manifests and anti-entropy. Exchange root summaries, diff ranges, then request only missing events/objects. Gossip is an accelerator, not replication correctness.
3. **Preserve evidence:** durable append/event sequencing; tombstones, generations, HLC, origin UUID and idempotency request IDs; dedupe out-of-order or retried events. Maintain per-peer/per-namespace durable cursors and checksum-verified bounded chunks. An ACK must mean durable acceptance, not mere reception.
4. **Conflicts:** LOCAL stays local; EVENTUAL/CAUSAL merge only under a declared schema-aware deterministic policy. Unknown/unsafe concurrent mutations become explicit conflict objects requiring review. No silent last-writer-wins for exclusive ownership, credential state, user classification or destructive changes.
5. **Rejoin:** drive qihse_rejoin_driver_begin/step/run automatically, with an authenticated, explicitly identified peer and existing persisted progress. Always replay, verify and reconstruct before publishing exclusive ownership; do not skip a state because a peer claims to be up to date.
6. **Backpressure:** control/discovery must remain responsive while large snapshots/deltas move. Quotas for concurrent syncs, bytes per second, RAM and disk reservations, batching, bounded queues and cancellation. Pause transfer without blocking local reads or causing a data-lossy GC.
7. **Data classification:** on receive, reject records that do not meet local principal, tenant, clearance/SCI and namespace policy. Snapshot, scan, query, delta, blob transfer and backup paths need the same negative tests. Cross-node query/scatter uses a purpose-scoped verified identity token; never inherits operator privilege.
8. **Replicas and slots:** do NOT automatically convert a newly discovered standalone node into a distributed primary. A solo node with all 16,384 slots and a separate solo node with all 16,384 slots are two independent authorities, not two compatible full-range owners. Joining a CT data-owner cluster is a separately gated COPY -> PERSIST -> SWITCH -> GC transaction with signed proof, durable receipts, acknowledged checksums, current epoch and rollback ability. A member can participate in federation metadata without owning CT slots.
9. **CT1/CT2 guard:** leave automatic failover/promotion disabled until the actual recovery plan's open work (generation/listener recovery, quorum-authorized promotion, replacement replica coverage) is verified. Keep automatic CT2 balance disabled on unequal-capacity hosts until byte/load-aware constraints are implemented. Discovery is never a reason to steal a slot or promote a replica.

## 8. Implementation map: minimal modules and hooks

| Work item | Reuse/extend | Suggested additive interface |
|---|---|---|
| Discovery transport | include/qihse_overlay.h, src/spinnaker/qihse_overlay.c | New include/qihse_mesh_discovery.h + src/networking/qihse_mesh_discovery.c for QDISC1; overlay remains a pluggable hint supplier. |
| Peer lifecycle | tools/qihse_cluster_daemon.c, cluster bus and federation transport | New include/qihse_mesh.h + src/federation/qihse_mesh.c for candidate queue, state machine, dedupe/backoff and policy hooks. |
| Trust/admission | federation identity, mTLS, CRL, runtime trust | Bridge approved UUID/fingerprint to topology and secure RPC; reuse existing verifier rather than new trust database. |
| Membership exchange | federation F5 records, signed bus, scoped consensus | Versioned canonical membership digest/delta adapter; no raw MEET side effect granting authority. |
| Dynamic pins | QKP1 existing replication peer pin checks | Resolve an allowed peer's current key from authenticated enrolled identity + replication-group policy, keeping exact mutual pin verification. No wildcard peer acceptance. |
| Rejoin scheduling | federation_rejoin, federation_repl, journal | Worker with durable cursors, per-namespace queue, bounded budgets and checksum/authority gates. |
| Operator UX | daemon CLI, install_qihse.sh, qihse launcher, docs/OPERATIONS.md | Optional --mesh-auto and --mesh-interface, --mesh-cluster-id, --mesh-discovery-key-file, --mesh-enrollment-file, --mesh-seed; status/peers/sync/approve/revoke/rotate subcommands where already-authenticated controller permits them. |
| Observability | federation metrics, status, F2 journal | Discovery candidates/dropped, handshake outcomes, trust denials, state transitions, sync lag/conflicts, reconnects, transfer bytes and denied disclosures; bounded labels and no classified data leakage. |

Do not increase global architectural complexity by implementing new credential stores, a separate distributed SQL catalog, a second consensus algorithm or a dynamic plugin framework. Preserve existing ABI by adding opt-in APIs with canonical public declarations; update C/Python/Rust callers and documentation when the actual implementation changes.

## 9. Phased execution / PR breakdown

### P0 — freeze contracts, capture reproducible baseline (no behavior changes)

- Inventory actual daemon mode, persistent auth settings, listener bind/egress policy, current CT1 and CT2 owners, group membership and live replication pins.
- Pin source revision, active binaries, unit configuration, keys/cert fingerprints (not private keys), WAL/backup generations and initial failure drill results.
- Write protocol threat model and separation-of-powers matrix. Resolve contradictory comments/docs (IRC HMAC vs claimed ML-DSA; legacy veiling; rejoin ownership gate wording) by reference to tests/source.
- Baseline existing targets: test-overlay, test-dht-peer-exchange, test-bus-signed-ops, test-federation-f5, test-federation-mtls, test-federation-repl, test-federation-rejoin, test-pqc-handshake, test-resp-cluster, test-ct-brain-balance and security-regression tests. Record failures without treating a stale result as current.
- **Exit:** signed-off threat model, reproducible 1/2/3-node fixture, known-issue ledger, compatibility policy and no change to existing deployment.

### P1 — LAN discovery only, with authority interlock

- Implement QDISC1 codec, multicast interface lifecycle, key epochs, rate/replay/size limits and hint queue; do not dial in the first PR.
- Add deliberate --mesh-auto opt-in; existing --join/--node deployments unchanged.
- Add tests: spoofed/forged beacon, group-key leak cannot admit membership, replay, malformed lengths, oversized datagram, multicast flood, IPv4/IPv6 interfaces, wrong cluster, no-network standalone.
- **Exit:** approved hosts can see bounded candidates; receiving a packet cannot change membership, slots, ACL, trust, user account or stored data.

### P2 — automatically authenticated peer connections

- Implement deduped candidate dialing into existing federation mTLS; verify CA, enrolled fingerprint/UUID, revocation, runtime trust and allowed cluster UUID. Reuse existing session recheck.
- Add peer-identity-to-topology binding and a per-purpose least-privilege principal/token model for internal RPC. Do not automatically issue Operator privileges.
- Add tests for wrong CA/cert, pending/revoked node, stale CRL, cloned node ID, swapped endpoint, failed runtime attestation and connection races.
- **Exit:** rebooted approved peers reconnect without password reentry or per-host explicit IP configuration; a detected unknown node is not admitted.

### P3 — secure membership and capability reconciliation

- Introduce versioned membership digest/delta and capability RPC over authenticated sessions, with current trust/epoch recheck. Store approved peers separately from transient endpoint hints.
- Use existing F5 enrollment APIs and strong group membership authority. Dynamically update reachable endpoints and liveness, never auto-add voters.
- Test poisoned hint tables, divergent membership views, mixed-version nodes and revoked peers on live sessions.
- **Exit:** every approved node converges on permitted membership/endpoint view without a shared static --node list.

### P4 — automatic per-namespace anti-entropy

- Implement scheduler and persisted per-peer/namespace cursors around existing manifest/rejoin/replication APIs. Use operator-declared replication groups and purpose-scoped permissions.
- Verify snapshot/delta/tombstone/cursor handling, conflict objects, classification/SCI/tenant checks, WAL fsync, low-disk behavior, corrupt chunks and crash-resume.
- **Exit:** disconnect/reconnect produces digest-verified convergence only where policy permits; LOCAL remains writable throughout; no protected payload is disclosed by a low-clearance peer.

### P5 — zero-touch enrolled host provisioning and UX

- Extend installer to generate and install node identity, CA and separately provisioned discovery key or pre-issued voucher under strict filesystem permissions; make static installer scanning optional legacy behavior.
- Configure systemd node units to come up independently. Add actionable peer diagnostics that distinguish DISCOVERED, PENDING, ADMITTED, SYNCING, HEALTHY and QUARANTINED, plus clear reason codes and manual pause.
- Test reinstall, hostname/IP change, NIC changes, IPv6, multiple VLANs, two unrelated trust domains and secrets rotation.
- **Exit:** new *pre-authorized* machines join with no manual peer coordinates; unapproved machines require explicit approval.

### P6 — optional CT ownership/replica integration

- Separate PRs only after P1–P5: dynamic identity pins for existing dedicated CT1 replicas; automatic role discovery within authorized replication groups; capacity-aware CT2 balancing; authority-gated CT1 failover.
- Execute 3+ node destructive fault drills on disposable test data first. Prove durable handoff, old-owner fencing, restart/rejoin, correct slot ownership, and no split-brain or orphaned records.
- **Exit:** only enabled after the specific recovery-plan gates are closed; otherwise mesh remains a membership/replication feature, not an auto-failover promise.

### P7 — gated rollout, not a flag day

- Shadow discovery (observe only) -> approved peer dial -> membership sync -> namespace sync -> optional ownership features. Roll out one canary node then a non-production multi-node cluster.
- Keep static --node/--join path as rollback until migration verified. Never downgrade an existing hardened configuration to permissive cleartext.
- Disable mesh without changing local storage, data formats, certificate authority or ownership. Stop the discovery worker, drain sync, retain WAL and cursors; revert binaries and restore explicit pinned peer config if needed.

## 10. Acceptance matrix (must test)

| Scenario | Required result |
|---|---|
| Single node, no network, cold restart | Local service and authorized LOCAL writes immediately available; no quorum dependency. |
| Two/three pre-enrolled nodes, same allowed LAN | Bounded automatic discovery, mTLS identity binding, membership convergence; no manual --node list. |
| Previously unknown/new unprovisioned node | Can be observed as candidate only; cannot write, vote, read classified data, claim slots or obtain credentials. |
| Same LAN, different cluster ID/key | No membership or information leak; bounded rejection. |
| Spoofed/modified/replayed discovery or DHT response | No authority, no unbounded allocations/reflection, no endpoint poisoning beyond bounded hint queue. |
| Revoked node with current discovery key | Dial may be attempted, but live federation channel denied/terminated; local database unaffected. |
| Node gone for 24h, backlog, restart mid-sync | Durable cursor resumes; checksums, tombstones, idempotency and conflict provenance preserved. |
| Network partition, asymmetric routing, stale HLC | LOCAL and permitted EVENTUAL operations continue; strong operations fail closed without scoped quorum. |
| Two isolated solo nodes each claiming all slots | Never silently merge their slot authority or data; require explicit migration/ownership contract. |
| Long-lived authenticated connection after scope revocation | Next protected operation denied; queued transfers halted under policy. |
| Low-clearance peer requests high-classification/SCI data | No protected payload at query, direct lookup, delta, snapshot, export or backup surface. |
| Offline/legacy/hardened peers mixed | No automatic downgrade; legacy peers remain on existing explicit paths, or isolated. |
| Multi-NIC, IPv6, VLAN, address change, 256-node cap | Only authorized interface/cluster scope; consistent de-duplication, bounded memory, no liveness storms. |
| Heterogeneous T420/T320/730xd-like profiles | No implicit slot-count rebalance on unequal capacities; no capacity-hostile moves. |
| 10k forged beacons/min in isolated test namespace | Discovery CPU, memory, outbound dials and log volume remain bounded; local query service available. |

Suggested **engineering targets**, not verified benchmarks: <=5 seconds from LAN discovery to first verified peer under healthy local network, <=30 seconds for membership convergence in a small cluster, no persistent discovery activity that measurably degrades local p99 reads. Measure and refine on actual heterogeneous hosts rather than hard-code these as correctness guarantees. Bulk transfer time is dataset-dependent.

Use the repository's required full validation command **make test TEST_JOBS=32** for code PRs, plus each targeted adversarial/network/partition drill. The QIHSE AGENTS.md low-clearance/high-data negative test must be CI-wired for every new protocol/data adapter; do not add new CI machinery if existing test harness covers it.

## 11. Upgrade/migration contract

- Backward compatibility: legacy CLI, existing operator AUTH, existing fixed topology, CT1 read-only replicas, QKP1 and TLS trust paths remain unchanged by default.
- New config is **opt-in** and must be checked against the runtime network exposure profile and host firewall (enforcement remains external). One trust domain per instance unless explicitly designed otherwise.
- No stored data migration for P1/P2/P3 discovery/control changes. P4 may add a *versioned* small local mesh cursor/peer-state namespace; only operator-authorized, atomic, fsync-backed records, never principal password verifiers. P6 CT migration is a data/ownership migration governed by its own plan and verified backups.
- Secrets: store only approved handles and public fingerprints in QIHSE, not discovery secrets or private CA keys in the database. Discovery key handling and rotation must be a separate reviewed deployment step.
- Identity renewal/rotation: preserve UUID with fresh certificates under operator authority and explicit enrollment epochs; do not allow old certificates to resurrect revoked identities.
- Disable and rollback: --mesh-auto=off stops discovery/control-plane autojoin while existing local namespaces and WAL remain usable. Do not roll back a committed ownership transfer merely by flipping the mesh flag.
- Deployment runbook must name exact command paths, env vars, service-unit updates, backup, health checks and rollback conditions, avoiding absolute checkout paths inside repository files.

## 12. Deliberate exclusions and decisions still needed

1. Default QDISC1 encrypted multicast vs public minimal mDNS hint: recommend encrypted QDISC1 for managed QIHSE; allow optional DNS-SD only as a harmless hint.
2. Trust bootstrap for first machine and fresh members: recommend external CA plus short-lived scoped enrollment vouchers; do not auto-approve arbitrary LAN hosts or run the CA private key inside QIHSE.
3. Definition of automatic synchronization: recommend per-namespace policy, not blanket database mirroring; an operator must name datasets permitted to leave a node.
4. Relationship between federation membership and CT slot ownership: recommend independent toggles; membership never implies slot ownership or voting rights.
5. Non-LAN reachability: retain existing approved WireGuard/I2P/seed paths rather than asserting multicast or unassisted UDP hole-punching works through every NAT.
6. Future credential authority federation: separate design requiring consensus-backed durable publication/freshness. This plan deliberately does not work around the present fail-closed guard.

## 13. Implementation review gates

- **Security gate:** protocol threat model, CA/key custody, admission scope, replay and downgrade tests, principal propagation, revocation behavior and negative classified-data tests all pass.
- **Data gate:** preserved baseline backups, measured anti-entropy convergence, no dropped tombstones/ACKs, deterministically resolved or exposed conflicts and restart-safe transfer journals.
- **Availability gate:** standalone usability under missing network, DNS, discovery key rotation failure, untrusted hints, revoked peer, partition and corrupt remote data.
- **Ops gate:** observed listen/egress profile, explicit authorized interfaces, compatibility fallback, troubleshooting, key rotation and human-readable rollback instructions.
- **CT gate:** no automatic rebalance or promotion without a separate proven authority/capacity/durability contract.

**Bottom line:** QIHSE already has most of the *primitives*. Build the missing lifecycle controller and encrypted local hint mechanism; keep admission anchored to approved durable node identities, keep replication selective, and never let connectivity become a prerequisite for local operation.

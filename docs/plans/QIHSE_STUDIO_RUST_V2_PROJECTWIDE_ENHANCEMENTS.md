# QIHSE Studio Rust v2 — Project-wide improvements and engineering tricks

> **Status: selected stack accepted 2026-12-12; implementation backlog remains incomplete.** [ROADMAP.md — Studio web platform](../../ROADMAP.md#studio-web-platform) is authoritative for the React/TypeScript/Vite + Rust/Axum/Tokio decision, HTTP/SSE/WebSocket choices, resource measurements and S0–S5 migration gates. The original cross-project backlog was prepared against `main` at `abafeea57a6fbafb3c15a610cbcf345385caaffd` on 2026-12-10; its historical findings and test records are dated evidence, not a fresh status audit. Selecting this stack does not complete the migration or automatically accept every separate engine proposal. New API/service work is Rust; the existing C database, native security and durable ownership remain authoritative. No deployment, credential rotation, CT migration, stored-data change or new GitHub Actions is authorized by this documentation decision.

## Bug-sweep implementation status (2026-12-10)

**Source fixes added to this Studio PR (#32):**

- `portal/src/Qihse.Studio.Server/Middleware/StudioAuthMiddleware.cs`: require the configured bearer for every API and SignalR read/negotiation; no LAN/loopback anonymous bypass. Remote plaintext API requests now refuse, and query tokens are restricted to actual WebSocket upgrades at the exact hub path.
- `portal/src/Qihse.Studio.Server/Program.cs`: listener defaults to loopback; preserve LAN transport gate and route CORS preflight before the bearer middleware without serving protected data.
- `portal/src/Qihse.Studio.Client/src/App.tsx` and `src/hooks/useSignalR.ts`: remove browser-persistent localStorage bearer; provide explicit in-memory token unlock/lock, cancel old requests and clear state on token replacement, with authenticated WebSocket-only legacy transport.
- `portal/src/Qihse.Studio.Client/src/views/ClusterMeshView.tsx` and `src/lib/slotMap.ts`: no fabricated all-slot owner for empty telemetry, inclusive end-slot ring geometry, strict parsed ranges with overlap/gap/malformed warnings; disable unimplemented MOVESLOTS action; mark static throughput numbers as historical rather than live.
- `portal/tests/StudioSecurityRegression/`: actual ASP.NET Core middleware negative/positive test harness; `portal/tests/slot-map-regression.mjs`: seven runtime hash-slot geometry tests; both wired to the existing GNUmakefile aggregate as `test-studio-auth` and `test-studio-slotmap`.

**Validation executed:** the committed TypeScript slot-map helper and its tests were independently mounted with identical Git blob hashes, and Node v22.16.0 passed **7/7** tests. **Not executed:** .NET 8 security harness (dotnet unavailable here), Studio React build, `make test TEST_JOBS=32`, deployment or live HTTP/SignalR handshake. A source hotfix does **not** establish that the deployed service is patched. The temporary shared-token middleware is not per-principal authorization; the Rust v2 migration remains necessary.

**Independent native bugfix PRs (not merged by this Studio change):**

- [#33](https://github.com/SWORDIntel/QIHSE/pull/33) repairs a HASH bulk-load NULL dereference, adds hash/wrapper negative tests and clarifies native semantics. Full engine tests pending.
- [#34](https://github.com/SWORDIntel/QIHSE/pull/34) repairs unchecked trace JSON export growth and escaping, inherited trace IDs, weak random IDs and allocation safety. The exact committed tracing source passed an isolated GCC C99 ASan+UBSan smoke with a large payload; full engine tests pending.

These are separate reviewable PRs to keep native changes out of the Studio migration diff.

---

### Second sweep — fabricated telemetry and plaintext backend transport

**Additional source fixes committed to Studio PR #32 (not deployed):**

- `Services/QihseRespClient.cs` previously sent shared QIHSE `AUTH` over plain TCP to **any RFC1918 endpoint**, without an authenticated QKP/mTLS peer handshake. The legacy client now refuses non-loopback connections and missing credentials; only an explicitly authorized local endpoint can receive the password. This is an **intentional temporary loss of remote LAN telemetry** until the Rust v2 bridge uses pinned QKP/mTLS and current enrolled principal. The query/UI layer must never silently fall back to cleartext or anonymous RESP.
- `Services/ClusterMeshService.cs` previously **fabricated numeric measurements** (QPS, memory, P50/P95/P99 latency, vector residency, operation counts, 16,384 active slots) and even inferred `HEALTHY_OK` from a count of responding nodes. Every unmeasured number now serializes as `null`; an authenticated RESP PONG says only `RESP_AUTHENTICATED_REACHABLE`, not quorum/CT ownership health. The source no longer invents a current owner map or remote servers from hard-coded fallback inventory, IPs, roles or hardware. It rejects malformed inventory candidates and labels bare TCP/SSH reachability as `*-reachable-unverified`, never as a healthy QIHSE node.
- Discovered LAN nodes now use the stable 40-hex cluster ID rather than hostname-derived `node-...` display keys; existing clients are replaced on changed endpoints. This ID is **not cryptographic identity proof**; actual federation UUID and ownership validation remains separate.
- `Models/NodeModels.cs` and React `types/index.ts` express unmeasured metric fields as nullable. `TelemetryView.tsx`, `ClusterMeshView.tsx`, `Header.tsx` display unknown values as `—`/`UNAVAILABLE`, not fabricated 0 or `HEALTHY_OK`. Old benchmark figures and disabled vector actions are labelled historical/unavailable.
- `portal/tests/StudioSecurityRegression/Program.cs` adds cold-start assertions that no fleet metrics are invented, plus non-loopback plaintext RESP refusal. These C# tests remain **authored but unexecuted** because .NET 8 was unavailable here.

**Potential compatibility impact:** legacy Studio cannot poll remote QIHSE nodes over plaintext RESP anymore. It continues to serve local-loopback data where credentialed, while the Rust v2 QKP/mTLS adapter is built. This is a security fix, not an automatic remote-mesh transport implementation. No stored data migration or privileged key changes are required.

**Verification outstanding:** `dotnet run --project portal/tests/StudioSecurityRegression/StudioSecurityRegression.csproj --configuration Release`, `npm run build` and `make test TEST_JOBS=32` must pass before merging/deployment. The already completed 7/7 slot-map tests do not establish C# or React integration correctness. Preserve the old reviewed production binaries and units for rollback.

### Third sweep — test isolation and cross-engine follow-up (2026-12-11)

- The interim React SignalR hook now clears its previously displayed snapshot on disconnect/reconnect. A stale view is not authoritative state after transport loss or revocation. This remains a temporary bearer-token implementation, not a substitute for Rust per-principal streaming authorization.
- The Studio cold-start regression harness's duplicate using directive (with warnings-as-errors) was corrected. `Studio:InventoryDirectory` now permits an explicitly configured inventory root, and the test injects a non-existent temporary root and dummy local credentials rather than reading a real host's `/etc/qihse` inventory/credential files. This is test-harness isolation, not an implementation of new user authority.
- [PR #33](https://github.com/SWORDIntel/QIHSE/pull/33) now also preflights index metadata and row arity to prevent malformed inputs from partially mutating multiple indexes; it synchronizes `index_manager_count`. The index `find` borrowed-pointer lifetime under concurrent drop remains an open API limitation.
- [PR #34](https://github.com/SWORDIntel/QIHSE/pull/34) adds a mutex to serialize tracing tag/status changes with JSON export, without changing the public span struct. A concurrent stress fixture was authored. The updated synchronization changes need fresh ThreadSanitizer/ASan and full integration tests; earlier smoke results do not validate the new lock.
- [PR #35](https://github.com/SWORDIntel/QIHSE/pull/35) repairs the native SQL extension parser that discarded `SAMPLE ... OFFSET`, with checks for empty/malformed syntax and new hard assertions. This is a separate draft engine PR, not a completed SQL language implementation.

**Current evidence:** source and file revisions are committed and verified through the connected GitHub repository. No .NET/native full-suite runtime or production-cluster validation has occurred in this pass; in particular the newly authored regression tests must run on the project's actual build hosts before merging. No new Python API code was introduced.

---

## Delivery target: consolidate Studio with the Rust operations service

Replace the Studio ASP.NET/SignalR host with the selected Axum/Tokio service while retaining the React/Vite TypeScript client at `portal/src/Qihse.Studio.Client`. Reuse the existing Rust browser/operations principal, session, WebAuthn, CSRF, domain and test-fixture work; move HTTP and streaming onto the maintained async framework. The existing threaded Rust HTTP adapter and partial `/api/v1` implementation are migration inputs, not completed Studio parity. Keep the legacy hosts available for required capabilities and rollback until S0–S5 are satisfied, then retire superseded services while preserving independent SDK/CLI consumers. Lower service resource use must be measured with equivalent features and authorization. The current C engine remains in place.

### Observations from current code, separated from proposals

| Evidence | Consequence | Required response |
|---|---|---|
| `portal/src/Qihse.Studio.Server/Middleware/StudioAuthMiddleware.cs`: LAN/loopback GET and hub accesses pass without a bearer token. `Program.cs` defaults to `http://0.0.0.0:5100`. | A private address is treated as a read authorization. Telemetry/slot information can be exposed to an unauthenticated LAN client. | Fix the deployed middleware as an urgent independent hotfix; Rust replacement must require an authenticated principal for every API/stream. No implication that CORS or RFC1918 sources prove identity. |
| `portal/src/Qihse.Studio.Client/src/App.tsx` reads `qihse_studio_token` from `localStorage`; `useSignalR.ts` forwards the bearer and performs an immediate REST fallback. | A bearer can be persistent in JS-readable storage; broad browser injection would expose it. Authenticated stream and REST semantics differ. | Replace with authenticated session, HttpOnly/Secure/SameSite cookie under HTTPS, short-lived CSRF-bound action tokens and in-memory UI state. Protect WebSockets/SSE by the same principal. |
| `ClusterMeshService.cs` polls in a `Task.Delay(100)` loop and keeps remote RESP connections; `QihseRespClient.cs` uses command-scoped timeouts and a bounded parser. | Potential repeated backend work and stale fan-out; does not create true push telemetry. Native RESP credentials remain in a long-lived display service. | Use explicit sampling budgets, deduplicated snapshots, coalesced streaming, per-node freshness and a least-privilege dedicated service principal. Preserve bounded parsers. |
| `VectorController.cs` and `ClusterController.cs`: `POST /api/vector/search` and `POST /api/cluster/moveslots` deliberately return 501. | These are not finished action APIs and cannot be treated as wire-compatible in the rewrite. | Preserve 501/explicit unsupported until native authorization and durability contracts exist; do not simulate a successful command. |
| `rust/qihse-rs/src/lib.rs` has legacy convenience `KVStore::get/delete/exists` methods passing a NULL C user, while later Rust wrappers define an explicit `User`. | In a security-enforcing runtime these calls should fail closed rather than grant access, but their ergonomic API risks misleading callers and duplicates the security-bearing surface. | Audit, deprecate and replace only after mapping consumers: all classified-capable reads/writes require a typed current principal, no implicit GODMODE and no NULL fallback. |
| `docs/architecture/secondary_indexes.md` records a non-BTREE bulk-load NULL dereference, inconsistent integer hash-key encoding and mixed-arity manager restrictions. | Concrete engine-correctness risks, distinct from Studio. | Separate engine fix PR with assertions and negative tests, linked from Studio's diagnostics backlog. |
| `docs/architecture/operational_protocols.md` records missing parent trace-id inheritance and `SAMPLE ... OFFSET` parsing loss. | End-to-end traces and SQL semantics may mislead operators. | Independent fixes and regression tests before advertising them as complete. |
| `docs/architecture/distributed_query_planner.md` describes a document-store dispatch hook that does not exist. | A paper multi-engine query plan cannot substitute for an executable engine path. | Prove the dispatch with a real negative+positive test; otherwise display UNSUPPORTED, not a successful route. |
| `docs/plans/qihse_w12_baseline_audit.md` states vector index lifecycle/candidate-recall qualification limits. | Synthetic microbench wins can silently conceal rank/recall or security regressions. | Exact FP32 ranking and authorization checks must be mandatory in any runtime optimization acceptance harness. |
| `docs/architecture/cluster_brain.md` and `docs/plans/cluster_recovery_20261109.md` retain CT2 and CT1 recovery/authority limitations. | New topology visibility is not permission to change owners. | Read-only planning first; signed receipt, generation, successor ACK, quorum/fence and capacity evidence before enabling any action. |

These are repository observations and documented defects, **not evidence of a presently executed exploit or a completed remediation**. Confirm them against the exact candidate checkout and target binary before deployment. Prior historical roadmap claims are not fresh test evidence.

## Architecture: one Rust Studio facade, no second policy engine

```text
React/Vite Studio
    |
    | HTTPS + authenticated REST / SSE (+ WebSocket only where bidirectional)
    v
Rust studio-api (Axum / Tokio / Tower / Serde / tracing)
    +-- identity/session boundary (principal+tenant+classification+SCI)
    +-- read model: versioned snapshot + checked deltas
    +-- action admission: capability/policy + WebAuthn + CSRF + idempotency
    +-- provenance/telemetry: typed, bounded, per-principal projections
    |
    +-- narrow native C ABI to QIHSE controller/federation/CT interfaces
    |       (same principal; no ambient Operator privilege)
    +-- existing sealed QKP/mTLS for authorized node-to-node links
            |
            v
        QIHSE C runtime: storage, WAL, ACLs, leases, epochs, CT receipts
            |
            +-- KEYSTONE optional derived index / query acceleration
```

Rust APIs may consume `qihse-rs` controller abstractions or a separately reviewed FFI gateway. Every request is authorized at both the Rust entry and native classified-data boundary. The current C security rules in `AGENTS.md` are non-negotiable. UI functions are only projections of durable truth; clients do not manufacture ownership, quorum, system health, consent or provenance.

## A. Immediate security and correctness improvements (P0)

| ID | Improvement, specific trick | Target | Acceptance |
|---|---|---|---|
| S01 | **No unauthenticated private-LAN reads.** Temporary C# middleware hotfix now, then native Rust typed AuthContext for *all* API, stream, WebSocket and static secret-bearing paths; source IP is a routing constraint only. | `StudioAuthMiddleware.cs`, Rust tower middleware | Unauthenticated LAN GET and SSE/WS handshake return 401; no protected payload, including during subscribe/reconnect. |
| S02 | **Principal capsule across every layer.** Non-forgeable typed `RequestPrincipal` (session ID, native principal handle, tenant, clearance, SCI, scopes, expiry, request ID) consumed by both Rust handlers and C ABI calls. Reject missing/destroyed principal on every chunk. | `include/qihse_auth.h`, `rust/qihse-rs`, Studio bridge | Low-clearance/high-classification/SCI direct-key, enumeration, snapshot, vector, export and stream negatives; no NULL principal or operator substitution. |
| S03 | **WebAuthn step-up for dangerous actions.** Reuse proven legacy browser policy semantics; short-lived, single-use, session+action+payload-digest challenge for mutations. Keep user login separate from machine mTLS. | `python/qihse/browser/webauthn.py` for test-oracle only; new Rust auth module | Replayed touch, cross-session use, altered range/digest, stale challenge, excessive privilege and stolen cookie all refused; no new Python API. |
| S04 | **Safe session delivery.** TLS-only remote bind, HttpOnly Secure SameSite cookie with rotation, expiring server-side session, CSRF Origin and explicit action token, CSP, no auth tokens in URL/query/localStorage. If deploying behind a proxy, trust proxy headers *only* from configured proxies. | React `App.tsx`, `useSignalR.ts`, Rust middleware | Logout invalidates stream, CSRF mutation denied, XSS test cannot read session token, no credential leak in logs/URLs. |
| S05 | **Narrow host networking.** Bind loopback or explicit admin interface by default, optional Unix-domain socket/systemd socket activation, firewall/egress declarative profile, no 0.0.0.0 on normal install. | `Program.cs` / new Rust bootstrap, `network_exposure.md` | No unexpected listeners, public/WAN refused even if forwarded, service starts offline for local admin. |
| S06 | **Fix unsafe engine primitives separately, not hidden behind Studio.** Prioritise non-BTREE bulk-load crash, int64 index encoding, mixed-index arity and SQL sample parser. | `src/frieze/qihse_index_manager.c` and actual index paths, `src/tractable/qihse_sql_extensions.c` | Source-derived regression for each failure, ASan/UBSan where relevant, existing `make test-indexes` and `make test-phase-c`. |
| S07 | **Rust FFI ownership boundary.** One audited opaque C bridge with sized buffers, explicit failure codes, no borrowed C references crossing awaits, no `Send`/`Sync` on non-thread-safe handles, native panic/unwind isolation. | `rust/qihse-rs` and native controller C ABI | Miri/loom when suitable, sanitizer bridge tests, injected lifetime/invalid-handle, high/low security cases; ordinary Rust cannot forge a principal. |
| S08 | **Negative authorization as a contract gate.** Cross-protocol matrix derived from `AGENTS.md`: low vs high classification and SCI, tenant isolation, expired/revoked principal, stream replay and direct-ID bypass probes. | Studio API and existing security-regression Makefile lanes | Full matrix runs in current aggregate; protected byte marker never returned even in errors, paginated lists, exports or deltas. |

### Why these come first

A fast backend that permits unauthorized reads, fabricates an Operator or streams classified data through a legacy bridge is a regression, not an upgrade. P0 issues have a stronger immediate case than adding more UI cards or new index modes.

## B. Rust Studio API and client experience (P1)

| ID | Improvement / mechanism | Code landing | Measurement / test |
|---|---|---|---|
| U01 | **Contract-first v2**: one `api/studio-v2.openapi.yaml` or JSON schema checked into source, generated Rust/TypeScript request types, uniform errors and explicit unsupported operations, no duplicate handwritten TS models. | `portal/rust/studio-api/`, client `src/types/` | Contract diff and backwards-compatibility test; HTTP 401/403/409/412/422/429/503 vs accidental 200. |
| U02 | **One compound page snapshot**: `GET /api/v2/overview` collects cluster status, slot map, federation, hardware, replica-lag and incidents in one logical generation (per-node freshness recorded, not guessed atomic across hosts). | Rust read-model, React views | N+1 calls removed; consistent generation/capture timestamp; no non-owned row disclosures. |
| U03 | **SSE snapshot+delta with Last-Event-ID**: bootstrap full authorized snapshot, then ordered bounded change events; durable cursor where supported, gap detection forces resnapshot rather than silently missing changes. | Rust stream, client hook replacing SignalR | Drop/reconnect, slow consumer, revocation mid-stream, paging and 24h replay tests; monotonic visible generation. |
| U04 | **Adaptive telemetry**: keep high-rate in-memory aggregation local to QIHSE, emit coalesced 1–10 Hz updates to browser; demand-based sampling, ring-buffer caps, histograms for P50/P95/P99, bounded cardinality. | `ClusterMeshService.cs` replacement, `qihse_metrics` | Measured CPU, bytes and wakeups vs 100ms polling; stale/unavailable nodes displayed as stale, not healthy zero. |
| U05 | **Per-principal view cache**: cache only an authorized projection keyed by tenant, clearance, SCI, role, policy generation and data generation, with immediate invalidation on revocation; never share raw system snapshots. | Rust projection cache | Two interleaved tenants with same request/path never receive one another's bytes; policy downgrade invalidates cache. |
| U06 | **Schema evolution**: explicit v2 feature-negotiation and immutable event version, clients ignore optional fields but fail closed on unknown critical permissions. | Rust schema, client | Golden wire fixtures across two versions, no silent permission downgrade. |
| U07 | **One stream multiplexer per logged-in session**: avoid every React tab opening its own backend subscription; visibility-aware demand and backpressure, client-side ring-buffer cap. | React transport hook | Tab-switch/reconnect doesn't duplicate listeners, memory remains bounded under dropped network. |
| U08 | **Typed operator action workflow**: preview → policy check → WebAuthn/CSRF authorization → submit with idempotency UUID → display durable receipt/uncertain outcome → reconcile. No fake `moveslots` 200. | New action controller + CT native adapter | Retry lost reply returns the same receipt, no double transfer; 501 until actual CT gate is implemented. |
| U09 | **Bookmarkable diagnostic deep links**: immutable incident/decision IDs and redacted node-scoped views; do not encode credentials, raw high-classification names or private keys in route/query. | React router + Rust view | Link opens only under authorized principal; bookmarks after revoke fail closed. |
| U10 | **Progressive rendering of 16,384 slots**: pack owner/generation into a compact typed-array/bitmap + canonical range-deltas; use worker/offscreen canvas only if measured; avoid per-slot JSON object churn. | Slot ring React + Rust encoder | Same routing map digest before/after serialisation; client render p95 and payload size measured across 1/3/32/256 nodes. |

### A particularly valuable trick: true timeline, not just a dashboard

Build an event-ledger view that distinguishes **observed**, **reported**, **verified**, **proposed**, **committed**, **acknowledged**, **applied** and **rejected** with exact source, HLC, generation, event digest and principal scope. A UI label `healthy` or `moved` must identify the underlying evidence, not infer it from a gossip PING or elapsed timeout.

## C. Cluster, federation, topology and CT visibility (P1/P2)

| ID | Opportunity | Actual substrate to reuse | Gate |
|---|---|---|---|
| C01 | **Topology truth layers**: show separately QDISC1 candidate, mTLS-authenticated peer, enrolled member, current trust, voting member and CT slot owner; every arrow carries provenance. | `rust/qihse-mesh`, `include/qihse_federation_transport.h`, `qihse_cluster_slot.h` | A discovered or revoked host can never appear as entitled to vote, read classified data or own slots. |
| C02 | **Asymmetric partition heat-map**: pairwise A→B and B→A RTT/path evidence, signed observation vs hearsay, overlay relay cost and freshness. | `qihse_cluster_brain.c`, bus telemetry, runtime trust | Failures/partitions are observed, not treated as proof another owner is dead. |
| C03 | **CT2 transfer rehearsal / proof explorer**: dry-run byte/load-aware placement and display required generation, source fence, target stage, successor ACK, target receipt and ownership-finalization proofs; only existing native CT service can execute. | `qihse_ct_target.h`, `qihse_cluster_transfer.h`, `ct_transport_runtime.md` | Zero mutations in preview; refusal if signed receipt/epoch/capacity evidence missing. |
| C04 | **Recovery provenance chain**: graph old→new generation, transition receipts, A→B→C lineage, independent witness/checkpoint and any missing committed prefix. | `qihse_consensus_prefix_attestation.h`, CT authority witness/rejoin guard | A missing ancestor or WAL segment is reported as UNKNOWN/REFUSED, never treated as an empty tail. |
| C05 | **Peer certificate/trust-expiry dashboard**: visible fingerprint/epoch/CRL freshness and pending approvals with no private key exposure. | Federation mTLS / CRL loader | Present expired/revoked and cross-domain members distinctly; never offer self-approval through discovery. |
| C06 | **Per-namespace reconciliation dashboard**: manifested ranges, lag, byte debt, verified cursor, tombstone age, conflict queues, isolation-safe LOCAL writes. | F3 manifests, F8 rejoin, scoped consistency classes | An ACK before durable verify never advances visible `verified` progress. |
| C07 | **Capacity-aware planner**: combine measured disk headroom, RAM, ISA, RTT, successor bandwidth and transfer-retention limit; explain why a host was not selected. | Mesh placement proposal, CT2 safe transfer, fabric capability records | Rehearsal must not call actuation; recalc under load, no byte-blind rebalancing by slot count. |

## D. Persistence and recoverability (P1/P2, engine fixes separate)

| ID | Trick | Target | Required proof |
|---|---|---|---|
| D01 | **Independent WAL prefix witness**: after fsync, publish a signed or externally anchored (operator-controlled) checkpoint of WAL identity, committed segment+frame, byte digest and prior checkpoint hash. Differentiate torn uncommitted suffix vs deletion of durable committed frames. | `src/tractable/qihse_wal.c`, CT/consensus log sources, external witness authority | Delete last committed frame/segment, truncate prefix, replay old checkpoint, crash after data fsync/before checkpoint: fail closed as specified, never claim uncheckpointed writes are deletion-proof. |
| D02 | **Cross-store snapshot frontier**: render which generation/LSN of KV, graph, vector, FTS, replica and derived KEYSTONE indexes a query/result actually covered; indexes may lag but must say so. | MVCC/WAL, `qihse_federation_repl`, KEYSTONE adapter | A coherent read cannot silently combine incompatible generations; stale derived index triggers exact fallback or visible refusal. |
| D03 | **Crash-aware incremental restore rehearsal**: restore signed backup into disposable directory and compare authorized record digests, tombstones, index versions, retained rollback and replication cursor against source. | `qihse_backup`, `qihse_shared_backup`, `qihse_recovery` | Actual cold reopen and digest equality; never treat a checksum of container bytes alone as full runtime restoration proof. |
| D04 | **Space and latency governor**: adaptive compaction, cache budgets and spill pressure with reversible policy and mandatory rollback on tail-latency/recall regression. | `qihse_compaction`, QIHSE optimizer governance | Workload-proven p99 and disk amplification gains; no compaction that destroys CT/replication retained history. |

## E. Query, index and AI fabric tricks (P2, separate engine PRs)

| ID | Trick | Concrete scope | Required proof |
|---|---|---|---|
| Q01 | **Exactness budget display**: HNSW/INT8/FP16/binary candidate reduction with final authorization-aware FP32 reranking; expose recall@k, filtered-candidate ratio, p99 and exact fallback. | VectorDB, W12 and AIMEM query modes | Differential test vs full authorized FP32 exact scan, including tenant/SCI and revoked principal. |
| Q02 | **Query-plan fingerprinting**: stable structural plan hash across SQL/QQL/graph, runtime hardware dispatch and chosen index; compare expected vs actual plan and inject counterexamples before enabling optimizer updates. | `qihse_dist_planner`, SQL optimizer, graph | Real query answers match reference; plan variation never changes ACL result. |
| Q03 | **Hot-path SIMD specialization only after native measurement**: retain scalar/reference oracle; detect ISA on actual host, select per-kernel AVX2/AVX-512/AMX/FMA variants under runtime CPUID/XGETBV and failed-op fallback. | `backends/cpu/`, vector/columnar/FTS | Measured end-to-end p50/p99, counters, power/thermal stability and result parity on heterogeneous hosts. |
| Q04 | **Index diagnostic and repair tooling**: detect mismatched int64 hash key encoding, mixed-arity registrations and invalid index bulk-load calls; safe read-only audit first. | `qihse_index_manager` & tests | Crash reproduced then fixed in separate engine PR, negative and sanitizer tests. |
| Q05 | **Native multi-engine query boundary**: fix/verify missing document dispatch hook and enforce authorization before pushing work to a remote executor. | `qihse_dist_planner`, document engine, fabric dispatch | No fictitious routed result; negative tenant/SCI tests on remote path. |
| Q06 | **Capability-aware job scheduling**: query latency/memory/accelerator/transport capability reports as *unattested hints*, then schedule only across currently enrolled trusted nodes under purpose-bound token. | AI fabric, `qihse_fabric_dispatch`, durable node capability records | Node lies about hardware → poor placement but no authority or protected data access. |
| Q07 | **Derived-index integrity dashboard**: source→artifact provenance, source revision hash, embedder/model dimension/version, index generation and replay/repair progress. | AIMEM projection store, KEYSTONE, CodeGraph | Recover model swap/reindex without citation corruption, stale vector crowding or silent source leakage. |

## F. Observability, operations and developer velocity (P1)

| ID | Improvement | Why it is worth doing | Acceptance |
|---|---|---|---|
| O01 | **Fix trace inheritance and end-to-end request IDs** through Rust → C → remote QKP/mTLS → executor; preserve parent span and HLC/operation identity, never log classified inputs or secrets. | Existing `qihse_tracing.c` trace-id defect hides causal latency. | One operation produces one trace with child spans and valid redaction across network. |
| O02 | **Small, bounded flight recorder**: per-node in-memory last-N decisions/refusals/latency anomalies with operator-authorized signed export; no high-cardinality metric labels or raw classified payloads. | Immediate debugging without expensive always-on logging. | Flood test bounded heap/CPU; no unauthorized export. |
| O03 | **Declarative service profile drift**: compare expected listen/egress, TLS groups/cert pin, build SHA/ISA profile, fsync/replay health, CRL and namespace grants; show delta not guessed `OK`. | Repository already has declared network and runtime hardening profiles. | False-positive/true-positive fixtures and no mutation from observation. |
| O04 | **Differential compatibility fixture**: compare native Redis/PostgreSQL/Bolt/Mongo/query outputs to explicit supported subset, rejecting unsupported requests rather than returning plausible wrong answers. | Multi-model claims become reliable instead of relying on route-count dashboards. | Known-good and malicious cases by adapter, statuses and version match. |
| O05 | **Deterministic chaos test table**: partition, asymmetric link, malformed RESP, TLS alert, expired CRL, dropped ACK, ENOSPC, failed allocation, clock rollback, restart mid-CT and low-clearance data leak. | Covers the failure modes that cost actual recoveries. | Scripted seeds and preserved reproducible artifacts; tests remain on disposable stores. |
| O06 | **Performance evidence ledger**: benchmark ID binds exact source SHA, dirty diff, compiler/lib versions, CPU ISA and CPUID, dataset digest, p50/p99, throughput, memory, energy, recall, auth mode. | Prevents crediting a microbenchmark with a production improvement. | A candidate only promotes when repeatable workload metrics improve and correctness remains equal. |
| O07 | **No stale docs/status inflation**: generated route inventory and test-target inventory, reconcile `ROADMAP.md` status per revision, document unsupported surfaces separately. | Existing architecture documents contain stale status statements. | Every advertised endpoint/function resolves and its supporting test actually runs. |
| O08 | **Reverse diagnostic trace / explanation**: click a refusal, trace specific admission gate and cited evidence through auth, namespace policy, quorum, disk and CT receipt; bound/redact output. | Faster operations and security analysis; not opaque `403`/generic `failed`. | Same request+fixture yields same reason code, no protected data disclosure. |

## Priority and ownership — keep the Studio PR reviewable

**Tier 0 / fix now**: S01–S05 and S08. A critical security gap should not wait for a full UI rewrite. The C# hotfix should be a small independent commit/PR and pass regression tests before deployment.

**Tier 1 / in the Rust Studio rewrite**: U01–U10, C01–C02, C05–C06, O01–O03, O07–O08. Build the typed facade, auth, snapshot/delta model, frontend transport and reliable observability. These have immediate user-facing value and relatively little native mutation risk.

**Tier 2 / separate engine PRs, tracked by Studio**: S06–S07, C03–C04, C07, D01–D04, Q01–Q07, O04–O06. They may need native ABI changes, storage migrations or intrusive fault drills; do not quietly merge them as part of the presentation layer. Studio can expose read-only observability and proof of readiness while these remain separate.

Priority dependencies: S01/S02/S04 precede every remote read or stream. U01 precedes U02/U03/U08. U03 requires authorized C event/watch feeds (do not invent live truth by sending repeated full snapshots). C03/C04 require native CT proof verification. D01 requires separate independent checkpoint authority and durability review. Query optimizations Q01–Q03 require a scalar/exact ACL reference and benchmark ledger O06.

## Five SWACP agents — no overlapping code ownership

| Agent | Owned paths and output | Depends on |
|---|---|---|
| A1: Contract & typed Rust bridge | `api/studio-v2.*`, `portal/rust/studio-api/src/types/`, canonical errors, native principal/ABI contract | Existing C API inventory |
| A2: Read model, event streaming & observability | Rust read handlers, snapshot/delta/SSE, metrics, topology truth, last-event-id, bounded flight recorder | A1 contracts and S02 |
| A3: Security, actions and negative tests | Rust auth/session/WebAuthn/CSRF, capability-gated actions, low-clearance/high-data tests; narrow C# emergency fix in separate commit | A1 security context |
| A4: React migration & UX | `portal/src/Qihse.Studio.Client/` — replace SignalR/localStorage, views, slot rendering, proof explorer, auth UX | A1/A2/A3 APIs |
| A5: Test/benchmark/ops & cross-engine backlog | Existing Makefile lanes, fixture builders, fault drills, docs, benchmark ledger, independent engine PRs | A1 contract; coordinates A2/A3 |

No agent may edit `AGENTS.md`, Rust mesh files, or the same code region as another session without comparing fresh HEAD and uncommitted state. Never overwrite or discard simultaneous edits. Use conventional reviewed branches, not simultaneous pushes to `main`.

## Studio v2 route and event surface (proposal, not a claim of implementation)

- `GET /api/v2/session`, `POST /api/v2/session/step-up`, `POST /api/v2/session/logout` — explicitly authenticated session lifecycle.
- `GET /api/v2/overview` — aggregated authorized per-node read model with capture timestamps and stale markers.
- `GET /api/v2/cluster/slots` — canonical 16,384-slot routing range map, config epoch, digest, source authority.
- `GET /api/v2/federation/nodes` — observed/discovered/enrolled/current trust/CT owner separate fields.
- `GET /api/v2/namespaces` — per-principal authorized namespace state and lag.
- `GET /api/v2/diagnostics/:id` — provenance-backed, principal-filtered explanation.
- `GET /api/v2/events` — SSE with Event-ID/cursor, bounded replay, permission recheck, resnapshot on gap.
- `POST /api/v2/actions/preview` — dry-run; does not mutate.
- `POST /api/v2/actions/commit` — **future**, only after native exact-authority and idempotency receipt tests; otherwise explicit unsupported/501.

Envelope: `{schema_version, request_id, node_id?, captured_hlc?, source_generation?, status, data?, error?, stale?, evidence_refs?}`. Avoid emitting internal source paths, raw principal secrets, private capabilities or higher-classification identifiers to unauthorized callers. Errors have stable machine codes and appropriate HTTP statuses; 200 always means a semantically successful read/action, not “a backend was contacted”.

Streaming contract: handshake authenticated, each event bound to the current principal/policy epoch, max-size and per-session byte/CPU quotas, bounded replay, heartbeat and cancellation, no cache shared across clearance, disallow cross-origin cookie streaming unless explicitly reviewed, explicit reconnect `resync_required` status on dropped history.

## Merge and acceptance matrix

1. **Threat model / release boundary**: private LAN attacker, compromised browser, malicious discovery beacon, replayed admin action, stale owner map, revoked peer and untrusted data source. The Rust facade does not become a credential vault or a duplicate authoritative permission engine.
2. **Security**: real low-clearance/high-data and SCI negative requests over all new API paths including SSE, direct ID, vector, search, report, export, backup, error and reconnect. Verify no disclosure of protected payloads; principal revocation and scope change must take effect on the next operation.
3. **Data semantics**: correct 401/403/409/412/422/429/503, no fake 200 for `moveslots` or vector search; HTTP contract fixtures generated and checked.
4. **Stream semantics**: snapshot+delta sequence ordering, gap/resume, slow subscriber eviction, 24h reconnect, 1000 clients simulated only if capacity supports, provenance and monotonic HLC.
5. **Cluster safety**: no ownership change on mere topology discovery; simulated stale epochs, lost CT ACK, missing ancestor and data corruption fail closed. No live CT migration in a UI PR.
6. **Performance**: compare current ASP.NET/SignalR baseline and new Rust service on the same dataset/host with auth enabled, measured p50/p95/p99, CPU, RSS, network bytes, client FPS and reconnect time. Improvement claims require results, not estimates.
7. **Operations**: bind/egress locked down, service restart and graceful drain, secrets via protected files/credentials, old service remains available for rollback, no main data-dir deletion/migration.
8. **Build/tests**: run `make test TEST_JOBS=32` and the new Rust/TypeScript lanes using the repository's existing test harness; no new GitHub Actions without request. Do not declare passing tests unless they actually ran.
9. **Migration**: v1 remains until v2 reaches parity and the frontend consumes v2. Only then remove SignalR/C# runtime and legacy operator-browser APIs, with explicit compatibility note and tested rollback.
10. **Evidence**: keep a table of proposed → implemented → source-inspected → tests executed → canary-proven; “documented” alone does not mark work delivered.

## Immediate recommended implementation order

1. Emergency C# bearer-required fix and security test (independent hotfix).
2. A1 v2 OpenAPI schema, typed Rust principal/request/response model and strict C bridge ABI.
3. A3 secure session/WebAuthn/CSRF plus negative auth tests before any data endpoint.
4. A2 composite authorized overview + cursor-based SSE, with bounded event fanout.
5. A4 migrate React hooks/UI, eliminate localStorage bearer and SignalR coupling.
6. A5 build+fault+performance evidence; disable/delete old service only after full parity.
7. Open *independent* engine work for index crash, trace inheritance, SQL SAMPLE, document dispatch, WAL independent checkpoint and vector lifecycle correctness.

**Bottom line:** the best “tricks” are not exotic accelerators first. They are verified semantic state snapshots, bounded deltas, authenticated typed principals, provable operation receipts, adaptive sampling, differential correctness oracles and fast, reversible native dispatch. They make QIHSE simultaneously safer, faster, easier to operate and easier to validate.

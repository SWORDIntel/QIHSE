# QIHSE Documentation

> **Status: implemented** — every relative link on this page resolves, and the
> status vocabulary used across the tree is defined below.

This directory contains the detailed technical documentation for QIHSE.

If you are new to the project, start with the [root README](../README.md), then use this page to go deeper without having to understand the repository layout first.

## Start here

| I want to… | Read… |
|---|---|
| Build and run QIHSE | [Getting Started](GETTING_STARTED.md) |
| Build, test, and operate every tool (make targets, daemons, CLIs, smoke drills, known flakes) | [Operations Manual](OPERATIONS.md) |
| Call the C API, Python SDK, or set configuration | [API Reference](API_REFERENCE.md) |
| See the major subsystems | [Features](FEATURES.md) |
| Use an existing database client/protocol | [Compatibility](COMPATIBILITY.md) |
| Understand the architecture | [Architecture](architecture/) |
| Review security | [Security](security/) |
| Run or inspect benchmarks | [Benchmarks](benchmarks/) |
| Deploy QIHSE | [Deployment](deployment/) |
| Work on the codebase | [Development](development/) |
| Read the current technical treatment | [Technical Whitepaper v1.1](architecture/qihse_whitepaper_v1.1.md) |
| See what is being built and in what order | [Roadmap](../ROADMAP.md) |
| Read the federation design and acceptance criteria | [Federation upgrade design](plans/qihse_federation_upgrade_plan.md) |
| Inspect Rust browser routes, CLI/dump options, security and migration gaps | [Rust Serving API Reference](RUST_SERVING_API_REFERENCE.md) |
| Review the unapproved typed-v2 serving route proposal | [Proposed Rust serving API v2](PROPOSED_RUST_SERVING_API_V2.md) |
| Review test-only QIHSE/KEYSTONE session proof and its production blockers | [Session-proof proposal](QIHSE_KEYSTONE_SESSION_PROOF_PROPOSAL.md) |

For the source-only versus deployed boundary and T320's current operational status, see the [2026-12-17 checkpoint](../ROADMAP.md#source-and-operational-checkpoint-2026-12-17).

The original [whitepaper v1.0](architecture/qihse_whitepaper_v1.0.md) is retained as a historical design snapshot. Use v1.1 for technical treatment and claim discipline. [ROADMAP.md](../ROADMAP.md) is the sole authority for delivery status, remaining work, sequencing and acceptance.

## Latest source-checkpoint validation

[2026-12-17 precommit record](validation/PRECOMMIT_20261217.md): 292 targets
observed, with one unresolved CT1 gold workload timeout. This is not release
acceptance or a t320 QIHSE deployment.

## Documentation status labels

Every document in this tree states its status on one line near the top:

```
> **Status: <value>** — <evidence>
```

The vocabulary is closed. Use these six values, never interchangeably:

| Value | Means | Evidence required |
|---|---|---|
| `implemented` | Built and reachable in the current tree | A test must exist; name the test file |
| `experimental` | Built, deliberately unstable or opt-in, not recommended for production | Name the test or state plainly that none exists |
| `partial` | Works for some inputs, paths, or configurations and not others | Say which |
| `planned` | Described but not built | Name the design document |
| `superseded` | Retained for design history; a newer document or implementation replaces it | Name the replacement |
| `externally validated` | Assessed by a party outside the project | Name the report and its date |

Rules:

- A design document is never evidence of implementation. "Described in
  `docs/plans/`" means `planned`, not `implemented`.
- `implemented` without a named test is a documentation defect. Where the code
  exists but no test does, the honest label is
  `partial — status unverified`, with the reason stated.
- Where a document's claim is contradicted by the code, the contradiction is
  noted in place rather than the claim being silently rewritten.
- Documents that mix statuses carry a status line per major section as well as
  one at the top.
- Certification is never inferred from implemented cryptography. QIHSE does not
  claim third-party audit, FIPS 140-3 validation, or CNSA 2.0 certification.

## Core architecture

Use these when you need implementation-level detail rather than the project overview.

- [SQL engine and query processing](architecture/sql_engine.md)
- [Transactions and MVCC](architecture/transactions_mvcc.md)
- [Secondary indexes](architecture/secondary_indexes.md)
- [Graph engine and Cypher](architecture/graph_engine.md)
- [Bolt protocol](architecture/bolt_protocol.md)
- [Replication and backup](architecture/replication_backup.md)
- [Operational protocols](architecture/operational_protocols.md)
- [Distributed query planner](architecture/distributed_query_planner.md)
- [Cluster sharding](architecture/cluster_sharding.md)
- [Cluster rebalancing](architecture/cluster_rebalancing.md)
- [Routing and persistence](architecture/routing_persistence.md)
- [Event stream](architecture/event_stream.md)
- [Cluster brain](architecture/cluster_brain.md)
- [AI compute fabric](architecture/ai_fabric.md)
- [Operator browser](architecture/qihse_browser.md) (with the [usage runbook](manual/usage/qihse-browser-runbook.md))
- [Overlay protocol](architecture/overlay_protocol.md)
- [QMAG policy](architecture/qmag-policy.md)
- [TRITON Lua injector](architecture/lua_injector.md)

### Federation data plane

- [Federation overview](architecture/federation_overview.md)
- [Consistency classes](architecture/consistency_classes.md)
- [Sovereign nodes](architecture/sovereign_nodes.md)
- [Federation replication](architecture/federation_replication.md)
- [Federation security](architecture/federation_security.md)
- [Leases and epochs](architecture/leases_epochs.md)
- [Reconciliation](architecture/reconciliation.md)
- [Controller API](architecture/controller_api.md)
- [Build coordination](architecture/build_coordination.md)
- [Supply-chain provenance](architecture/supply_chain_provenance.md)
- [SBOM and attestation](architecture/sbom_attestation.md)
- [Repository snapshots](architecture/repository_snapshots.md)
- [Runtime trust](architecture/runtime_trust.md)
- [Runtime hardening](architecture/runtime_hardening.md)
- [Network exposure](architecture/network_exposure.md)
- [Time integrity](architecture/time_integrity.md)
- [Security self-audit](architecture/security_self_audit.md)

For the full interconnect view, see [Subsystem Architecture](diagrams/subsystem_architecture.md).

## Security

Security documentation is kept separate from general feature documentation so that current limitations and hardening work remain explicit.

Start with:

- [Security documentation](security/README.md)
- [August 2026 UWP audit](security/UWP_AUDIT_2026-08.md)
- [UWP cryptographic design](security/UWP_CRYPTO_DESIGN.md)
- [Security hardening report](security/hardening-report.md)

Do not infer certification from implemented cryptographic features. The current project does not claim third-party audit, FIPS 140-3 validation, or CNSA 2.0 certification.

## Performance and validation

Benchmark methodology and results are under [`benchmarks/`](benchmarks/).

Useful entry points:

- [General benchmark documentation](benchmarks/benchmarks.md)
- [QIHSE + KEYSTONE integrated benchmarks](benchmarks/keystone_qihse_integrated_benchmarks.md)

Performance results should always be read with the hardware, dataset, compiler, ISA, and workload configuration that produced them.

## SDKs

Language bindings are kept with the code rather than duplicated in this documentation tree:

- [Python SDKs](../sdks/python/)
- [Rust SDKs](../sdks/rust/)
- [C SDKs](../sdks/c/)

The tested controller SDKs live with the federation code instead: the Python
SDK at [`python/qihse/controller.py`](../python/qihse/controller.py) and the
Rust SDK at [`rust/qihse-rs/`](../rust/qihse-rs/) (see the
[API reference §9](API_REFERENCE.md#9-python-sdk--pythonqihse)).

## Deployment and operations

- [Operations manual](OPERATIONS.md) — the verified how-to for make targets, daemons, CLIs, test suites, and smoke drills
- [Deployment documentation](deployment/)
- [AF_XDP operational guide](manual/deployment/AF_XDP_OPERATIONAL_GUIDE.md)
- [Replication and backup](architecture/replication_backup.md)
- [Operational protocols](architecture/operational_protocols.md)

## Plans and design work

The [`plans/`](plans/) directory retains supporting designs, acceptance criteria and dated evidence. Current delivery tracking is consolidated in [ROADMAP.md](../ROADMAP.md); historical phase labels and checklist records in supporting files do not establish current completion.

Notable documents include:

- [QIHSE Studio Display Architecture](plans/QIHSE_STUDIO_DISPLAY_ARCHITECTURE.md) — Real-time telemetry, 16,384-slot cluster mesh, and vector exploration display platform using ASP.NET Core 8 SignalR streaming and React 18 SPA.
- [AMD Zen 4 & Zen 2 Hardware Acceleration Roadmap](plans/ZEN4_ZEN2_HARDWARE_ROADMAP.md) — Multi-tier SIMD (AVX-512 VPOPCNTDQ, AVX-512 VNNI), cryptographic (SHA-NI, VPCLMULQDQ), cache (CLZERO, CLWB), and concurrency (RDPID, CX16) acceleration across the Secondary node (AMD Ryzen 9 7950X) and Relay node (AMD EPYC 7662).
- [Federation upgrade plan](plans/qihse_federation_upgrade_plan.md) — supporting design for the implemented federation substrate: sovereign nodes, consistency classes, event journal and watches, leases/epochs/CAS, anti-entropy reconciliation, trust plane, and the Citadel build/supply-chain substrate. Stages F0–F8 and the post-F8 follow-ups are implemented, through the two 2026-09-25 waves (node-side CRL-file loader, backup container v3 with WAL segment and v1/v2 retirement, consensus log compaction; then consensus membership-change safety and incremental export); the master CT.1/CT.2 and W11 gates track present transport and application gaps. The plan retains residual design boundaries (joint-consensus bulk membership changes, voter weights/witnesses/learners, chunked/resumable snapshot transfer, snapshot space reclamation, automated config drift healing).
- [General database engine roadmap](plans/qihse_general_db_engine_roadmap.md)
- [PostgreSQL and Neo4j replacement plan](plans/qihse_pg_neo4j_full_replacement_plan.md)
- [Redis cluster sharding plan](plans/qihse_redis_cluster_sharding_plan.md)
- [Task queue plan](plans/qihse_task_queue_plan.md)
- [SQLite VFS plan](qihse_sqlite_vfs_plan.md)

## Archive

Historical or superseded material belongs under [`archive/`](archive/). Versioned architecture documents may also be retained in place when they are useful as design-history snapshots; prefer the newest whitepaper and current subsystem documentation for implementation status.

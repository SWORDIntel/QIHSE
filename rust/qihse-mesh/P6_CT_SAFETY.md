# P6 — safe capacity/ownership integration, deliberately proposal-only

> **Status: partial.** This stage does not execute a slot transfer, reassign a QKP identity, or promote a successor. PR stacked on P5. Existing live QIHSE CT1/CT2 ownership remains unchanged.

The Rust `placement.rs` module is a **bounded proposal filter** for CT2 redistribution. It models a 16,384-slot range, explicit primary/successor roles, actual source/target generation, read-only measured capacity and required durable successor coverage. It rejects a proposal if the source is down, a target is already overloaded, storage and write-log headroom are insufficient, source/target successors are unavailable, a host's capacity is unmeasured, or either node independently owns all slots as a standalone primary. Arithmetic uses overflow-checking.

No placement proposal is an executable authority. It is merely input for an operator/brain to decide whether to request the **existing C CT2 COPY -> PERSIST -> SWITCH -> GC** path. That native path must revalidate the exact authorized topology/QKP identity mapping and complete its own source/target journaling and signed receipt verification; Rust metadata or gossip may not replace it. No easy `--enable-autofailover` setting is added.

**CT1 promotion remains hard-disabled** through this mesh API. Existing `docs/plans/cluster_recovery_20261109.md` documents missing automatic quorum-backed promotion/replacement-coverage recovery; enabling CT promotion would require separate implementation and proof across asymmetric partitions, missed A->B->C ancestry, donor restart, generation rollover, target successor rebuilding, valid updated receipts and an independently signed authority decision. Do not infer CT authority from mDNS/QDISC1 discovery, a live bus node or an apparently healthy member.

## Tests

Rust proposal tests assert zero CT mutation defaults; fail-closed for unrelated solo data owners, absent successors, unmeasured/insufficient capacity, overflow, invalid slot range and overloaded targets. These tests are authored but **not executed** here.

Full acceptance requires the existing CT test matrix, verified no-split-brain fault drills and a capacity-aware native transfer driver. Until then no automatic rehome or rebalancing is switched on.

```sh
cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets
make test-ct-brain-balance
make test TEST_JOBS=32
```

The code is read-only and cannot alter live cluster state, even if the simulation passes.

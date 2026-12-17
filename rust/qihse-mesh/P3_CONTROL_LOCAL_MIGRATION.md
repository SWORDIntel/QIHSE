# P3 local QMSC control boundary — migration note

Compatibility: additive native C enum and two session-frame functions in the canonical `include/qihse_federation_transport.h`; the existing replication API and production Candidate address policy are unchanged. The opt-in Rust `native-federation` client now needs the rebuilt engine library from the **same checkout** as its headers. No daemon wiring or live rollout is included. The existing `ConfirmedPeer::establish` API is unchanged; `native::exchange_hello` is the new same-session entry point.

From the checkout root, rebuild and validate with `make lib && make test-rust-mesh-native`. Rebuild any native client against the matching header/library pair. A rebuilt `libqihse.so` makes every existing SDK export stale: regenerate the full matched `include/`, `persistence/`, `libqihse.so` export together before rebuilding clients; do not replace only the library or let `LD_LIBRARY_PATH` select another engine vintage. For a pinned exported client use `-Wl,--disable-new-dtags` with an absolute SDK library rpath (`DT_RPATH`).

No stored data migration or reindex is required. This local HELLO/ACK fixture is not a production migration or authorization to enable membership convergence.

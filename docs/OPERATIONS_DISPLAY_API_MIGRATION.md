# Operations/display API v1 migration

Compatibility: `/api/v1` is opt-in and requires a per-principal login session, same-origin cookie and CSRF for authenticated mutations. Old unversioned browser routes, Python browser and .NET Studio backend remain available; D9 is a delivery policy, not a deployment, cutover or retirement. The .NET backend defaults to `http://127.0.0.1:5100` in both `Program.cs` and `appsettings.json`; an explicit `ASPNETCORE_URLS` override is still honored. Loopback and LAN filtering are not authentication. Clients must treat non-success `{error_class,message}` replies as errors, not empty data. Key enumeration/detail/census, global log, thermal, vector search, slot moves and streaming remain unavailable in v1 until separately authorized and tested. Dashboard and Studio bindings must use only routes documented in `docs/architecture/operations_display_api.md`, never shared bearer or LAN-as-auth shortcuts.

## Separate client outputs

From the checkout root, build Dashboard v1 first, then Studio v1 into its nested directory. The Vite defaults select these separate v1 outputs with cleanup disabled; the explicit flags below also pin the delivery recipe.

```sh
npm --prefix dashboard run build -- --outDir dist-v1
npm --prefix portal/src/Qihse.Studio.Client run build -- --base /studio/ --outDir ../../../dashboard/dist-v1/studio --emptyOutDir false
```

The v1 root is `dashboard/dist-v1`; Studio uses `dashboard/dist-v1/studio` with base `/studio/` and cleanup disabled so it preserves Dashboard. Preserve Python's legacy `dashboard/dist` and the tracked .NET Studio server `wwwroot` bundle; neither serves the v1 client. Rebuilding the migrated sources is not a legacy rebuild. The pinned legacy Dashboard source is `artifacts/qihse-api-redo/legacy-dashboard-source/dashboard`, archived from `abafeea57a6fbafb3c15a610cbcf345385caaffd`. Its reproducible recipe is:

```sh
cd artifacts/qihse-api-redo/legacy-dashboard-source/dashboard
npm ci --offline
npm run build -- --outDir ../../legacy-dashboard-build
```

That separate output is `artifacts/qihse-api-redo/legacy-dashboard-build`, not a live bundle. Retained evidence in `artifacts/qihse-api-redo/legacy-dashboard-build-attempt.md` records the successful cwd-based recipe, unchanged source/lock, the corrected initial `--prefix` invocation failure and the >500 kB JS warning. Do not alter the pinned archive or frozen proposal artifacts.

## Rust launch and static-route requirements

From the checkout root, build the feature-gated adapter with `cargo build --locked --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse-browser`. The later launch recipe is `rust/qihse-rs/target/debug/qihse-browser --api-v1 --bind 127.0.0.1 --port 8090 --node HOST:PORT --credentials browser-credentials.json --dashboard-dist dashboard/dist-v1`, with an explicitly seeded engine and a pre-enrolled WebAuthn credential store; v1 does not enroll credentials. Open `http://localhost:8090` for RP ID `localhost`; do not use a cross-origin Vite proxy for login. These instructions do not authorize starting a service or changing a live deployment.

The required same-origin layout serves Dashboard at `/`, Studio at `/studio/` and `/studio/index.html`, and the API at `/api/v1`. `/studio` and safe Studio SPA document paths must resolve within Studio, never fall back to the Dashboard index. Missing assets, including `/studio/assets/*`, and an absent Studio index must return `404`; static files retain the 4 MiB ceiling. Legacy `/api/*` is not exposed by the v1 listener, and .NET is not a v1 proxy. The Rust static handler scopes Studio's SPA fallback to `studio/index.html` and returns 404 for missing Studio assets or index; `python_browser_bridge` tests those routes, traversal and symlink refusal.

`--api-v1` implies per-principal login, ignores the ambient operator-password environment variable and rejects explicit operator credentials, extra actions and password-only mode. Rust QKP1 sealed transport is available for `--pqc-require` nodes with `--qkp-identity-dir DIR --qkp-trusted-pub SERVER_DSA_PEM` (repeat trust anchors), optionally `--qkp-node-id CLIENT_LABEL` and `--qkp-peer-node-id SERVER_LABEL --qkp-peer-pub SERVER_DSA_PEM` as an exact signed-label/key pin. Identity plus at least one trust anchor are mandatory when any QKP flag is supplied; a failed handshake or peer pin never falls back to cleartext. The same options apply to dump, operator and per-principal login fleets. Use the matched engine `libqihse.so` and regenerate SDK exports after rebuilding it. The signed server label is engine `--pqc-node-id` (default: bind address); one global pin applies to every seed, so use one seed or a shared signed server identity when pinning. No stored-data migration is needed; rebuild the Rust browser with `cargo build --locked --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bin qihse-browser`. SignalR, SSE and WebSocket streaming remain unavailable; a static SPA response is not streaming support.

## Engine compatibility and validation

The accompanying D9 engine changes require an engine rebuild (`make -j30 lib`) and affected client rebuilds. Regenerate any SDK header/library export pair after rebuilding `libqihse.so`; never mix engine vintages. D9 requires RESP `FEDERATION LEASE.RENEW <lease_id> <ttl_ms> <expected_generation>` with TTL `1..86400000` and expected generation `1..UINT64_MAX-1`; unchecked renewal is no longer accepted. Legacy leases without a recorded holder are denied and must be reacquired. The bounded epoch allocator `qihse_federation_epoch_next_bounded` is additive; no public struct layout change is required. No reindex command is needed, and stored data needs no migration.

After the active shared suite ends, run `make test-rust-api` and the complete `make test TEST_JOBS=32` gate, plus the focused dual-output and static-route checks. These are validation requirements, not evidence of production cutover or parity for unsupported routes.

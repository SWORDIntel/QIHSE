# Python/Rust SDK release compatibility and migration

This release provides **partial Rust coverage, not full Python parity or a
Python-to-Rust cutover**. Python imports, adapter routing and cluster slot ownership
stay unchanged. The current operator scope is **THIS PC ONLY**: other owners are
off; any installed runtime switch is limited to this PC. Multi-host rolling
upgrade is deferred. This note records required gates, not a deployment or a claim
that any gate has passed.

## Compatibility and behavior

- **PostgreSQL:** authenticated async query/DML uses `tokio-postgres` parameters;
  `Client::execute` returns the affected-row count. Prepared `Statement::params`
  and `columns` expose metadata. `Client::cursor() -> PgCursor<'_>` adds buffered
  query results, `execute_dml`, `executemany`, fetch methods, rowcount and column
  descriptions on the same authenticated connection. Prepared-statement column
  descriptions remain available when a successful SELECT returns zero rows; denied
  queries clear them. `PgCursor::copy_to(&mut writer, table, max_rows,
  max_bytes)` exports authenticated tab-separated table rows with a single
  validated plain table identifier; it rejects invalid bounds, SQL fragments
  and over-limit output without writing bytes. It is not PostgreSQL COPY wire
  or the configurable Python `copy_to`; no `copy_from`, streaming, synchronous
  Python DB-API, row-factory or autocommit parity. Keep driving the connection
  future. Existing stored data needs no migration; rebuild Rust clients with
  `cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml`.
  `Config::connect` now requires a real `MakeTlsConnect<Socket>` connector;
  arbitrary marker arguments no longer compile. TLS is required by default,
  certificate/hostname verification belongs to the connector, and TLS errors
  never retry plaintext. Intentional plaintext requires `disable_tls()` + `NoTls`.
- **Metrics/tracing:** bounded local parity only, not a network exporter.
  `Histogram::with_buckets` returns `Result` and accepts 1–4096 finite, increasing
  boundaries; `buckets()` borrows a slice and `bucket_counts()` returns `Vec<u64>`.
  Update fixed-array callers. Use `Tracer::start_span` rather than `Span` struct
  literals because end-time state is private. Events are limited to 1024 per span
  and 64 attributes per event. Global registry/tracer state lasts for the process;
  `trace_result` wraps a fallible closure, not Python's decorator, and does not
  catch panics. Existing local APIs remain available.
- **QKP:** `qkp-admin-auth-preview` gates the native-library-backed admin slice.
  Explicit credentials, a trust anchor and separate signed server-label/DSA-key
  pins are required. Length-delimited AUTH must return exact `+OK\r\n` on the
  same sealed session before commands. Raw, typed RESP2 and GET/MGET, key/scan,
  hash and other helpers share that authenticated path. Arguments are binary
  slices, not Python strings; typed replies use `AdminValue`, with server errors
  becoming `AdminError::Denied` without protected sibling values or server text.
  RESP2 decoding is bounded to 64 MiB, 64 levels and 65,536 values. There is no
  plaintext/CLI/non-strict-peer fallback or owner inventory/backup/export parity.
  The opt-in Rust `AdminSession` adds typed task submit/status/result/cancel/retry/
  delete/queue/stats, schedule add/remove/list/enable/disable/next and worker
  inspection/pause/resume/resize on this same authenticated session. Rebuild
  Rust clients against the updated SDK and matching native library/export.
  Result bytes remain opaque; Python's decoded results, `AsyncResult` polling/
  decorator and process-global default client are not supplied. `SCHEDULE.*`
  requires the schedule owner with matching tenant/clearance/SCI; `TASK.WORKERS`
  requires a system operator. Rust `task_workers_set` permits 1–64 workers pending
  a native resource ceiling. For historical unlabeled task
  records, follow `TASK_CONTEXT_MIGRATION.md`: re-submit under an authenticated
  principal rather than re-labeling or reading the old record.
  `ClusterOps::status` additionally probes explicitly configured, independently
  signed-peer-pinned seeds with AUTH, PING and typed CLUSTER SLOTS, returning
  node-local ownership observations only; it is **not** Python `verify=True`
  or CT.1/CT.2 proof. See `RUST_CLUSTER_STATUS_MIGRATION.md` for exact scope,
  rebuild command and no-stored-data-migration requirement.
- **MongoDB:** unauthenticated `MongoClient::connect` remains unsupported.
  Use `MongoConfig::new(host, port, username, password)` and `connect_auth` (or
  `config.connect()`). The plaintext OP_MSG adapter requires explicit
  `allow_plaintext_loopback()` **and** a loopback host; it is not a TLS or remote
  deployment path. Authenticated ping, database commands/listing and collection
  CRUD/count/drop are a partial slice. Transport failures, malformed replies and
  required-result-shape errors permanently invalidate the shared connection across
  all clones/handles; there is no implicit retry. Well-formed denials and
  `writeErrors` return sanitized static errors with numeric codes when supplied,
  never server text, and do not invalidate the connection. Successful inserts
  require a valid `n` exactly equal to the submitted document count; count/update/
  delete replies require valid nonnegative integral numeric `n` (and `nModified`
  for updates), with operation-specific consistency checks rather than defaults.
  Cursor replies require a valid namespace, matching continuation id and
  document-only `firstBatch`/`nextBatch`. `Collection::find_with_batch_size` plus
  `Cursor::{cursor_id,set_batch_size,next_batch,try_next,collect_all,close}` perform
  bounded authenticated `getMore` continuation against the native adapter, which
  enforces one principal/tenant/TCP-session ownership, <=1000 documents and <=4 MiB
  per page, <=64 live cursors / <=64 MiB buffered per catalog, five-minute idle
  expiry, code 43 for stale/unknown ids and code 13 (no payload) for foreign
  principal/session; `close()` issues `killCursors`. Native documents additionally
  carry an internal tenant label stripped on reply. Remaining gap: TLS, secondary
  indexes, write-many/distinct/dropDatabase Rust wrappers and Python's stub Cursor.
  BSON limits are 16 MiB, depth 64 and 65,536 elements.
  The native Mongo reply framing fix removes **16 uninitialized
  extra bytes** from frames: lengths now cover the header and BSON exactly
  (21-byte OP_MSG or 36-byte OP_REPLY prefix). Do not depend on the old padding.
- **HTTP authenticated slice / CDC fail closed:** `HttpClient` now implements a
  real authenticated HTTP/1.1 transport for the native loopback Influx slice
  (`GET|POST /query`, public `GET|HEAD /ping` and `GET /health`). Requests require
  explicit `basic_auth` credentials for request-scoped QIHSE principal
  authentication; plaintext is loopback-only, non-loopback requires verified
  TLS (optional `require_tls`/`tls_ca_pem`), redirects are same-origin and capped
  at three, and bodies/headers/timeouts are bounded with credentials redacted
  and zeroized. Without credentials or for ES/ClickHouse/Influx `/write`/unknown
  routes, requests fail closed before opening a socket; the server still enforces
  principal/tenant/classification/SCI/statement policy. Constructors, response
  helpers and GET/POST/PUT/DELETE/HEAD signatures are retained; `patch` is added.
  Hermetic tests live in `http_fail_closed`; the real-engine
  `make test-rust-http-influx` fixture covers low/high/SCI/foreign-tenant and
  revoked credentials. CDC `start_blocking` and `get_lsn` still return
  `io::Result` with `ErrorKind::Unsupported` rather than hanging or inventing
  LSN zero; update callers to handle errors, not successful transport or
  callbacks. No authenticated CDC transport is supplied by this release.

- **CT2 finalized publication:** a foreground `FINALIZED` journal append can race
  background reconciliation. An append failure is accepted only when the durable
  record has the exact same finalized identity (including range/bitmap, epochs,
  LSNs and proof digest) and the common FINAL proof validates. Conflicting or
  missing evidence remains denied; this is not a general append-failure bypass.

**Stored data requires NO migration or reindex.** There is no journal or on-disk
format change. Rebuild the native daemon/CLI/library and regenerate each SDK export
as a matched `include/`, `persistence/`, `libqihse.so` set from that build. Rebuild
clients against their matching export before use; an older exported library is
not interchangeable with rebuilt engine headers, even when symbols resolve.
Affected Rust consumers also need rebuilding for the native Mongo framing,
bounded cursor/tenant-label changes (the native `mongo_catalog_t` appends a
private cursor-store pointer) and CT2 fixes. Do not change Python imports, routing, slots or data directories as
a migration step.

## Rebuild and release gates (commands to run, not results)

Run from the source root in a **disposable source/build directory on this PC**,
separate from both the shared development checkout and installed runtime, containing
this exact release candidate including required uncommitted changes. `build-native`
writes in-tree; `BUILD_DIR` alone does not isolate it. Do not build over the running
installation or copy native artifacts from another host.

```sh
make build-native
cargo build --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30
cargo test --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30 --test pg_parity --test pg_cursor --test metrics_parity --test http_fail_closed --test cdc_fail_closed --test mongo_fail_closed
QIHSE_LIB_DIR="$PWD" LD_LIBRARY_PATH="$PWD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" cargo build --offline --locked --manifest-path sdks/rust/Cargo.toml --features qkp-admin-auth-preview --jobs 30
make test-rust-qkp-preview
make test-rust-pg-tls
make test-mongo-wire-security
make test-admin-cli
make test-rust-http-influx
make test TEST_JOBS=60
```

Offline Cargo requires the locked dependencies to be cached. The QKP feature needs
the matching `libqihse.so`; `QIHSE_LIB_DIR` selects its link directory, not a
runtime loader pin. The loader must resolve the same library, and `LD_LIBRARY_PATH`
can override `DT_RUNPATH`. SDK-pinned native clients should link with
`-Wl,--disable-new-dtags` and an absolute `DT_RPATH` to their export. After updating
the SDK dependency, run
`cargo build --offline --locked --jobs 30` and
`cargo test --offline --locked --jobs 30` in each downstream Rust crate root;
feature users must enable `qkp-admin-auth-preview` on their SDK dependency and
supply the matching native library as above. Update a changed dependency lockfile
explicitly before using `--locked`.

Focused tests do not replace the complete `make test TEST_JOBS=60` release gate.
Only after gates pass may the matching daemon/CLI/library be switched together on
**this PC**, with the previous runtime retained for rollback and authenticated,
pinned post-switch checks. Do not require three connected owners while the others
are off or start them to satisfy that check. The
[owner-only runbook](manual/usage/owner-only-rolling-upgrade.md) preserves the deferred
multi-host procedure; the [Rust README](../sdks/rust/README.md) retains API details.

## Python SDK retirement gate (open; not a cutover)

This is a **per-consumer decision**, not a deadline or a consequence of building a
Rust candidate. Keep Python installed and its imports, routes and rollback path
working until all applicable evidence below is recorded for the exact release
candidate and the operator separately authorizes a **THIS PC ONLY** switch.
The remote-protocol [`sdks/rust` ledger](../sdks/rust/PYTHON_API_PARITY.md)
and embedded [`rust/qihse-rs` ledger](EMBEDDED_PYTHON_RUST_PARITY.md) describe
two distinct crates; passing one does not close gaps in the other. The selected
serving/dashboard/Studio C1–C12 matrix in
[`RUST_API_P0_SCOPE_CONTRACT.md`](plans/RUST_API_P0_SCOPE_CONTRACT.md#4-consumer-to-contract-matrix)
is **not** an inventory or migration of all Python SDK consumers. The
[in-repository consumer inventory](PYTHON_SDK_CONSUMER_GATES.md) is a source
snapshot, not evidence of installed/downstream consumers or migration.

1. Inventory actual Python imports, entry points and deployed callers, including
   scripts, tests, downstream SDK users and runtime configuration; record each
   consumer's methods, wire/server version, error/denial handling, auth context,
   package and native-library dependency. Assign it a Rust replacement in the
   correct crate, or explicitly retain Python. Do not infer a migrated consumer
   from a source-only Rust method, a passing isolated fixture, or an unused UI
   helper. Preserve the existing Python path for every unconverted caller.
2. For every replacement, compare successful results, limits, failures and
   authorization denials on the same secured engine fixture. An intentionally
   nonfunctional Python method (for example C-extension `execute` returning
   `None` or `trinary_search` returning `[]`) is **not required functional
   parity**; document the actual contract instead of reproducing a stub or
   claiming a functional Python baseline. Do **not** copy context-free Python
   document/snapshot/vector open and write paths, nullable-principal reads or
   other unsafe shortcuts. Where no principal-bound lowest-layer operation
   exists, retain a refusal or Python only behind its explicitly insecure
   development boundary; do not turn missing credentials into access.
3. Add adapter-specific CI negatives through each new Rust wire/native read:
   authenticated low-clearance versus high data, wrong SCI and foreign tenant,
   plus direct-ID, listing, iterator and bulk/export/backup forms where exposed.
   Assert denial without protected payload. Record focused crate tests and
   real-engine fixture outcomes for both applicable crates; existing ignored
   standalone Cargo fixtures count only when the Make/CI wrapper runs them.
   Run the complete `make test TEST_JOBS=60` gate through the shared full-suite
   launcher under its cooldown before any release decision. A skipped gate,
   prior failure or source-only plan is **not** a pass.
4. For every engine-library rebuild (including public-ABI changes), regenerate
   a matching SDK export (`include/`, `persistence/`, `libqihse.so`), then rebuild and pin
   affected clients to that export; check loader resolution, not just symbols.
   Record candidate hashes, affected-consumer tests and an authenticated
   post-switch health/denial check. The current additive SDK migration requires
   no stored-data migration or reindex; revisit that statement if a future
   change alters storage. Keep the previous matched runtime/export and Python
   deployment available for rollback, and restore its routing and client
   bindings if local health fails. No remote-owner rollout is implied.

## Native vector persistence boundary (shipped)

The classified vector open/write/recovery boundary is now native and
principal-bound, with Python routed through the same typed APIs:

- **New ABI (additive):** `qihse_vector_db_add_vectors_user`,
  `qihse_vector_db_add_edges_user` / `replace_edge_user` / `remove_edge_user`,
  `qihse_vector_store_wal_preflight_user`,
  `qihse_vector_store_edges_authorized`. Raw file-backed
  create/open/add/flush/close/compact deny; ephemeral handles keep the legacy
  raw path with per-row authorization. Tenant reads/writes on ephemeral
  handles follow the UWP/RESP adapter contract; file-backed handles are bound
  to the opening system-tenant operator.
- **Recovery policy:** WAL v2 records are key-MAC'd, manifest-bound and
  per-ID labelled. Torn tails after a valid authenticated prefix are durably
  quarantined to `<db>.wal-quarantine` before truncation on writable open;
  stale pre-checkpoint WALs are authenticated then skipped; corrupt MACs and
  legacy bytes refuse. Edge sidecars persist atomically with the snapshot and
  are endpoint-label verified before materializing.
- **Matched export:** `artifacts/native-vector-auth/sdk/` (397 files,
  `SHA256SUMS` verified). `libqihse.so` SHA-256
  `6054eb8b1a1d599539a09737867f0a510540e12de254fd81f0202b0acfa78769`.
- **Client rebuild:** every client of `include/qihse_vector_db.h` or
  `persistence/qihse_vector_store.h` MUST be rebuilt against that matched
  export; headers and library from different vintages are an ABI mismatch.
  **Stored data needs no migration or reindex** — already-labelled committed
  snapshots open unchanged; legacy unlabelled WALs remain quarantined/refused.
- **Verification (focused):** `make -j30 test-vector-boundary` (all native
  vector targets), `make -j30 test-vector-cli`, Rust
  `python_vector` tests, and `make -j30 test-gold` (74/74 strict, concurrent
  runner with per-workload data dirs and port blocks).
- **Rollout (T420 owner A, 2026-12-25):** host-native `make build-native`
  daemon/CLI/library installed atomically into `/opt/QIHSE/{bin,lib}` (daemon
  `557c28ce…`, lib `0daa1ba6…`, admin-cli `9fffafb8…`); previous runtime kept
  under `/opt/qihse-releases/rolling-9d596c7f-t420/`. Owner unit manifest check
  passed; `qihse-node0` restarted and verified with an authenticated
  server-pinned Operator QKP session (`CLUSTER NODES`, `DBSIZE`, scoped
  SET/GET/DEL on owned slots). `qihse-fan-agent` and `qihse-studio` restarted
  onto the new library. Other owners untouched (owner-only scope).
- **Rollout (T320 owner C, 2026-12-25):** clean clone `4f4ff24b` at
  `/opt/qihse-upgrade-4f4ff24b`, host-native `make build-native`; owner C
  runtime is the maintenance-package exec path into `/opt/qihse-data/{bin,lib}`
  — installed daemon `f82bded9…`, lib `72645717…` (previous lib backed up as
  `libqihse.so.bak-20261225`), admin-cli `9fffafb8…`; previous runtime also
  kept at `/opt/qihse-releases/rolling-4f4ff24b-t320/`. Owner unit manifest
  check passed; `qihse-node1` restarted and verified over an authenticated
  server-pinned Operator QKP session (`CLUSTER NODES`, `DBSIZE` 59238, scoped
  SET/GET/DEL on owned slots 5461–10921); `qihse-fan-agent` restarted onto the
  new library.

Until the inventory, per-surface security and behavior evidence, matched
export, full suite and explicit local switch/rollback approval are complete,
**Python SDK retirement remains blocked**. A Rust serving release may proceed
under its own approved gates without retiring Python or claiming full SDK parity.

## Operator browser (rust/qihse-rs)

The operator browser is ported in parallel under `rust/qihse-rs` (feature
`python-port`, binary `qihse-browser`). Python stays active and both bridges
read the same credential file. Required gates, as commands to run:
`make test-rust-browser-unit` (hermetic) and `make test-rust-browser`
(invariant 3: `tests/qihse_browser_fixture.c` execs the Rust runner through
`QIHSE_BROWSER_TEST_RUNNER`). Deliberate differences from the Python bridge are
listed in `rust/qihse-rs/README.md`. Stored data needs no migration or reindex.

### D9 operations/display clients (opt-in, not parity)

D9 does not deploy, start a listener, cut over or retire a backend. Preserve the
Python browser, unversioned Rust routes and .NET Studio backend, including the
legacy `dashboard/dist` and tracked `portal/src/Qihse.Studio.Server/wwwroot`
static bundles. Both direct .NET defaults are `http://127.0.0.1:5100`;
`ASPNETCORE_URLS` still explicitly overrides the Program.cs default. Loopback
and LAN filtering are not authentication.

Build v1 Dashboard into `dashboard/dist-v1`, then v1 Studio into
`dashboard/dist-v1/studio` (base `/studio/`, cleanup disabled), never over the
legacy roots. Rebuilding migrated sources does not reproduce the legacy client;
use the pinned legacy source and separate
`artifacts/qihse-api-redo/legacy-dashboard-build` output in the
[D9 migration recipe](OPERATIONS_DISPLAY_API_MIGRATION.md).

For later local validation, from the checkout root use:

```sh
rust/qihse-rs/target/debug/qihse-browser --api-v1 --bind 127.0.0.1 --port 8090 --node HOST:PORT --credentials browser-credentials.json --dashboard-dist dashboard/dist-v1
```

Build instructions and prerequisites are in that recipe: an explicit seed engine
and pre-enrolled WebAuthn credentials are required. Open `http://localhost:8090`
for RP ID `localhost`; Dashboard `/`, Studio `/studio/` and `/api/v1` must share
this Rust origin, not a Vite proxy or .NET API proxy. This is a launch recipe,
not authorization to run it or evidence that static-route gates have passed.

Unavailable capabilities return typed non-success `{error_class,message}`
replies (`501 UNSUPPORTED` for authenticated unsupported routes), not empty
success or fabricated telemetry. Key enumeration/detail/census, unproven
overview/topology reads, global log, thermal, vector search, slot moves and
SignalR/SSE/WebSocket streaming have no v1 parity. Use the
[operations/display API contract](architecture/operations_display_api.md) for
enabled routes and pending delivery gates. Stored data needs no migration or
reindex. Do not run builds or tests concurrently with the active shared suite.

## Disposable three-node Docker validation

When Proxmox quorum is unavailable, use the **disposable Docker fallback only**:

```sh
scripts/test_keystone_three_node_container.sh
# retain containers, the private bridge, and fresh temporary data for diagnosis:
scripts/test_keystone_three_node_container.sh --keep
```

The harness creates three fresh containers and key/data directories on a private
Docker bridge, uses non-production loopback ports, starts each daemon with the
supported static `--node`/`--slot-range-of` bootstrap, authenticates `PONG` and
`CLUSTER INFO`, and hard-asserts `cluster_state:ok`, 16,384 assigned/healthy
slots, three known nodes, and cluster size three. It deliberately does not issue
unsafe `CLUSTER ADDSLOTS`/`SETSLOT` commands. Cleanup removes containers, bridge,
and temporary data by default. This is a disposable Docker fallback, not LXC and
not production; it must never reuse `qihse-node0/1/5`, `/opt/qihse-data`,
`/etc/qihse` keys, owner units, or production ports. Stored data needs no migration
or reindex.

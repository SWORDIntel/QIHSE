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
  queries clear them. This is not streaming, synchronous Python DB-API, COPY,
  row-factory or autocommit parity. Keep driving the connection future.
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
  Cursor replies require a valid namespace and document-only `firstBatch`.
  **Bounded shortcut:** only cursor ID zero is accepted; nonzero IDs are rejected
  until `getMore` exists, not silently treated as complete results. BSON limits
  are 16 MiB, depth 64 and 65,536 elements.
  The native Mongo reply framing fix removes **16 uninitialized
  extra bytes** from frames: lengths now cover the header and BSON exactly
  (21-byte OP_MSG or 36-byte OP_REPLY prefix). Do not depend on the old padding.
- **HTTP/CDC fail closed:** HTTP request/GET/POST/PUT/DELETE return `HttpError`
  before opening a socket; constructors/local response helpers keep their
  signatures. CDC `start_blocking` and `get_lsn` now return `io::Result` with
  `ErrorKind::Unsupported`, rather than hanging or inventing LSN zero. Update
  callers to handle errors, not successful transport or callbacks. No authenticated
  HTTP or active CDC transport is supplied by this release.

- **CT2 finalized publication:** a foreground `FINALIZED` journal append can race
  background reconciliation. An append failure is accepted only when the durable
  record has the exact same finalized identity (including range/bitmap, epochs,
  LSNs and proof digest) and the common FINAL proof validates. Conflicting or
  missing evidence remains denied; this is not a general append-failure bypass.

**Stored data requires NO migration or reindex.** There is no journal or on-disk
format change. Rebuild the native daemon/CLI/library as well as affected Rust
consumers for the native Mongo framing and CT2 fixes; do not change Python imports,
routing, slots or data directories as a migration step.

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
make test TEST_JOBS=32
```

Offline Cargo requires the locked dependencies to be cached. The QKP feature needs
the matching `libqihse.so`; `QIHSE_LIB_DIR` selects its link directory and the loader
must resolve that same library. After updating the SDK dependency, run
`cargo build --offline --locked --jobs 30` and
`cargo test --offline --locked --jobs 30` in each downstream Rust crate root;
feature users must enable `qkp-admin-auth-preview` on their SDK dependency and
supply the matching native library as above. Update a changed dependency lockfile
explicitly before using `--locked`.

Focused tests do not replace the complete `make test TEST_JOBS=32` release gate.
Only after gates pass may the matching daemon/CLI/library be switched together on
**this PC**, with the previous runtime retained for rollback and authenticated,
pinned post-switch checks. Do not require three connected owners while the others
are off or start them to satisfy that check. The
[owner-only runbook](manual/usage/owner-only-rolling-upgrade.md) preserves the deferred
multi-host procedure; the [Rust README](../sdks/rust/README.md) retains API details.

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

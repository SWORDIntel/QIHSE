# Rust PostgreSQL wire SDK

Release scope, compatibility impacts and exact rebuild/release gates are in the
[canonical Python/Rust SDK migration note](../../docs/PYTHON_RUST_SDK_MIGRATION.md).
This is partial Rust coverage, not a Python cutover. Current runtime-switch scope
is **THIS PC ONLY**, with other owners off; multi-host rolling upgrade is deferred.
The commands below are instructions, not a claim of test success or deployment.

## Buffered authenticated PG cursor migration

`Client::cursor(&self) -> PgCursor<'_>` adds an async, buffered cursor over the
existing authenticated PostgreSQL wire client. Async
`execute(sql, params: &[&(dyn ToSql + Sync)])` binds parameters through
the authenticated prepared-statement query path and replaces its buffered `Row`
results, `rowcount()` and `description()` (`Option<&[ColumnDescription]>`,
including for an empty result with columns). `execute_dml(sql, params)` and
`executemany(sql, param_sets)` run through `Client::execute` and update
`rowcount()`. `fetchone()` returns `Option<Row>`; `fetchmany(None)` uses the
public `arraysize` (initially 100, configurable via `set_arraysize(n)` for
`n >= 1`), and `fetchmany(Some(n))`
takes up to `n` rows; `fetchall()` drains the remainder. `is_closed()` reports
cursor state, and `close()` drops buffered rows/metadata, resets `rowcount()` to
`-1`, and permanently closes the cursor. A failed execute clears previous rows
and metadata before returning its error; the client connection must still be
driven while executing.

This is additive to existing Rust SQL APIs, not a synchronous Python DB-API
cursor, autocommit or COPY implementation. It offers no row factories,
streaming or standalone transport. Existing Rust callers are unchanged;
opt-in callers should rebuild and run the focused offline check from the
repository root:
`cargo build --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30`
and `cargo test --offline --locked --manifest-path sdks/rust/Cargo.toml --test pg_cursor --jobs 30`.
Stored data needs **no migration or reindex**. Standalone Cargo skips the
ignored real-server TLS test; `make test-rust-pg-tls` runs it via the disposable
authenticated TLS fixture, checking low-clearance direct-ID and enumeration
access through the cursor without protected-row disclosure. This bounded SQL
slice does not imply full Python parity or a cutover.

## MongoDB API migration

Unauthenticated `MongoClient::connect` still fails closed with
`code == Some(MongoError::UNSUPPORTED_CODE)` (`-1`). Use `MongoConfig::new(host,
port, username, password)` with `MongoClient::connect_auth(&config)` (or
`config.connect()`) for an authenticated `OP_MSG` + BSON wire session against
QIHSE's MongoDB wire adapter. Because the server adapter currently serves
plaintext TCP without TLS, `MongoConfig` refuses connections by default unless
`.allow_plaintext_loopback()` is explicitly set **and** the target host is
loopback (`127.0.0.1`, `::1`, or `localhost`). Authentication sends
`{ authenticate: 1, user, pwd, $db }` before data commands and drops the
socket without echoing credentials on failure.

Implemented authenticated operations: `Client::ping`, `Database::list_collection_names`,
`Database::command`, and `Collection::{insert_one, insert_many, find_one, find,
update_one, delete_one, count_documents, drop}`. Wire decoding is bounded to 16 MiB,
depth 64, and 65,536 elements. Transport failures, malformed replies and
required-result-shape errors permanently invalidate the connection shared by all
clones/handles; no operation is implicitly retried. Well-formed denials and
`writeErrors` preserve the connection and return sanitized static errors with
numeric codes when supplied, without server text. Successful inserts require a
valid `n` exactly matching the submitted document count. Count/update/delete
require nonnegative integral numeric `n`, updates also require `nModified`, and
operation-specific consistency checks reject invalid results rather than inventing
counts. Cursor replies require a valid namespace and document-only `firstBatch`.
**Bounded shortcut:** only cursor ID zero is accepted; nonzero IDs are rejected
until `getMore` is implemented, so partial batches are not reported as complete.
This is a loopback-gated `OP_MSG` slice, **not** a TLS transport or a production
cutover; keep Python/incumbent callers unchanged.
Rebuild and run unit tests from the repository root with
`cargo build --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30`
and `cargo test --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30`,
and run the live C-server + Rust low-clearance/high-data and wrong-SCI fixture
with `make test-mongo-wire-security`. Stored data needs no migration or reindex.

## QKP admin typed RESP2 preview (opt-in, no cutover)

Enable `qkp-admin-auth-preview` to use `admin::AdminSession::connect` with an
explicit user/password, pinned trust anchor, separately pinned signed server
label and DSA public key. The native C QKP client issues length-delimited AUTH
on the same sealed session and requires an exact `+OK\r\n` reply. The public
`command(&mut self, &[&[u8]])` returns bounded raw RESP bytes; `execute` sends
the same binary-safe arguments and decodes one complete RESP2 reply into
`AdminValue::{Bytes(Vec<u8>), Integer(i64), Null, Array(Vec<AdminValue>)}`.
Simple/bulk strings are bytes; null bulk/array replies share `Null`. Nested or
top-level server error frames become `AdminError::Denied` without error text or
sibling values; malformed, trailing and oversized frames fail closed. Parsing
is bounded to 64 MiB, 64 levels and 65536 values. Feature-gated `AdminSession::get(&[u8]) -> Result<Option<Vec<u8>>, AdminError>`,
`mget(&[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, AdminError>`, and typed RESP2
convenience helpers (`ping`, `set`, `set_px`, `delete`, `exists`, `pttl`, `ttl`,
`dbsize`, `keys`, `scan`, `hset`, `hget`, `hgetall`) use that same pinned,
authenticated `execute` path. Null replies become `None`; MGET preserves input
order and rejects empty key lists or unexpected reply shapes; `set`/`set_px`
require `+OK`; `hgetall` requires even-length byte pairs; `scan` validates its
decimal cursor and array shape.
Unlike Python `QKPAdminSession.execute`, Rust requires credentials and
separate signed server pins, does not accept `str` command arguments or return Python bytes/int/None/list,
and returns `Denied` rather than raising a server-text `QihseAdminError`; Python
formats via native JSON/Latin-1, Rust directly decodes RESP2 bytes. This is a
partial authenticated admin slice, **not** Python `ClusterAdmin`/owner inventory,
backup/export/snapshot API parity or production cutover. No plaintext, CLI or
non-strict-peer fallback is available.

From the repository root, rebuild and run the disposable loopback C fixture
and Rust negative binary with `make test-admin-cli`. It exercises raw,
typed and helper low-clearance/high-data and wrong-SCI direct GET, MGET,
KEYS/SCAN, EXISTS, DEL and HGET/HGETALL no-disclosure, rejected AUTH and wrong
signed server label/DSA pin. Run the feature-enabled offline Rust tests with
`cargo test --locked --offline --manifest-path sdks/rust/Cargo.toml --features qkp-admin-auth-preview --jobs 30`.
The build script accepts `QIHSE_LIB_DIR` to select `libqihse.so`; its default
resolves from the Cargo manifest directory. Existing callers are unchanged;
opt-in callers must rebuild against the new binding. Stored data needs no
migration or reindex. Keep Python admin and existing adapters on their current
paths until owner/backup and other API parity, authorization negatives for newly
exposed surfaces, complete-suite CI and release gates in `QKP_ADMIN_PORT_PLAN.md` pass.

## CDC API migration

`CdcClient::start_blocking` and `get_lsn` now return `io::Result` with
`ErrorKind::Unsupported` immediately, rather than waiting forever or inventing
LSN zero. Update callers to handle those errors; local subscription registration
and event types remain, but no CDC transport or callbacks are active. No
stored data needs migration. Rebuild with
`cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml --jobs 30`.

## HTTP API migration

`HttpClient::request` and GET/POST/PUT/DELETE now fail closed before opening a
socket. The previous raw plaintext client did not carry an authenticated
principal, so it cannot be used for classified-capable reads or writes.
`HttpClient::new` and local `Response` helpers retain their Rust signatures,
but requests now return `HttpError` until an authenticated transport and a
low-clearance/high-data negative CI test exist. No Python caller was changed.
Rebuild with `cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml --jobs 30`.
Stored data needs no migration.

## Local metrics and tracing migration

`Counter`, `Gauge` and `Histogram` now expose `collect()` directly, matching
Python's ordered name/value samples (histograms emit count and sum, not bucket
samples). As with the existing Rust registry, histogram counts are `f64` and
retain exact integer precision only through 2^53. This is an additive
local-only API; rebuild the Rust SDK with the
command below. Stored data needs no migration or reindex.

`Histogram::bucket_counts` exposes the Python default cumulative buckets;
`Histogram::with_buckets` accepts 1–4096 finite, strictly increasing custom
boundaries and returns `Result` for invalid bounds. `buckets()` now borrows a
slice and `bucket_counts()` returns a `Vec<u64>` instead of a fixed array;
update callers that require an array. Registry replacement and `Span::end`
retain local metrics and span state. `Span::add_event` records at most 1024
local events per span with at most 64 attributes each; tracing JSON escapes
strings and includes nanosecond event timestamps. Larger event sets are rejected
rather than silently truncated.
`Span` gains private end-time state, so callers constructing it with struct literals
must instead use `Tracer::start_span`; existing public methods remain available.
Rebuild with `cargo build --locked --offline --manifest-path sdks/rust/Cargo.toml --jobs 30`.
Stored data needs no migration.

For the bounded Python `qihse_metrics.py` singleton slice, use
`metrics::registry()` to register process-global metrics and
`metrics::generate_latest(None)` to export them; pass `Some(&local_registry)`
for an explicit override. `metrics::get_tracer(name)` returns one global tracer
regardless of name. Existing `CollectorRegistry::new`, `Tracer::new`, `export`
and other Rust APIs remain unchanged; newly shared state persists for the
process lifetime, so unregister test metrics when done. Rebuild and test from
the repository root with
`cargo build --offline --locked --manifest-path sdks/rust/Cargo.toml --jobs 30`
and `cargo test --offline --locked --manifest-path sdks/rust/Cargo.toml --test metrics_parity --jobs 30`.
Stored data needs no migration or reindex. `Tracer::trace_result<T, E: Display>(&self,
operation: &str, f: impl FnOnce() -> Result<T, E>) -> Result<T, E>` runs a fallible
closure, returns its original result, marks success status 0 or failure status 1
with an `error` attribute, and finishes the span. A disabled tracer still runs
the closure but retains no span. Unlike Python's `@trace` decorator, it is
explicitly called around a `Result` closure; it does not catch panics or finish
a span on panic. This remains partial local parity, not a Python cutover or a
network exporter.

`Config::connect(connector)` forwards a standard
`tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket>` connector.
TLS is required by default; negotiation, certificate or authentication failures
never retry in plaintext. Configure certificate-chain and hostname verification
in the connector. For example, with `native-tls` and `postgres-native-tls`:

```rust,ignore
let ca = native_tls::Certificate::from_pem(&std::fs::read("ca.pem")?)?;
let mut tls = native_tls::TlsConnector::builder();
tls.add_root_certificate(ca);
let connector = postgres_native_tls::MakeTlsConnector::new(tls.build()?);
let (client, connection) = qihse_rust::Config::new()
    .host("db.example.com").user("User_2").password("password")
    .connect(connector).await?;
tokio::spawn(connection);
```

Migration: callers intentionally using plaintext must now explicitly use
`Config::new().disable_tls().connect(qihse_rust::NoTls)`. This transmits credentials
and data unencrypted; it is not a fallback for TLS errors. Existing builder and
connection return types are unchanged. The connector is no longer ignored, so
arbitrary non-connector marker arguments are no longer accepted.

Run unit/protocol tests with `cargo test --locked --manifest-path sdks/rust/Cargo.toml`.
After building `libqihse.so`, run real TLS and authorization integration from the
repository root with `python3 -m pytest -q sdks/rust/tests/test_tls.py`.
The harness reuses the shared disposable authenticated TLS server, generates an
unrelated CA, and runs the otherwise ignored Rust integration test. It never

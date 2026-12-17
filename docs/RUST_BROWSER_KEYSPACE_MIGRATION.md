# Rust legacy keyspace query validation

Compatibility: the opt-in Rust legacy `/api/keys` route now returns HTTP 400 `BAD_ARG` for a supplied `node` that is non-decimal, overflows `usize`, or is not a configured seed. It no longer treats an overflowing node as an omitted selector and scans every seed. Omitted or empty `node` still scans the seeded fleet, and omitted or empty `pattern` still defaults to `*`, matching Python's query parser. The authenticated bounded SCAN path and the frozen `/api/v1/*` contract are unchanged.

Rebuild the opt-in browser from the checkout root: `cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30`. Rebuild clients only if deploying this Rust browser; no native library/SDK rebuild, stored-data migration, or reindex is needed. Python remains the active serving path; this note does not authorize cutover.

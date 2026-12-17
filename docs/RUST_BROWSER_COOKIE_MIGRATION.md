# Rust browser session-cookie handling

The opt-in Rust browser now rejects a `Cookie` header containing multiple `qihse_browse` entries or a malformed `qihse_browse` entry, instead of selecting the first SID. Clients receive the existing `401 NOAUTH` response and must send exactly one valid SID cookie; unrelated cookies remain accepted. This applies to legacy, frozen v1 and experimental v2 browser sessions, but does not change any route or authorize derived reads.

From the checkout root, rebuild the opt-in Rust browser with `cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30`. No native `libqihse.so` or SDK export rebuild, data migration, or reindex is needed. The Python browser remains active; no serving cutover is implied.

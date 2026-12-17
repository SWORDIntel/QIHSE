# Rust legacy key-detail reply validation

Compatibility: the opt-in Rust legacy `/api/key` and `/api/keys` metadata paths now refuse malformed native `TYPE`, `TTL`, and size replies. Instead of reporting a successful key-existence or partially empty metadata result, the existing response envelope carries a `BRIDGE_CLIENT` error and suppresses `exists`, type, TTL and size fields where applicable. Valid native integer TTL (`-2`, `-1`, or nonnegative), nonnegative integer size and existing lower-case type names remain accepted. Frozen v1 and experimental v2 read routes are unchanged.

From the checkout root, rebuild the Rust browser with `cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30`. No native `libqihse.so` or SDK export rebuild, stored-data migration or reindex is needed. Python remains the active serving path; no cutover is implied.

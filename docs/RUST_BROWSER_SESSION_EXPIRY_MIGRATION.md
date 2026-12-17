# Rust browser idle-session expiry

Compatibility: the opt-in Rust browser now refuses a session cookie as soon as its idle timeout has elapsed, even when the periodic sweeper has not run. Previously that request could refresh an expired session. Expired sessions return the existing `401 NOAUTH` response and their native controllers are closed; clients must log in again. Frozen v1 and experimental v2 route contracts, Python serving, and stored credentials are unchanged.

From the checkout root, rebuild the opt-in Rust browser with `cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30`. No native `libqihse.so` or SDK export rebuild, data migration, or reindex is needed. This is not a serving cutover.

# Rust controller aggregate reply bounds

`ControllerClient` now rejects a single RESP reply after 32 MiB of aggregate wire bytes or 1 Mi total nested array members. The previous 16 MiB per-bulk, 1 Mi per-array, and depth-32 limits remain. Both cleartext RESP and pinned QKP1 use the same decoder. The new typed errors are `ControllerError::ReplyTooLarge` and `ControllerError::TooManyReplyItems`; either closes the connection, with no partial reply. Clients expecting larger results must request a smaller server-enforced page rather than retry the same unbounded command. A previously accepted oversized reply is now rejected; Rust clients with exhaustive `ControllerError` matches must handle the new variants.

Rebuild the Rust library and browser with a toolchain supported by the locked dependencies; downstream Rust clients must then rebuild against the updated crate:

```sh
cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30
```

No native `libqihse.so` or C SDK export rebuild is required. Stored data needs **no migration**. This cap does not add or approve a derived `/api/v2` route, and the Python serving process is unchanged.

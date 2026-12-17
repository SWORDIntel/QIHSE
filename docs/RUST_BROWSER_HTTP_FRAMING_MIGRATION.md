# Rust browser HTTP validation and JSON response bounds

The opt-in Rust browser now rejects request lines with extra tokens or versions other than exact `HTTP/1.0` and `HTTP/1.1`. It also rejects duplicate `Cookie` or `X-QIHSE-CSRF` headers before session lookup. These malformed requests previously used the first matching auth header or ignored trailing request-line data; they now return `400 BAD_REQUEST` (unsupported versions return `505 BAD_REQUEST`) and close the connection. Valid clients and response DTOs are unchanged; callers must send one cookie/CSRF header and a normal HTTP/1.x request line.

All Rust browser JSON responses (legacy, v1 and experimental v2) now stop serialization at 16 MiB. A response that would exceed the cap returns a small `503 RESPONSE_TOO_LARGE` JSON error with no partial payload; callers must use smaller bounded server-side pages rather than retry the same unbounded request. Rust legacy and v1 static files now share a 4 MiB per-asset cap and a Linux `openat2(RESOLVE_BENEATH)` root-confined open (Linux 5.6 or newer). Legacy oversized assets now return `502 BRIDGE_CLIENT` instead of 200, and a symlinked SPA fallback escaping the UI root returns `403 FORBIDDEN` instead of disclosing the file; v1 retains its `502 BRIDGE_CLIENT` and `403 NOPERM` envelopes. The bound applies to static files independently of the JSON cap. Python serving remains separate.

Rebuild the Rust browser (using a Rust toolchain supported by the locked dependencies):

```sh
cargo build --release --locked --offline --manifest-path rust/qihse-rs/Cargo.toml --features python-port --bins --jobs 30
```

The Rust browser now rejects requests with missing, non-loopback or foreign-port `Host` before any static, API, login or operator-context dispatch. Frozen v1 keeps its strict loopback-host-with-port rule; legacy also accepts a bare `localhost`, `127.0.0.1` or `[::1]` Host for existing local clients. A rejected legacy request returns `403 ORIGIN`. Under 16 occupied handlers, one connection may wait up to 20 seconds for a free slot; further arrivals receive prompt `503 BUSY` instead of blocking the sole accept loop. Clients should retry a BUSY response rather than assume it executed.

No native `libqihse.so` or C SDK export rebuild or reindex is needed. Stored data needs **no migration**. The Python browser remains the active launcher; no serving cutover is implied.

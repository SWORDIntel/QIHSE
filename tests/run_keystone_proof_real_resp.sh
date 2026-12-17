#!/bin/sh
# Opt-in C browser fixture runner; it supplies the authenticated RESP port.
set -eu
if [ "$#" -ne 2 ] || [ "$1" != "--port" ]; then
    echo 'expected --port <fixture-port>' >&2
    exit 2
fi
case "$2" in
    ''|*[!0-9]*) echo 'invalid fixture port' >&2; exit 2 ;;
esac
LD_LIBRARY_PATH="$PWD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" QIHSE_PROOF_RESP_PORT="$2" \
    cargo test --locked --offline \
    --manifest-path rust/qihse-rs/Cargo.toml --features python-port \
    --lib --jobs 40 -- \
    python_browser::bridge::proof_test::tests::external_keystone_v2_callback_uses_live_qihse_state \
    --ignored --exact

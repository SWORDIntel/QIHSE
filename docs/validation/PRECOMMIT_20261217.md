# Source checkpoint validation — 2026-12-17

> **Status: partial** — all scheduled targets observed; one gold workload remains failed.

This is a source-commit record, **not a release acceptance or live upgrade**.
The reviewed base is `a85224ea`. No QIHSE candidate was built on t320 and no
live unit, authority role, data, credentials or SDK export was changed there.
Its QIHSE node remains on the `8a8593e` recovery-package build. KEYSTONE on
t320 remains clean upstream `ee9c179`; the local test-only KEYSTONE proof
fixtures were separately committed as `a6b82a5`, not deployed.

## Coverage and retained failures

The required `make test TEST_JOBS=32` was started in an isolated network
namespace. Its worker was interrupted before completion. The remaining targets
were completed with the repository's existing target runner and gold C oracle,
reusing logged passes rather than restarting successful targets. The final
inventory includes `Makefile` **and** the additional root `GNUmakefile` gates:
**292/292 targets observed, 291 passed, one failed (`test-gold`)**.

The gold pack has 11 areas and 74 workloads: 73 passed and
`ct1-pinned-write-replication` failed because an unpinned client's AUTH reply
transport closed or timed out. The complete CT1 daemon target had passed
earlier. All three cases containing the failing assertion passed on focused
retry, but this does **not** erase the gold failure or establish a root cause.
Investigate it before claiming a clean full suite or releasing this checkpoint.
No assertions, deadlines, retry semantics or test classifications were weakened.

Two invocation issues were corrected without changing the tests:

- A long scratch path exceeded the Unix socket path limit in a browser test;
  the target passed with a shorter scratch root.
- A single-UID user namespace presented UID 0 but could not chown a fixture to
  UID 1. CT storage and crash targets passed in a private network namespace
  under the real non-root account. Normal root-only test branches remain
  conditional; this is not a root-deployment qualification.

Additional validation passed: default and native Rust mesh tests, the explicit
real-RESP KEYSTONE diagnostic proof fixture, both Rust crates' formatting,
runner regressions, documentation-index links and whitespace checks.

## Precommit corrections

`test-rust-browser-unit` now depends on `lib`, with a runner regression, so a
fresh CI checkout builds its native FFI library before Rust linking. A sealed
C controller now takes ownership of a negotiated session before checking the
expected peer pin; rejection releases it. The C controller negative test
asserts that cleanup via a test-only link wrapper. These changes do not relax
pin validation or add a production proof authorization path.

## Evidence and remaining gates

Logs, original failures, resumed target/workload ledgers and orchestration are
retained under `${XDG_STATE_HOME:-$HOME/.local/state}/hax/artifacts/qihse-precommit-20261217/`.
Key files include `full-suite.log`, `remaining-suite.log`, `final-gates.log`,
`combined-results.json`, `gold-results.json`, `ct1-auth-retest-safe.log`,
`mesh-tests.log` and `keystone-proof-resp.log`. Synthetic test data is separate
from live state; generated executables are not source-commit inputs.

Staged install manifests, independent recovery images, matched client exports,
authenticated cluster health/leadership checks and the per-unit upgrade plan
remain required by [Operations §1.6](../OPERATIONS.md#16-staged-installation-and-upgrade-gates).
No source commit, process/socket check or diagnostic proof fixture substitutes
for those gates. Formal reviewer-attestation trust is a separate requirement;
caller review and local commits do not provide it.

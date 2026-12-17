# QIHSE API Reference

> **Status: implemented** — except the explicitly source-only standalone
> maintenance subsection (§7.1) and the separately labelled core-math addendum
> (§8.14), every C function in the historical inventory below is declared
> in a header under `include/` and was checked against the built `libqihse.so`; the Python
> surface is read from `python/qihse/`. Nothing here is transcribed from a design
> document. The sections that describe something not built are marked `planned`
> or `partial` in place ([§12](#12-known-gaps-and-unverified-areas)).
>
> **Coverage.** The original nine headers of the federation data plane are
> covered in [§1](#1-federation-core--includeqihse_federationh)–[§7](#7-security-and-authentication--includeqihse_authh).
> [§8](#8-additional-public-c-surfaces) adds the public surfaces that were
> outside that set when this reference was first written: replication apply,
> the table-store DML primitives, parallel query, AI memory, the KEYSTONE change
> feed, the MongoDB wire adapter, and the derived cluster-node federation UUID —
> and, since the Phase 10 remainder landed, the scoped consensus module
> ([§8.9](#89-scoped-consensus--includeqihse_consensush)), the controller C
> client ([§8.10](#810-controller-c-client--includeqihse_controllerh)), the
> incremental (delta) export ([§8.11](#811-incremental-export--includeqihse_exporth)),
> and the native DIRECTEYE canonical/outbox path ([§6](#6-key-value-store--includeqihse_kv_storeh),
> [§10.4](#104-directeye-authenticated-resp-commands)), and the codegraph tool
> surface with its compact packed-record storage
> ([§8.15](#815-codegraph-tool-surface--toolsqihse_codegraph-2026-11-22)).
> The node-side CRL loaders joined the mTLS section
> ([§5.1](#51-federation-ca--includeqihse_federation_mtlsh)), the signed backup
> container joined [§2.3](#23-snapshot-backup--includeqihse_backuph), and the
> change-sequence/delta forms joined [§6](#6-key-value-store--includeqihse_kv_storeh).

This is the reference surface for the public C API, the Python SDK, protocol
compatibility, and configuration knobs. It is deliberately narrower than the
whole repository: it covers the federation data plane, snapshots, rejoin,
replication, transport/mTLS, the key-value store, and security/authentication,
because those are the surfaces an operator or controller is expected to call.

Status vocabulary used across the documentation tree is defined in
[`docs/README.md`](README.md#documentation-status-labels).

## How this reference was verified

The historical function inventory was checked against its declaring headers and
the built shared object. The separately labelled source/test addendum in §8.14
does not inherit that earlier shared-library verification claim:

```
nm -D --defined-only libqihse.so | awk '{print $3}' | sort -u
```

The nine headers of [§1](#1-federation-core--includeqihse_federationh)–[§7](#7-security-and-authentication--includeqihse_authh)
declare 406 `qihse_*` functions between them, and 403 of those resolve to a
symbol in `libqihse.so`. The three that do not are the expected exception:
`qihse_kv_get()`, `qihse_kv_del()` and `qihse_kv_exists()` are `static inline`
wrappers in `include/qihse_kv_store.h`, so they compile into the caller rather
than appearing as library symbols. [§8](#8-additional-public-c-surfaces) adds
the remaining public headers on the same terms. There is no header-only
declaration in any of these areas. That is a stronger statement than "the
source file exists", so a function that appears here is safe to call; a
function that does not appear here has not been verified and should be read in
its header first.

The per-header split is generated — do not hand-edit it. Regenerate with
`make docs-api-counts`; `make test-docs-api-counts` fails when it drifts, and
the check runs as part of `make test-serial`. Counts are `qihse_*` function
declarations in the header with comments stripped (macro-generated declarations
are invisible because the preprocessor is not run), and "exported" means the
name resolves to a symbol in `libqihse.so` (`nm -D --defined-only`, the command
above):

| Header | Declared | Exported |
|---|---|---|
| `include/qihse_federation.h` | 128 | 128 |
| `include/qihse_federation_mtls.h` | 11 | 11 |
| `include/qihse_federation_repl.h` | 13 | 13 |
| `include/qihse_federation_transport.h` | 18 | 18 |
| `include/qihse_federation_rejoin.h` | 6 | 6 |
| `include/qihse_operations.h` | 23 | 23 |
| `include/qihse_backup.h` | 17 | 17 |
| `include/qihse_shared_backup.h` | 3 | 3 |
| `include/qihse_kv_store.h` | 165 | 162 (3 `static inline`) |
| `include/qihse_auth.h` | 52 | 52 |

### Native upgrade surfaces — current-source contracts

The shared-backup header declares three native C entry points; all three resolve
in `libqihse.so` and are included by `install-headers`. Regenerate this inventory
with `make docs-api-counts` after API changes. These contracts do not change the
public transaction/participant layouts or imply SDK/protocol parity.

| Header | Native API | Boundary |
|---|---|---|
| `include/qihse_txn.h` | `qihse_txn_manager_create_durable`, `qihse_txn_manager_recover`, `qihse_txn_advance_next_id` | Opt-in durable decision coordinator. The default manager remains volatile. Register stable participant engine IDs and establish the allocator floor before recovery/admission. |
| `include/qihse_txn.h` | `qihse_txn_register_resource_participant`, `qihse_txn_attach_participant_resource`, `qihse_txn_enlist_attached_resource` | Explicit native resource participation; resource preparation is registered separately, preserving `qihse_txn_participant_t` layout. |
| `include/qihse_uwp_sql_txn_schema.h` | `qihse_uwp_sql_txn_register_durable_participant`, `qihse_uwp_sql_txn_enlist_durable` | Enlist staged durable SQL DML. Registration raises the coordinator beyond SQL receipts. DDL and retry-key resources refuse this bridge. |
| `include/qihse_table_store.h` | `qihse_table_txn_prepare_group`, `qihse_table_store_prepare_noop`, `qihse_table_store_resolve_prepared`, `qihse_table_store_decision_next_id` | Durable SQL participant state and decision receipts. PREPARE keeps candidate rows private and fences writes. Replay requires the coordinator's irreversible decision. |
| `include/qihse_blob.h` | `qihse_blob_prepare_expected_user`, `qihse_blob_resolve_prepared`, `qihse_blob_decision_next_id` | Authenticated hash/length-checked durable PREPARE, invisible until COMMIT. Recorded exact decision retries are idempotent; conflicting decisions fail. Absent ABORT is a no-op without a receipt; absent COMMIT fails. |
| `include/qihse_table_store.h` | `qihse_table_store_backup`, `qihse_table_store_restore`, `qihse_table_store_snapshot_epoch_user` | Bootstrap Operator-only transfer preserves committed v3–v5 image bytes and receipts, without upgrading them. Restore needs closed source/target handles and a fresh destination. Failure can follow publication: inspect/reopen, never blindly overwrite. |
| `include/qihse_blob.h` | `qihse_blob_snapshot_all_user`, `qihse_blob_snapshot_epoch_user`, `qihse_blob_archive_export_user`, `qihse_blob_archive_restore_user` | Complete authorized live snapshot differs from filtered `list_user`. Recovery uses the authenticated, unencrypted v2 archive with terminal receipts (v1 import supported); unresolved PREPAREs refuse export. Restore never reapplies historical COMMIT effects. |
| `include/qihse_kv_store.h` | `qihse_kv_snapshot_checkpoint_user` | Same-live-handle CT-disabled durable fence. Compare instance ID, change sequence and projection epoch, not sequence alone. Bootstrap Operator required; not a logical TTL freeze. |
| `include/qihse_kv_store.h` | `qihse_kv_ct_receiver_history_v1`, `qihse_kv_ct_source_retained_frame_v1` | Local, versioned, read-only legacy CT1 evidence queries. The pinned-QKP RESP adapters do not confer suppression, ACK or recovery admission; see `docs/ct1-rust-recovery-boundary.md`. |
| `include/qihse_kv_store.h` | `qihse_kv_ct_source_quote_snapshot_v1`, `qihse_kv_ct_target_quote_snapshot_v1` | Local locked source/target evidence snapshots with Operator and exact active replication-service principal; quote-only state and WAL reads/reopens use the locked directory descriptor and verify its path identity before publication; the source snapshot includes measured `frame_offset` into exact retained `wal.log` (offset + frame length <= retained bytes). Neither signs a live statement nor grants exceptional recovery. Rebuild the library and callers; stored data needs no migration. Check with `make test-ct-storage`. |
| `include/qihse_kv_store.h` | `qihse_kv_ct_receiver_recovery_fence_install` | Local legacy CT1 receiver admission-denial installer for upgraded processes; does not verify QKP Operator provenance, authorize recovery, or constrain unupgraded processes. |
| `include/qihse_kv_store.h` | `qihse_kv_ct_source_custody_hold_install_pinned_v1`, `qihse_kv_ct_target_epoch_fence_install_pinned_v1`, `qihse_kv_ct_target_suppression_commit_pinned_v1`, `qihse_kv_ct_source_floor_install_pinned_v1`, `qihse_kv_ct_source_compensate_pinned_v1` | Pinned recovery-executor store APIs (recovery-peer reachable via `REPL.CT1 SOURCE HOLD-V1`, `SOURCE FLOOR-V1`, `SOURCE COMPENSATE-V1`, `TARGET DISPOSITION-V1`; see the recovery-boundary section below). Each requires the Operator control and exact replication-service principals and re-derives every binding under the store lock: the V2 custody hold (QCTRF002 exact-tail frame pin, CT state `0x40` on mode 1), the receiver epoch fence (QCTTF001 + QCTRX001, `0x40` on mode 2, monotone epoch), the archived `QCTDA001`/`QCT1SO02` suppressed-original disposition, the `QCTSF001` floor (state magic `QCTST006`) and the compensating tombstone at exactly `floor + 1`. Fail-closed reopen for every artifact; idempotent exact retries; no release or ACK authority exists — the source hold is never cleared and no path unwinds a fence. Rebuild with `make lib`; stored data needs no migration. |
| `include/qihse_kv_store.h` | `qihse_kv_ct_source_custody_hold_install` | Operator-only legacy source hold denying ACK/reconcile retirement for a retained group; the pinned V1 variant above is the production-shaped executor. A caller path/digest, local enum, same-UID file, or test-only floor is not a substitute; absent host integration the hold remains fail-closed. Rebuild with `make lib`; stored data needs no migration. |
| `include/qihse_txn.h` | `qihse_txn_backup_checkpoint_user`, `qihse_txn_backup_export_user` | Bootstrap Operator-only idle, healthy, recovered durable coordinator checkpoint/export. Epoch includes unjournaled BEGIN/rollback and allocator changes. Discard all callback bytes on false, even after complete output. |
| `include/qihse_shared_backup.h` | `qihse_shared_backup_export_user`, `qihse_shared_backup_verify_user`, `qihse_shared_backup_unpack_user` | Local KV/SQL/blob/coordinator package, not live-store restore or a distributed/service image. |

**CT1 recovery executor chain (implemented store-level, recovery-peer reachable, fixture-tested).** The pinned executors implement the fail-closed recovery sequence on disposable fixtures; none is release or ACK authority and none is enabled by default. The V2 custody hold (`qihse_kv_ct_source_custody_hold_install_pinned_v1`) pins the exact pending frame as the retained WAL prefix (QCTRF002, 209 bytes) and persists CT-state `0x40` on mode 1; the receiver epoch fence (`qihse_kv_ct_target_epoch_fence_install_pinned_v1`) binds QCTTF001 (299 bytes) and QCTRX001 (480 bytes) under `0x40` on mode 2 with a strictly monotone epoch; the disposition writer (`qihse_kv_ct_target_suppression_commit_pinned_v1`) fsyncs the exact-frame QCTDA001 archive before appending the authorized QCT1SO02 custody unit that advances the cursor without applying the old SET; the source floor (`qihse_kv_ct_source_floor_install_pinned_v1`) persists QCTSF001 (153 bytes) plus state magic QCTST006 and the compensation (`qihse_kv_ct_source_compensate_pinned_v1`) appends a NEW source-authored same-key tombstone at exactly `floor + 1`, WAL-first in recoverable commit order. Reopen re-validates every artifact and fails closed on loss, damage, substitution, downgrade or torn install; exact retries are idempotent and a differing tuple never rebinds. The recovery-pinned QKP peer (optional, disabled by default, deny-all RESP capability) reaches the chain through exactly four commands: `REPL.CT1 SOURCE HOLD-V1`, `SOURCE FLOOR-V1` and `SOURCE COMPENSATE-V1` on a primary and `REPL.CT1 TARGET DISPOSITION-V1` on a successor, each behind the full canonical-manifest admission chain. The old SET is never made visible; a release path does not exist, so the source hold is never cleared and B's owner service stays stopped. Focused checks: `make test-ct-storage`, `make test-ct-storage-crash`, `make test-ct1-recovery-host-auth`, `make test-ct1-source-hold-resp`, `make test-ct-target-epoch-fence`, `make test-ct1-target-disposition`, `make test-ct1-target-disposition-resp`, `make test-ct-source-floor`, `make test-ct1-source-floor-resp` (run serially).

**CT1 source quote (disposable legacy CT primary only).** `REPL.CT1 SOURCE QUOTE-V2 <32-byte-host-nonce> <2624-byte-canonical-B-manifest>` returns one 5201-byte ML-DSA-87 source quote or a generic denial. It requires the server-owned, active system Operator authenticated as the exact configured QKP_ADMIN peer, the exact active full-clearance/full-SCI system replication principal and pinned QKP node, peer and issuer keys. The configured private key `qihse_dsa_key.pem` and matching local `qihse_dsa_pub.pem` must both be available; neither path is accepted from the request. The complete frozen **source** roster must match the startup `--ct1-recovery-frozen-root` directory; the locked KV source snapshot must match the original retained frame hash, length, WAL offset, stream/row sequence, generation, baseline and high-water. The target roster, cursor, high-water, epoch and tombstone position remain **host commitments**, not measured target state; a source quote cannot prove them. This is evidence only: it does not authorize recovery, grant access, ACK the stream, or apply target state. `QUOTE-V1` remains unavailable.

**CT1 target quote (disposable legacy CT successor only).** `REPL.CT1 TARGET QUOTE-V2 <32-byte-host-nonce> <2624-byte-canonical-B-manifest>` returns one 5201-byte ML-DSA-87 target quote or a generic denial. It requires the same server-owned active system QKP_ADMIN Operator and exact active full-clearance/full-SCI system replication principal as the source command, with the successor's configured own key, current peer/admin ML-DSA identities and pins. The complete frozen **seven-file target** roster must match the startup root. Before signing with the successor's own private key, the locked target snapshot independently checks persisted CT state and WAL/SST for the source-authored same-key tombstone, its stream position, pinned durable cursor, target row-sequence high-water, baseline and generation. The source frame/row sequence, source high-water, source roster and issuer epoch remain host commitments, not target measurements; the host must independently verify a source quote. Neither quote confers recovery authority, exceptions, stream ACK or target apply. Upgrade: rebuild the disposable daemon and library with `make cluster-daemon`; stored data needs no migration or reindex.

**CT1 B manifest sequence binding.** The canonical 2624-byte B record requires a nonzero `tombstone_row_seq` for the native matching-key target tombstone `change_seq` at `tombstone_position`; TARGET QUOTE-V2 compares it with the locked `qihse_kv_ct_target_quote_snapshot_v1` result before signing the canonical-manifest hash. SOURCE QUOTE-V2 signs this field only as a remote commitment, not a source measurement. Neither the B checksum nor either quote makes the manifest an issuer authorization, and role quoting does not establish stale-version ordering. Old B records missing the field fail closed; see the upgrade note in `docs/ct1-rust-recovery-boundary.md`.

**CT2 seal receipt authority.** `REPL.CT2 RECEIPT` is the QKP-pinned evidence a CT2 source uses to authorize COMMIT and ACTIVATE, including after a lost SEAL reply. For a non-lane transfer the target returns a receipt only when its staging manifest for that transfer is SEALED or FINALIZED for the authenticated source, and the KV target-seal proof (range import plus the target's own CT1 successor ACK) also holds. A KV proof alone, for example once the successor ACK lands after a refused SEAL, is a generic denial; the source stays fenced and resumes with the same transfer ID. `REPL.CT1 SOURCE FRAME-V1` is denied when the server has no configured CT generation.

**Pending decisions and journal.** COMMITTING means COMMIT is irreversible but
participant acknowledgements remain: retry `qihse_txn_commit_prepared`, never
switch to ABORT. ABORTING retries `qihse_txn_abort_prepared`. A failed callback can
mean its effect happened but acknowledgement was lost; participants must durably
deduplicate by transaction ID. The opt-in journal has portable **36-byte** `QT2P`
v1 records (32 encoded bytes plus CRC32), not dumped C structs or a full
one-phase/MVCC registry. Manager APIs refuse inherited handles after fork; use
exec/exit and arrange proper journal-descriptor handoff rather than reusing them.

**Shared capture and restore.** Retain the same live handles and authenticated
bootstrap Operator (user 0, tenant 0). Capture all starting checkpoints before
any export and compare all ending checkpoints after all exports. Mutations,
pending decisions, unhealthy sources or principal-generation changes reject the
attempt. KV TTL visibility is defined at its native snapshot capture point in
that interval. SQL/blob engine IDs must match coordinator registrations.
HMAC-SHA-384 with exactly 48 caller-managed secret key bytes authenticates the
manifest checkpoints, canonical names, sizes and SHA-384 hashes; it does **not
encrypt** payloads. Private sibling staging uses no-replace atomic publication.
Shared results are `ERROR=0`, `OK=1`, `PUBLISHED_UNSYNCED=2`; the latter means a
visible destination with uncertain parent durability, not permission to delete
or blindly retry. Blob archive restore has a different enum (`ERROR=-1`, `OK=0`,
`PUBLISHED_UNSYNCED=1`); neither enum is a generic boolean.

Verify/unpack authenticates package content, not engine recovery or deployment
readiness. Unpack creates a fresh payload directory. Restore through native
authenticated APIs in a fresh process, preserve SQL sidecars and blob receipts,
register manifest engine IDs, and raise the coordinator allocator to **at least
the captured `next_txn_id` and above every SQL/blob receipt before recovery**.
Journal length alone loses unused/unjournaled IDs. Complete common-decision
replay before application exposure. The package does not separately collect
principal/ACL authority, external private keys or service configuration. It is
local and CT-disabled, not a CT-resume image, transparent SDK/protocol transaction,
full W11 acceptance or production restore-readiness claim. See
[shared backup contract](contracts/shared-backup-v1.md),
[bounded evidence and open gates](plans/w11_shared_snapshot.md), and
[native order-recovery fixture](contracts/w11-order-recovery-fixture.md).

## Conventions

**Installed headers.** `make install-headers PREFIX=... DESTDIR=...` installs
public roots under `include/qihse/`, including `qihse_ct_group_config.h` required
by the RESP interfaces. Transitive `memory/`, `orchestration/` and `core/`
headers remain relative to the SDK's `include/` root so existing relative
includes resolve. Add that root to the compiler include path; for example,
use `<qihse/qihse_resp_engine.h>` and
`<orchestration/include/qihse_hetero.h>`. The staged-install test compiles each
public header independently and links C and C++ consumers outside the checkout.

- **Security context.** Federation entry points take `void* store_void` (a
  `qihse_kv_store_t*`) and `void* user_void` (a `qihse_user_t*`). The `void*`
  typing is deliberate: `include/qihse_federation.h` does not include the KV or
  auth headers. `user_void` is an authenticated principal, and passing `NULL` is
  rejected by every entry point that documents an explicit user, per
  `AGENTS.md` invariant 1. Do not cast a context-free call into one of these.
- **`NULL` is never an authorization bypass.** Verified in the implementations:
  `qihse_infra_scope_check(NULL, ...)` returns `false`
  (`src/federation/qihse_federation.c`), `qihse_auth_can_access_object(NULL, ...)`
  returns `false`, and `qihse_auth_can_access(NULL, classified, ...)` returns
  `false` while `(NULL, 0, 0)` deliberately allows unclassified data
  (`core/qihse_auth.c`). The context-free KV forms are restricted to
  unclassified data rather than unrestricted.
- **Failure values.** Functions returning `bool` return `false`; functions
  returning a pointer return `NULL`; functions returning a count or offset
  return `0`; functions returning an enum return the "reject"/"error" member of
  that enum. Where a failure has a more specific meaning (for example
  `qihse_federation_watch_next()` returning `false` at end-of-journal rather
  than on error), the specific meaning is stated in the table.
- **Required arguments.** Unless stated otherwise, every function in this
  reference rejects a `NULL` required argument by returning its failure value.
- **Ownership.** Functions that return `char*` transfer ownership of a
  heap allocation to the caller (`free()` it). Functions returning opaque
  handles are released by the matching `_destroy`/`_close`/`_free` function
  named in the same section.
- **Persistence keys.** Federation state is stored in the caller-supplied KV
  store under documented prefixes; see [§11](#11-configuration-knobs) for the
  prefix inventory. Nothing in this API opens its own database.

---

## 1. Federation core — `include/qihse_federation.h`

Source: `src/federation/qihse_federation.c`.
Tests: `tests/test_federation_f0.c` (F0), `tests/test_federation_f1.c` (F1),
`tests/test_federation_f2.c` (F2), `tests/test_federation_f3.c` (F3),
`tests/test_federation_f4.c` (F4), `tests/test_federation_f5.c` (F5),
`tests/test_federation_f8.c` (deterministic scenarios),
`tests/test_federation_bus_trust.c` (bus trust), `tests/test_federation_fuzz.c`
(wire and persisted parsers).

### 1.1 F0 — identity, time, version, fencing

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_uuid_generate(qihse_uuid_t* out)` | Generate a random UUID. | `false` |
| `bool qihse_uuid_from_seed(const void* seed, size_t seed_len, qihse_uuid_t* out)` | Deterministic SHA-384-derived UUID; same seed yields the same UUID on every node. | `false` |
| `bool qihse_uuid_parse(const char* text, qihse_uuid_t* out)` | Parse `"8-4-4-4-12"` text. | `false` on malformed input |
| `bool qihse_uuid_format(const qihse_uuid_t* id, char out[37])` | Render a UUID as text. | `false` |
| `bool qihse_uuid_is_nil(const qihse_uuid_t* id)` | All-zero test. | `false` if `id` is `NULL` |
| `bool qihse_uuid_equal(const qihse_uuid_t* a, const qihse_uuid_t* b)` | Equality. | `false` if either is `NULL` |
| `void qihse_hlc_init(qihse_hlc_t* clock)` | Zero-initialise a hybrid logical clock. | n/a |
| `void qihse_hlc_tick(qihse_hlc_t* clock, qihse_hlc_t* out)` | Next local event; strictly greater than any prior tick or observed remote stamp. | n/a |
| `void qihse_hlc_observe(qihse_hlc_t* clock, const qihse_hlc_t* remote)` | Receive path: advance past a remote timestamp. | n/a |
| `int qihse_hlc_compare(const qihse_hlc_t* a, const qihse_hlc_t* b)` | Total order across nodes (`-1`, `0`, `+1`). | n/a |
| `uint64_t qihse_hlc_pack(const qihse_hlc_t* clock)` | Sortable 48-bit ms + 16-bit counter encoding. | `0` if `clock` is `NULL` |
| `void qihse_hlc_unpack(uint64_t packed, qihse_hlc_t* out)` | Inverse of `_pack`. | n/a |
| `void qihse_object_version_init(qihse_object_version_t* v, const qihse_uuid_t* object)` | Initialise a generation-tagged object version. | n/a |
| `void qihse_object_version_bump(qihse_object_version_t* v, qihse_hlc_t* clock)` | Next generation, stamped with the clock's next tick. | n/a |
| `int qihse_object_version_compare(const qihse_object_version_t* a, const qihse_object_version_t* b)` | Order by generation, HLC as tie-break. | n/a |
| `void qihse_fencing_token_init(qihse_fencing_token_t* token)` | Initialise a fencing token. | n/a |
| `bool qihse_fencing_acquire(qihse_fencing_token_t* token, uint64_t observed_epoch, const qihse_uuid_t* holder)` | Acquire exclusive state; succeeds only when `observed_epoch` is strictly older, and always advances the epoch. Fails closed. | `false` (stale observation) |
| `bool qihse_fencing_valid(const qihse_fencing_token_t* token, uint64_t observed_epoch)` | Is this token still the highest observed? | `false` |

### 1.2 F1 — consistency classes, namespaces, status

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_consistency_class_name(qihse_consistency_class_t c)` | `"LOCAL"`, `"EVENTUAL"`, … | `NULL` for an invalid class |
| `bool qihse_consistency_class_parse(const char* name, qihse_consistency_class_t* out)` | Parse a class name. | `false` on unknown |
| `bool qihse_consistency_class_is_local_safe(qihse_consistency_class_t c)` | May an isolated node keep serving this class? | `false` |
| `bool qihse_consistency_class_is_strong(qihse_consistency_class_t c)` | Does this class require peer agreement? | `false` |
| `const char* qihse_federation_state_name(qihse_federation_state_t s)` | `"CONNECTED"`, `"DEGRADED"`, … | `NULL` |
| `bool qihse_federation_state_parse(const char* name, qihse_federation_state_t* out)` | Parse a federation state. | `false` |
| `const char* qihse_local_db_state_name(qihse_local_db_state_t s)` | `"read-write"` / `"read-only"`. | `NULL` |
| `bool qihse_federation_namespace_writable(const qihse_federation_namespace_t* ns, qihse_federation_state_t state, const qihse_uuid_t* local_node)` | Decide write authorization from consistency class + state. `local_node` is currently unused (reserved); LOCAL-safe classes are always writable, strong classes are writable only in CONNECTED/DEGRADED. | `false` |
| `void qihse_federation_status_init(qihse_federation_status_t* status, const qihse_uuid_t* node_id)` | Initialise a status snapshot. | n/a |
| `void qihse_federation_status_recompute(qihse_federation_status_t* status)` | Recompute derived fields; `local_database` stays READ_WRITE for local-safe namespaces. | n/a |
| `void qihse_federation_status_format(const qihse_federation_status_t* status, char* out, size_t out_cap)` | Render single-line JSON-ish status. | n/a (void) |

Namespace registry, backed by the caller's KV store under `fedns:`:

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_namespace_register(void* store, void* user, const char* name, qihse_consistency_class_t consistency, const qihse_uuid_t* authority_node, const qihse_uuid_t* local_node)` | Register or replace a namespace; sets `local_authority` when authority is the local node or the class is LOCAL. | `false` on invalid name/class |
| `bool qihse_federation_namespace_lookup(void* store, void* user, const char* name, qihse_federation_namespace_t* out)` | Look up by name. | `false` if not registered |
| `bool qihse_federation_namespace_unregister(void* store, void* user, const char* name)` | Remove a registration. | `false` if not found |
| `void qihse_federation_namespace_foreach(void* store, void* user, qihse_federation_ns_iter_cb cb, void* user_data)` | Iterate; the callback returns `false` to stop. | n/a |

### 1.3 F2 — idempotency ledger, journal, watches

Idempotency ledger (`fedreq:`):

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_request_record(void* store, void* user, const qihse_federation_request_result_t* result)` | Record a completed request. | `false` if the `request_id` is already present — treat that as a replay and fetch the stored result |
| `bool qihse_federation_request_lookup(void* store, void* user, const qihse_uuid_t* request_id, qihse_federation_request_result_t* out)` | Fetch a recorded result. | `false` if not found |
| `bool qihse_federation_request_seen(void* store, void* user, const qihse_uuid_t* request_id)` | Cheap "already completed?" probe before executing. | `false` if not seen |

Event journal (`federation` topic, SHA-384 hash chain):

| Function | Purpose | On failure |
|---|---|---|
| `qihse_federation_journal_t* qihse_federation_journal_open(const char* log_directory, qihse_es_durability_t durability)` | Open the journal backed by `qihse_event_stream`. | `NULL` |
| `void qihse_federation_journal_destroy(qihse_federation_journal_t* journal)` | Release the journal. | n/a |
| `uint64_t qihse_federation_journal_append(qihse_federation_journal_t* journal, const qihse_federation_mutation_t* mutation, const char* event_type, const char* resource_id, const uint8_t* payload, size_t payload_len, qihse_federation_event_t* out_event)` | Append an event; ticks a zero HLC, mints a nil event id, extends the hash chain. | `0` (note: offset `0` is not a valid append result) |
| `bool qihse_federation_journal_append_idempotent(qihse_federation_journal_t* journal, const qihse_user_t* user, uint16_t classification, uint16_t sci, const qihse_federation_mutation_t* mutation, const char* event_type, const char* resource_id, const uint8_t* payload, size_t payload_len, qihse_es_batch_result_t* receipt)` | Authenticated, durable explicit-ID append to the separate `federation-idempotent` V2 scope; same-content retry returns the stored offset, which may be zero. Does not extend the legacy journal or grant read authority. | `false` (receipt unchanged) on denial, conflict, invalid input or durability `NONE` |
| `bool qihse_federation_journal_append_hax_idempotent(qihse_federation_journal_t* journal, const qihse_user_t* user, uint16_t classification, uint16_t sci, const qihse_federation_mutation_t* mutation, const char* event_type, const char* resource_id, const uint8_t* payload, size_t payload_len, qihse_es_batch_result_t* receipt)` | Same local durable receipt as explicit-ID append, but additionally requires system-domain `TELEMETRY_WRITE` and (for analysts) an operator-granted reserved object ACL; restricts type and request UUID-bound resource. The grant can be revoked without granting general Federation write. | `false`; receipt unchanged |
| `bool qihse_federation_journal_read_idempotent(qihse_federation_journal_t* journal, const qihse_user_t* user, uint16_t classification, uint16_t sci, uint64_t* cursor, qihse_es_read_record_t* records, size_t capacity, size_t max_payload_bytes, size_t* out_count)` | Authenticated `FEDERATION_READ` V2 scoped batch read; the cursor starts at zero or an exact record boundary, advances past returned records and is unchanged for an empty page. Caller frees returned records with `qihse_event_stream_batch_free`. | `false` for denied, unavailable or invalid cursor/budget; no protected payload returned |
| `uint64_t qihse_federation_journal_replay(qihse_federation_journal_t* journal, uint64_t from_cursor, qihse_federation_journal_cb cb, void* user_data)` | Replay from a cursor (`0` = beginning); callback returns `false` to stop. | `0` |
| `uint64_t qihse_federation_journal_replay_window(qihse_federation_journal_t* journal, uint64_t from_cursor, uint64_t max_events, qihse_federation_journal_cb cb, void* user_data, uint64_t* out_cursor)` | Bounded replay that reports where to resume; `out_cursor` is unchanged when nothing was delivered, which is what makes a failed round retryable. | `0` |
| `uint64_t qihse_federation_journal_length(qihse_federation_journal_t* journal)` | Offset of the next append. | `0` |

The additive RESP reader `FEDERATION EVENT.REPLAY.DURABLE <classification> <sci> <cursor> <max_records>` returns `[<next-cursor-decimal-bulk>, [<opaque-binary-envelope-bulk>...]]`. Start at cursor `0` and pass back the returned cursor for the same tenant/classification/SCI; it is a V2 byte boundary, not a legacy `EVENT.REPLAY` offset. `max_records` is 1–16, and the page holds at most 64 KiB of serialized envelope payloads (not decoded events). An empty page returns the supplied cursor and an empty inner array; an invalid boundary or a first record exceeding 64 KiB is an error, not EOF. The handler requires an authenticated system-domain principal with `FEDERATION_READ` and label clearance/SCI, and excludes the KEYSTONE index identity. Legacy replay and watches do not inherit these per-record protections; neither this reader nor the durable append is deployed or cut over to HAX by this source-only contract. See [explicit-ID append contract](architecture/federation_durable_explicit_id_append.md).

Resumable watches:

| Function | Purpose | On failure |
|---|---|---|
| `qihse_federation_watch_t* qihse_federation_watch_open(qihse_federation_journal_t* journal, const qihse_federation_watch_config_t* config)` | Open a prefix-filtered, resumable cursor. | `NULL` |
| `void qihse_federation_watch_destroy(qihse_federation_watch_t* watch)` | Release the watch. | n/a |
| `bool qihse_federation_watch_next(qihse_federation_watch_t* watch, qihse_federation_event_t* out_event, uint8_t** out_payload, size_t* out_payload_len)` | Deliver the next matching event; advances the cursor but not `last_ack`. | `false` at end-of-journal (poll or sleep); caller frees `*out_payload` |
| `bool qihse_federation_watch_ack(qihse_federation_watch_t* watch, uint64_t offset)` | Acknowledge up to `offset`. At-least-once: unacked events are re-delivered. | `false` |
| `bool qihse_federation_watch_resume(qihse_federation_watch_t* watch, uint64_t cursor)` | Resume from a saved cursor. | `false` |
| `uint64_t qihse_federation_watch_cursor(const qihse_federation_watch_t* watch)` | Current cursor, for persistence. | `0` |
| `uint64_t qihse_federation_watch_last_ack(const qihse_federation_watch_t* watch)` | Highest acknowledged offset. | `0` |
| `size_t qihse_federation_watch_backlog(const qihse_federation_watch_t* watch)` | Unacked event count. | `0` |

### 1.4 F3 — conflict objects, manifests, sync plans

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_conflict_policy_name(qihse_conflict_policy_t policy)` | `"LWW_HLC"`, `"MERGE_SET"`, … | `NULL` |
| `bool qihse_conflict_policy_parse(const char* name, qihse_conflict_policy_t* out)` | Parse a policy. | `false` |
| `bool qihse_federation_conflict_record(void* store, void* user, const qihse_federation_conflict_t* conflict)` | Record an explicit conflict object (`fedconf:`). | `false` if the id already exists |
| `bool qihse_federation_conflict_lookup(void* store, void* user, const qihse_uuid_t* conflict_id, qihse_federation_conflict_t* out)` | Look up by id. | `false` |
| `bool qihse_federation_conflict_resolve(void* store, void* user, const qihse_uuid_t* conflict_id, const qihse_uuid_t* resolver)` | Mark resolved. | `false` |
| `void qihse_federation_conflict_foreach(void* store, void* user, qihse_federation_conflict_cb cb, void* user_data)` | Iterate unresolved conflicts. | n/a |
| `bool qihse_federation_manifest_build(void* store, void* user, const char* namespace_name, qihse_federation_manifest_t* out)` | Build a namespace manifest of SHA-384 range digests over sorted `(id, generation, hlc)` tuples; up to `QIHSE_FEDERATION_MANIFEST_MAX_RANGES` (64) ranges. | `false` |
| `size_t qihse_federation_manifest_compare(const qihse_federation_manifest_t* local, const qihse_federation_manifest_t* remote, qihse_federation_manifest_entry_t* out_divergent, size_t out_cap)` | Count divergent ranges and write up to `out_cap` of them; deterministic for the same inputs. | `0` when nothing diverges |
| `size_t qihse_federation_sync_plan(const qihse_federation_manifest_t* local, const qihse_federation_manifest_t* remote, qihse_federation_sync_range_t* out_ranges, size_t out_cap)` | Classify each range as `QIHSE_SYNC_NONE`/`FETCH`/`SEND`/`CONFLICT`. | `0` when no action is needed |

### 1.5 F4 — CAS, epochs, leases, replication groups

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_object_cas(void* store, void* user, const char* namespace_name, const char* resource_id, uint64_t expected_generation, const char* new_value, qihse_federation_cas_result_t* result)` | Atomic compare-and-swap on `fedobj:<ns>:<id>` (value format `"<generation>\t<value>"`), serialised by the module's CAS lock. | `false`; `result->swapped` is `false` and `old_generation` reports the observed generation, so a failed CAS is not an error |
| `bool qihse_federation_object_get(void* store, void* user, const char* namespace_name, const char* resource_id, uint64_t* out_generation, char* out_value, size_t out_value_cap)` | Read a generation-tagged object. | `false` if not found |
| `uint64_t qihse_federation_epoch_next(void* store, void* user, const qihse_uuid_t* node_id)` | Advance and return the persistent per-node fencing counter (`fedepoch:<node>`); never goes backwards. | `0` on invalid arguments or storage failure |
| `uint64_t qihse_federation_epoch_current(void* store, void* user, const qihse_uuid_t* node_id)` | Read the counter without advancing. | `0` if absent |
| `const char* qihse_lease_state_name(qihse_lease_state_t state)` | `"free"`, `"granted"`, `"expired"`, `"released"`. | `NULL` |
| `bool qihse_federation_lease_acquire(void* store, void* user, const qihse_federation_lease_t* request, qihse_federation_lease_t* out)` | Acquire a lease; a live lease blocks unless the caller's `fencing_epoch` is strictly greater. Idempotent on `request_id`. | `false` (held, stale epoch, or bad request) |
| `bool qihse_federation_lease_renew(void* store, void* user, const qihse_uuid_t* lease_id, uint64_t new_expires_hlc_physical, qihse_federation_lease_t* out)` | Renew; the caller must hold the current lease. | `false` when the lease is not GRANTED |
| `bool qihse_federation_lease_release(void* store, void* user, const qihse_uuid_t* lease_id)` | Release; idempotent — releasing an already-released lease succeeds. | `false` |
| `bool qihse_federation_lease_read(void* store, void* user, const qihse_uuid_t* lease_id, qihse_federation_lease_t* out)` | Read by id. | `false` |
| `bool qihse_federation_group_create(void* store, void* user, const qihse_federation_group_t* group)` | Create a scoped replication group (`fedgrp:`), up to 32 members. | `false` if it already exists |
| `bool qihse_federation_group_lookup(void* store, void* user, const char* group_id, qihse_federation_group_t* out)` | Look up a group. | `false` |
| `bool qihse_federation_group_add_member(void* store, void* user, const char* group_id, const qihse_federation_group_member_t* member)` | Add or update a voter/witness. | `false` |
| `bool qihse_federation_group_remove_member(void* store, void* user, const char* group_id, const qihse_uuid_t* member_id)` | Remove a member. | `false` |
| `uint64_t qihse_federation_group_advance_term(void* store, void* user, const char* group_id)` | Advance and return the group term. | `0` if the group is unknown |
| `void qihse_federation_group_foreach(void* store, void* user, qihse_federation_group_cb cb, void* user_data)` | List groups. | n/a |

The lease high-water mark persists under `fedleaseres:<namespace>:<resource>`
after release, so an equal-or-lower epoch can never re-acquire. Request-id
indexing uses `fedleasereq:`.

**No consensus algorithm is implemented here.** Groups, terms and voters are
data structures; there is no leader election, log matching or commit rule, and
the header says so explicitly.

### 1.6 F5 — trust plane

Scopes and service identities:

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_infra_scope_name(qihse_infra_scope_t scope)` | Scope bit name. | `NULL` |
| `bool qihse_infra_scope_parse(const char* name, qihse_infra_scope_t* out)` | Parse a scope name. | `false` |
| `const char* qihse_service_identity_name(qihse_service_identity_t kind)` | Service identity name. | `NULL` |
| `bool qihse_service_identity_parse(const char* name, qihse_service_identity_t* out)` | Parse a service identity. | `false` |
| `qihse_infra_scope_t qihse_service_identity_default_scopes(qihse_service_identity_t kind)` | Default scopes at enrollment; `KEYSTONE_INDEXER` receives read/index scopes only. | `QIHSE_SCOPE_NONE` |
| `bool qihse_infra_scope_check(void* user, qihse_infra_scope_t required)` | Does the authenticated principal hold the scope? The operator principal implicitly holds every scope. | `false` — including when `user` is `NULL` |
| `const char* qihse_trust_state_name(qihse_trust_state_t state)` | `"UNKNOWN"`, `"PENDING"`, `"APPROVED"`, `"REVOKED"`. | `NULL` |
| `bool qihse_trust_state_parse(const char* name, qihse_trust_state_t* out)` | Parse a trust state. | `false` |

Signature algorithm agility:

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_sig_alg_name(qihse_sig_alg_t alg)` | `"ED25519"`, `"ML_DSA_44/65/87"`. | `NULL` |
| `bool qihse_sig_alg_parse(const char* name, qihse_sig_alg_t* out)` | Parse an algorithm name. | `false` |
| `size_t qihse_sig_alg_public_key_bytes(qihse_sig_alg_t alg)` | Public-key size for the algorithm. | `0` |
| `size_t qihse_sig_alg_signature_bytes(qihse_sig_alg_t alg)` | Signature size for the algorithm. | `0` |
| `bool qihse_sig_alg_is_post_quantum(qihse_sig_alg_t alg)` | True for ML-DSA. | `false` |

`QIHSE_SIG_ALG_DEFAULT` is `QIHSE_SIG_ML_DSA_87`. `Ed25519` is retained for
reading pre-quantum records and for bootstrap, not as a default.

Node identity and enrollment (`fednode:`):

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_node_keygen(const char* key_directory, const qihse_uuid_t* node_id, uint8_t* out_public_key, char* out_key_handle, size_t out_key_handle_cap)` | Generate a durable node keypair; the private key is written to `<key_directory>/<node_id>.key` at 0600 and never enters a QIHSE record. **This entry point is Ed25519-only** (the legacy/bootstrap path); use `_alg` for ML-DSA. | `false` if `key_directory` does not exist |
| `bool qihse_federation_node_keygen_alg(const char* key_directory, qihse_sig_alg_t alg, qihse_federation_node_identity_t* out)` | Algorithm-agile keygen; fills `sig_alg`, `public_key`, `public_key_len`, `key_handle`, `fingerprint`. Caller sets `node_id` and `hostname` first. | `false` |
| `bool qihse_federation_node_fingerprint(const uint8_t* public_key, size_t public_key_len, uint8_t* out_fingerprint)` | SHA-384 fingerprint (48 bytes) of a raw public key. | `false` |
| `void* qihse_federation_node_key_load(const char* key_handle)` | Load a private key; returns an opaque `EVP_PKEY*`. | `NULL` |
| `void qihse_federation_node_key_free(void* pkey)` | Release a loaded key. | n/a |
| `bool qihse_federation_node_enroll_request(void* store, void* user, const qihse_federation_node_identity_t* identity)` | Record a PENDING identity; scopes come from the service identity kind, so a requester cannot self-grant. | `false` |
| `bool qihse_federation_node_enroll_approve(void* store, void* user, const qihse_uuid_t* node_id, uint64_t enrollment_epoch)` | Promote PENDING to APPROVED with an enrollment epoch. | `false` |
| `bool qihse_federation_node_revoke(void* store, void* user, const qihse_uuid_t* node_id)` | Mark REVOKED and clear scopes; permanent. | `false` |
| `bool qihse_federation_node_lookup(void* store, void* user, const qihse_uuid_t* node_id, qihse_federation_node_identity_t* out)` | Look up a node record. | `false` |
| `void qihse_federation_node_foreach(void* store, void* user, qihse_federation_node_cb cb, void* user_data)` | List node records. | n/a |

Signed gossip:

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_gossip_result_name(qihse_gossip_result_t result)` | Name of an accept/reject result. | `NULL` |
| `bool qihse_federation_gossip_serialize(const qihse_federation_gossip_t* gossip, uint8_t* out, size_t out_cap, size_t* out_len)` | Serialise the signed region (every field except the signature), little-endian and length-prefixed. | `false` |
| `bool qihse_federation_gossip_deserialize(const uint8_t* in, size_t in_len, qihse_federation_gossip_t* out)` | Parse a statement; validates magic, version, algorithm and length fields before returning. | `false` — a malformed frame never reaches the verifier |
| `size_t qihse_federation_gossip_wire_size(qihse_sig_alg_t alg)` | Total wire size for an algorithm at the default statement version. | `0` |
| `size_t qihse_federation_gossip_wire_size_v(uint16_t version, qihse_sig_alg_t alg)` | Total wire size for an explicit version, so a sender can size an older frame as well as the current one. A producer that writes a non-default version must use this form or its size check will not match its frame. | `0` for an unknown version |
| `bool qihse_federation_gossip_sign(void* pkey, qihse_federation_gossip_t* gossip)` | Sign in place with an `EVP_PKEY*` from `_node_key_load`. | `false` |
| `bool qihse_federation_gossip_verify(const uint8_t* public_key, size_t public_key_len, const qihse_federation_gossip_t* gossip)` | Verify against a raw public key using the algorithm named inside the statement. | `false` |
| `bool qihse_federation_heartbeat_serialize(const qihse_federation_heartbeat_t* hb, uint8_t* out, size_t out_cap, size_t* out_len)` | Serialise the cheap 80-byte heartbeat. | `false` |
| `bool qihse_federation_heartbeat_deserialize(const uint8_t* in, size_t in_len, qihse_federation_heartbeat_t* out)` | Parse a heartbeat. | `false` |
| `qihse_gossip_result_t qihse_federation_heartbeat_accept(void* store, void* user, const qihse_federation_heartbeat_t* hb)` | Accept liveness only: requires a recorded signed statement for the same `(sender, boot)`, a matching session id, and an advancing sequence. | a `QIHSE_GOSSIP_REJECT_*` value |
| `bool qihse_federation_membership_from_statement(const qihse_federation_gossip_t* stmt, qihse_federation_membership_t* out)` | The **only** conversion into a membership record; there is deliberately no conversion from a liveness observation. | `false` |
| `bool qihse_federation_gossip_statement_read(void* store, void* user, const qihse_uuid_t* sender_node, const qihse_uuid_t* boot_id, qihse_federation_gossip_t* out)` | Read the recorded statement for a `(sender, boot)`. | `false` if the node has not signed |
| `qihse_gossip_result_t qihse_federation_gossip_accept(void* store, void* user, const qihse_federation_gossip_t* gossip)` | Accept an authority-bearing frame: magic/version, sender trust state, signature against the enrolled key, replay window. | `QIHSE_GOSSIP_REJECT_MALFORMED`/`_VERSION`/`_UNKNOWN_SENDER`/`_UNTRUSTED_SENDER`/`_BAD_SIGNATURE`/`_REPLAY` |
| `bool qihse_federation_replay_state_read(void* store, void* user, const qihse_uuid_t* sender_node, const qihse_uuid_t* boot_id, qihse_federation_replay_state_t* out)` | Read the persistent replay window (`fedreplay:<node>:<boot>`). | `false` |

Algorithm-agile detached signatures (federation upgrade plan §17). The
membership statement above is one consumer of a signature; a durable record that
must be attributable — a brain decision, a supply-chain attestation — is
another. These primitives keep the algorithm knowledge in the module that owns
the algorithm table, so a consumer never hard-codes a key type name:

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_pkey_sig_alg(void* pkey, qihse_sig_alg_t* out)` | Algorithm of a loaded key handle (an `EVP_PKEY*` from `qihse_federation_node_key_load()`). | `false` for a key type the federation does not support |
| `bool qihse_federation_sign(void* pkey, const uint8_t* data, size_t data_len, uint8_t* out_sig, size_t* in_out_len)` | Sign `data` with a loaded key. `*in_out_len` is the capacity of `out_sig` on entry and receives the bytes written; the capacity must be at least the algorithm's signature size. The caller is responsible for putting the algorithm inside the signed bytes, so an algorithm-downgrade edit invalidates the signature rather than reinterpreting it. | `false` |
| `bool qihse_federation_verify(qihse_sig_alg_t alg, const uint8_t* public_key, size_t public_key_len, const uint8_t* data, size_t data_len, const uint8_t* signature, size_t signature_len)` | Verify a detached signature. The declared key and signature lengths are validated against the algorithm's fixed sizes before any crypto runs, so a truncated or padded signature never reaches the verifier. | `false` |

These three are used in production paths (`src/federation/qihse_federation.c`,
`src/spinnaker/qihse_cluster_brain.c`) and are exercised indirectly — including
an algorithm-downgrade refusal — by `tests/test_brain_fed_journal.c`, which
verifies signed decision envelopes through `qihse_cluster_brain_decision_verify()`.
No test calls them directly, so their own status is
`partial — status unverified` at the entry-point level.

### 1.7 W2.4 — durable node capability records (`federation/node/<uuid>`)

Source: `src/federation/qihse_federation.c`.
Tests: `tests/test_node_cap_records.c` (durability across a restart, both
producer paths, trust and admissibility, malformed-record refusal), and the
`gold-fabric-durable-caps` workload in `tests/gold/pack.v1.gold` for the
topology-node-to-UUID chain that makes the record reachable at all.

The stored values are always a **claim**, never an attested fact: a signature
proves which node made the claim, not that the hardware exists. A self-report
carries `QIHSE_CAP_FLAG_ATTESTED` clear and nothing in the library sets that
flag. The trust state in the record is a snapshot taken at admission, for
attribution and audit — it is not authorization, which is why the admissible
accessor re-reads the identity record.

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_capability_source_name(qihse_capability_source_t source)` | `"none"`, `"local-probe"`, `"signed-statement"`, `"operator"`, and `"unknown"` for a value outside the enum. | never `NULL` |
| `bool qihse_federation_node_capability_record_local(void* store_void, void* user_void, const qihse_uuid_t* node_id, const qihse_federation_capability_values_t* values)` | Record the local node's own hardware probe. The trust snapshot is read from the node's identity record when one exists (UNKNOWN otherwise), never supplied by the caller, and the source is always `LOCAL_PROBE`. An out-of-range ISA tier is refused. | `false` |
| `bool qihse_federation_node_capability_lookup(void* store_void, void* user_void, const qihse_uuid_t* node_id, qihse_federation_node_capability_t* out)` | Read the durable record. The body's node id must agree with the key, every field is range-checked and an unknown record version is refused. This does **not** check trust: it returns what is stored, for audit and provenance. | `false` |
| `bool qihse_federation_node_capability_lookup_admissible(void* store_void, void* user_void, const qihse_uuid_t* node_id, qihse_federation_node_capability_t* out)` | Read a capability record **and** require that the node is APPROVED right now. The identity record is re-read, so a revocation invalidates capability data admitted earlier. This is the accessor a placement decision must use. | `false` |

---

## 2. Schema, snapshots, backup, rejoin state, metrics — `include/qihse_operations.h` and `include/qihse_backup.h`

Source: `src/federation/qihse_operations.c` (§2.1, §2.2, §2.4, §2.5) and
`src/federation/qihse_backup.c` (§2.3).
Tests: `tests/test_federation_f8_ops.c`, `tests/test_federation_f8.c`,
`tests/test_federation_backup.c`.

### 2.1 Schema evolution

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_schema_result_name(qihse_schema_result_t r)` | Result name. | `NULL` |
| `qihse_schema_result_t qihse_schema_check(const qihse_schema_header_t* header, const qihse_schema_reader_t* reader)` | Decide whether this reader may interpret the object. Fails closed on an unknown required feature or a too-old reader. | `QIHSE_SCHEMA_ERR_MALFORMED`, `_READER_TOO_OLD` or `_UNKNOWN_REQUIRED_FEATURE` |
| `void qihse_schema_header_init(qihse_schema_header_t* header, uint32_t schema_id, uint32_t version)` | Initialise a schema header. | n/a |
| `bool qihse_schema_migration_register(void* store, void* user, const qihse_schema_migration_t* migration)` | Register a forward-only migration (`schema/migration:`). | `false` |
| `bool qihse_schema_migration_lookup(void* store, void* user, uint32_t schema_id, uint32_t from_version, qihse_schema_migration_t* out)` | Look up a migration. | `false` |
| `bool qihse_schema_progress_set(void* store, void* user, uint32_t schema_id, uint32_t version, uint64_t completed_units, uint64_t total_units)` | Record resumable progress (`schema/progress:`). | `false` |
| `bool qihse_schema_progress_get(void* store, void* user, uint32_t schema_id, uint32_t version, uint64_t* out_completed, uint64_t* out_total)` | Read progress. | `false` |
| `bool qihse_schema_progress_complete(void* store, void* user, uint32_t schema_id, uint32_t version)` | True when the migration reached its total. | `false` |

### 2.2 Snapshot manifests

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_snapshot_kind_name(qihse_snapshot_kind_t kind)` | `"LOCAL"` / `"COORDINATED"`. | `NULL` |
| `bool qihse_snapshot_kind_parse(const char* name, qihse_snapshot_kind_t* out)` | Parse a snapshot kind. | `false` |
| `bool qihse_snapshot_record(void* store, void* user, qihse_snapshot_manifest_t* manifest)` | Persist a manifest (`snapshot/manifest:`); the checksum is computed by this call, so a caller cannot record a manifest whose digest disagrees with its contents. | `false` (including `group_count > QIHSE_SNAPSHOT_MAX_GROUPS`) |
| `bool qihse_snapshot_lookup(void* store, void* user, const qihse_uuid_t* snapshot_id, qihse_snapshot_manifest_t* out)` | Fetch a manifest. | `false` |
| `bool qihse_snapshot_verify(void* store, void* user, const qihse_uuid_t* snapshot_id)` | Re-verify a stored manifest against its checksum. | `false` if altered or truncated |

A manifest carries the schema header, max generation, WAL continuation offset,
group list, object count, and an `encryption_key_id` (a key id, never key
material). The writer that produces the data a manifest refers to is
`include/qihse_backup.h` — see [§2.3](#23-snapshot-backup--includeqihse_backuph).

### 2.3 Snapshot backup — `include/qihse_backup.h`

Source: `src/federation/qihse_backup.c` (federation signed writer/reader),
`src/tractable/qihse_backup.c` (whole-store and incremental export).
Tests: `tests/test_backup_auth.c` (`make test-backup-auth`) for the signed
container and its refusal paths, `tests/test_federation_backup.c`
(`make test-federation-backup`) for the manifest-bound surface and the
whole-store argument gates, `tests/test_incremental_export.c`
(`make test-incremental-export`) for the delta container. All three are part of
the default `make test` list.

These surfaces back up and restore **KV data**, not the principal database,
ACL policy, external identity/key material, service units, filesystem ownership
or a complete cluster deployment. Stored references to those resources do not
provision them on restore.

The federation backup surface takes a mandatory security context and propagates
it to the KV layer on both export and import, so a principal that may not read a
record may neither back it up nor restore it. Validation and authorization
refusals occur before dataset publication; do not interpret every I/O or
post-publication error as proof that the old durable state is unchanged.

The container is the signed v3 form: `[ header 464 ][ signature ][ data ][ WAL ]`.
The ML-DSA signature covers the whole fixed header, which carries the manifest
checksum, the data section's SHA-384, and the WAL section's SHA-384, length and
LSN range, plus the signer's node id, public-key fingerprint and algorithm id
inside the signed region — so one detached signature authenticates the manifest
binding, both payload digests and the signer identity at once, and an
algorithm-downgrade or signer-substitution edit invalidates the signature
instead of reinterpreting it. The signer is the node whose UUID the caller
passes; it is resolved through the store's enrolled identity records
(`fednode:<uuid>`), must be APPROVED right now, and its private key is loaded
from the record's key handle — a filesystem reference, never a QIHSE record.
An absent, unenrolled, unapproved or keyless identity fails the
write with `QIHSE_BACKUP_ERR_SIGNER` — there is no unsigned fallback. Version
1 (unsigned) and version 2 (signed, WAL-less) containers are retired: every
entry point refuses them with `QIHSE_BACKUP_ERR_VERSION` rather than
downgrading them, and no writer or reader for them remains in the tree. The
WAL section's records carry classification and SCI. Structure and clearance
are checked for the entire segment before snapshot publication, so a WAL
record above the restoring principal's clearance refuses the whole restore
with nothing applied. This preflight is not a transaction covering subsequent
snapshot publication plus WAL replay: an I/O failure during replay can follow
snapshot replacement and some applied records.

| Function | Purpose | On failure |
|---|---|---|
| `qihse_backup_result_t qihse_backup_write_signed(void* store, void* user, const qihse_snapshot_manifest_t* manifest, const qihse_uuid_t* signer_node, const char* path, qihse_backup_descriptor_t* out)` | Write the data `manifest` refers to as a signed container (no WAL section; the descriptor's WAL fields come back zeroed). The manifest must already be recorded and verify, the caller's authorized view must cover its declared object count, and the signer must be an enrolled, APPROVED, key-holding node identity. | `QIHSE_BACKUP_ERR_ARGUMENT` (including a `NULL` context), `_ERR_DENIED`, `_ERR_MANIFEST`, `_ERR_COVERAGE`, `_ERR_KEY_MATERIAL`, `_ERR_SIGNER`, `_ERR_IO`. `out` is zeroed on entry, so a failed call never returns a partial descriptor |
| `qihse_backup_result_t qihse_backup_write_signed_wal(void* store, void* user, const qihse_snapshot_manifest_t* manifest, const qihse_uuid_t* signer_node, const char* path, const uint8_t* wal_segment, size_t wal_len, qihse_backup_descriptor_t* out)` | Same writer plus a bounded post-snapshot WAL segment captured at the manifest's continuation offset; the whole segment is validated (per-record CRC32, bounded NUL-free keys/values, strictly increasing LSNs) before anything is written, and its SHA-384, length and LSN range go into the signed header. | the same enum, plus `_ERR_TRUNCATED` for a segment that fails validation and `_ERR_WAL_POINT` for one that does not start exactly at the continuation offset |
| `qihse_backup_result_t qihse_backup_restore_signed(void* store, void* user, const qihse_snapshot_manifest_t* manifest, const char* path, bool operator_override, qihse_backup_descriptor_t* out)` | Restore after verifying the manifest, the container version and structure, the signature against the recorded signer's currently enrolled key, both payload digests, the snapshot/WAL binding, and a clearance pre-flight over every WAL record — all before the dataset is replaced. The override skips ONLY the signature/signer gate, only for a principal holding `QIHSE_SCOPE_SECURITY_ADMIN`; every other gate stays in force. | the same enum, plus `_ERR_TRUNCATED`, `_ERR_CHECKSUM`, `_ERR_SIGNATURE`, `_ERR_VERSION`, `_ERR_SNAPSHOT_MISMATCH`, `_ERR_WAL_POINT` |
| `qihse_backup_result_t qihse_backup_verify(void* store, void* user, const char* path, qihse_backup_descriptor_t* out)` | Verify-only entry point: structure, version, both digests, WAL-section coherence and the signature with signer admissibility re-checked — without materializing the payload or applying the WAL section. `out` is optional and carries the container's claims (signer identity, WAL LSN range) on success. | the same enum |
| `const char* qihse_backup_result_name(qihse_backup_result_t r)` | Result name. | `NULL` |

`qihse_backup_descriptor_t` reports what a written container holds: snapshot id,
WAL continuation offset, max generation, object count, data bytes, the data
SHA-384, the manifest body digest it was bound to, the encryption key id, and
the schema header. The earlier "known boundary" recorded here — that the
container was integrity-checked but not authenticated — is closed by the signed
v3 form above; the residual boundary that remains is the deliberate operator
override parameter, which skips only the signature gate and nothing else.

Whole-store and incremental export, `src/tractable/qihse_backup.c` —
**implemented**:

| Function | Purpose | On failure |
|---|---|---|
| `int qihse_backup_full_user(qihse_kv_store_t* kv, qihse_user_t* user, const char* output_path, qihse_backup_info_t* info)` | Whole-store export through the KV layer's authorization-aware `qihse_kv_save_user()`; refuses the whole export when any live record is outside the caller's clearance/SCI, and renames into place only once every byte is down. | `-1` argument, `-2` denied |
| `int qihse_backup_incremental_user(qihse_kv_store_t* kv, qihse_user_t* user, const char* output_path, uint64_t since_lsn, qihse_backup_info_t* info)` | Real delta export (`BACKUP_INCREMENTAL` container): only records whose change sequence is strictly greater than the cursor, tombstones included, clearance/SCI-filtered at the KV layer, carrying the no-leak resume point. It formerly returned `UNSUPPORTED`; it no longer does. | `-1` argument, `-2` denied |
| `int qihse_restore_user(qihse_kv_store_t* kv, qihse_user_t* user, const char* backup_path)` | Restore from a whole-store container; deliberately refuses a `BACKUP_INCREMENTAL` container (a delta is not a whole-store image). | `-1` argument, `-2` denied, `UNSUPPORTED` for a delta container |
| `int qihse_backup_list_user(qihse_user_t* user, const char* dir, qihse_backup_info_t** out_backups, size_t* out_count)` | List containers in a directory. | `-1` |
| `int qihse_backup_verify_user(qihse_user_t* user, const char* backup_path)` | Verify a container's checksum. | `-1` argument, `-2` denied |
| `void qihse_backup_info_free(qihse_backup_info_t* info)` | Release a listing entry. | n/a |

**Bounded durable whole-store restore:** `qihse_restore_user()` delegates to
`qihse_kv_load_user()`. Success (`0`) means the replacement KV image has been
durably published and survives closing the store and reopening it in a fresh
process, not merely that an in-memory trie was replaced. Validation,
authorization and staging failures before intent publication leave the old
durable dataset intact. The implementation stages an image and publishes a
recovery intent before replacing SST/WAL state; the files retain the shared
`replica-install.image` / `replica-install.meta` names even for a full restore.
New `QRIL2` (restore) and `QRIM2` (replica) intents retain the classification/SCI
bound of the replaced live data and every encoded incoming record. Previously
authorized deletions and expiry are not live target rows, so their historical
labels do not block a restore within the caller's current view. Recovery must
satisfy the bound even when the incoming image is empty or public. Legacy
version-1 intents remain readable, but require full-clearance/full-SCI recovery because they did
not retain the replaced data's bound. Do not downgrade a directory with an
unfinished intent. A separate durable high-water preserves the target's sequence
floor, including empty/older images, without changing upstream replica cursors.
The installed image is an SST with an indexed, empty writable memtable; later
mutations must not leave restored rows as RAM-only shadows during compaction.

`qihse_kv_change_seq_user()` distinguishes an authorized retained tombstone from
an absent key even when its legacy sequence is zero. Successful sequence zero
means **legacy unversioned**, not an ordered mutation or cursor. Receipt and
ordering consumers must reject zero. Missing, expired or authorization-denied
records return false with supplied outputs cleared; existing public/anonymous
read policy is unchanged. `make test-kv-legacy-record-state` covers legacy field
formats, protected metadata denial and refusal to issue zero-sequence receipts.

A publication or directory-fence I/O error is **not a rollback guarantee**:
the intent may already be visible, or the new durable image may already be
installed. The error does not identify which boundary was crossed. The handle
is fenced after an ambiguous publication failure; do not continue using it or
retry writes. Preserve the complete directory and recovery files, destroy the
handle, and reopen with `qihse_kv_store_create_user(active_principal)` so recovery
can revalidate the image and retained authorization bound under that principal's
clearance/SCI. Authenticated open rejects NULL/inactive users and validates
ordinary SST/WAL reads too; denial does not truncate protected WAL records.
Context-free
`qihse_kv_store_create()` refuses a pending intent rather than replaying it
without authorization. A failed recovery is an error, not an empty store;
retain the artifacts for diagnosis and do not remove the intent to force an
open. After successful recovery, verify the resulting image offline before
resuming service. Re-baseline incremental consumers with a full export after
restore: record change sequences are retained, not re-stamped, so an older
restored image need not be newer than a consumer's cursor. The signed federation
surface's additional WAL replay remains subject to the separate boundary above.

The offline `qihse-backup` CLI initializes a local Operator verifier using the
supplied credential. That authentication does not prove authorization against
the source daemon's principal database. `qihse_backup_verify_user()` verifies
whole-store checksum and caller-bound access, not a source signature or a
successful close/reopen restore. Do not conflate it with the federation signed
verification surface. Operational validation belongs in an isolated disposable
clone, not a live daemon's data directory; see [Operations §3.7](OPERATIONS.md#37-aimem-backup-and-legacy-scope-migration).

An earlier revision of this section called the tractable surface a stub that
wrote an empty data section (`qihse_backup_full_user` carried a `TODO: iterate
KV store`). That was true then and is no longer: the writer now produces its
data section through the KV layer's authorized export, the incremental writer
produces a real delta, and the surface is exercised by
`tests/test_incremental_export.c` plus the argument-refusal cases in
`tests/test_federation_backup.c`.

### 2.4 Reconciliation sequence and rejoin state

| Function | Purpose | On failure |
|---|---|---|
| `const char* qihse_rejoin_step_name(qihse_rejoin_step_t step)` | Step name. | `NULL` |
| `bool qihse_rejoin_step_parse(const char* name, qihse_rejoin_step_t* out)` | Parse a step name. | `false` |
| `qihse_rejoin_step_t qihse_rejoin_next_step(qihse_rejoin_step_t current)` | Next step in the ordered sequence. | `QIHSE_REJOIN_ABORTED` for a terminal or illegal transition |
| `bool qihse_rejoin_may_publish_ownership(qihse_rejoin_step_t current)` | May exclusive ownership be published at this point? True only after state reconstruction and checksum verification. | `false` |
| `bool qihse_rejoin_state_put(void* store, void* user, const qihse_rejoin_state_t* state)` | Persist resumable rejoin progress (`rejoin/state:`). | `false` |
| `bool qihse_rejoin_state_get(void* store, void* user, const qihse_uuid_t* node_id, qihse_rejoin_state_t* out)` | Read rejoin progress. | `false` |

### 2.5 Observability and performance budgets

| Function | Purpose | On failure |
|---|---|---|
| `void qihse_federation_metrics_init(qihse_federation_metrics_t* m)` | Initialise the 21-series metric set. | n/a |
| `bool qihse_federation_metrics_render(const qihse_federation_metrics_t* m, const char* prefix, char* out, size_t out_cap)` | Render label-bounded Prometheus-style text; `NULL`/empty prefix uses `"qihse"`. No node or namespace labels. | `false` |
| `void qihse_perf_budget_init(qihse_perf_budget_t* b)` | Initialise the default budgets. | n/a |
| `bool qihse_perf_evaluate(const qihse_perf_budget_t* budget, const qihse_perf_measurement_t* measured, qihse_perf_verdict_t* out)` | Compare a measurement against a budget; each metric is checked only if it was measured (non-positive means "not measured"), so a partial harness cannot produce a false failure. | `false` on invalid arguments; a failed verdict is reported in `out->passed`, not by the return value |

---

## 3. Rejoin driver — `include/qihse_federation_rejoin.h`

Source: `src/federation/qihse_federation_rejoin.c`.
Test: `tests/test_federation_rejoin.c`.

The driver owns ordering and gating; it does not own the manifest wire format —
the caller supplies `qihse_rejoin_fetch_manifest_fn`.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_rejoin_driver_begin(qihse_rejoin_driver_t* driver, void* store, void* user, const qihse_uuid_t* node_id, const qihse_uuid_t* expected_peer, const char* namespace_name, qihse_fed_tls_session_t* session)` | Start a rejoin. Refuses a transport that cannot name its peer, and refuses a verified session whose identity is a different node than `expected_peer`. | `false` |
| `bool qihse_rejoin_driver_step(qihse_rejoin_driver_t* driver, void* store, void* user, qihse_fed_tls_session_t* session, qihse_repl_transport_t* transport, void* journal_void, qihse_rejoin_fetch_manifest_fn fetch_manifest, void* fetch_ctx)` | Advance one step; a failed manifest fetch aborts rather than being skipped. | `false` when the sequence has aborted |
| `bool qihse_rejoin_driver_run(...same arguments...)` | Run to completion or abort. | `true` only on COMPLETE; `false` on abort |
| `bool qihse_rejoin_driver_may_publish_ownership(const qihse_rejoin_driver_t* driver)` | May this driver publish exclusive ownership yet? True only at VERIFY_CHECKSUMS or COMPLETE with no failed step. | `false` |
| `bool qihse_rejoin_driver_persist(const qihse_rejoin_driver_t* driver, void* store, void* user)` | Persist progress as the step *completed*, so a crash resumes at `next(step)` and never skips work. | `false` |
| `void qihse_rejoin_driver_state(const qihse_rejoin_driver_t* driver, qihse_rejoin_state_t* out)` | Snapshot for observability. | n/a |

---

## 4. Replication — `include/qihse_federation_repl.h`

Source: `src/federation/qihse_federation_repl.c`.
Test: `tests/test_federation_repl.c`.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_repl_transport_open(qihse_repl_transport_t* t, const qihse_repl_transport_ops_t* ops, void* ctx, const char* peer)` | Establish a connection through a pluggable transport. | `false` |
| `void qihse_repl_transport_close(qihse_repl_transport_t* t)` | Close the connection. | n/a |
| `bool qihse_repl_loopback_pair(qihse_repl_loopback_t* a, qihse_repl_loopback_t* b)` | Create a connected in-memory pair (`QIHSE_REPL_LOOPBACK_CAP` = 256 KiB per endpoint) with no network dependency. | `false` |
| `const qihse_repl_transport_ops_t* qihse_repl_loopback_ops(void)` | Ops table for the loopback transport. | `NULL` |
| `const char* qihse_repl_phase_name(qihse_repl_phase_t phase)` | `"IDLE"`, `"SENDING"`, `"RECEIVING"`, `"VERIFYING"`, `"COMPLETE"`, `"FAILED"`, `"ABORTED"`. | `NULL` |
| `size_t qihse_repl_record_wire_size(const qihse_repl_record_t* rec)` | Wire size of one journal record. | `0` |
| `bool qihse_repl_record_encode(const qihse_repl_record_t* rec, uint8_t* out, size_t out_cap, size_t* out_len)` | Encode a record. | `false` |
| `bool qihse_repl_record_decode(const uint8_t* in, size_t in_len, qihse_repl_record_t* out)` | Decode a record; the declared payload length is validated against the encoded length, so a decoder refuses a record it could not have produced. | `false` |
| `bool qihse_repl_sync_begin(qihse_repl_sync_t* sync, const char* namespace_name, const qihse_federation_manifest_entry_t* range, bool local_is_sender)` | Begin a transfer for one divergent range; both sides construct it identically from the manifest comparison. | `false` |
| `size_t qihse_repl_sync_round(qihse_repl_sync_t* sync, qihse_repl_transport_t* transport, void* store, void* user, void* journal_void)` | Move one bounded round (`QIHSE_REPL_MAX_RECORDS_PER_ROUND` = 64). A transport error moves the phase to FAILED without advancing the cursor, so retries are safe. | `0` when the round had nothing to do |
| `bool qihse_repl_sync_finish(qihse_repl_sync_t* sync, void* store, void* user)` | Verify the received range against the expected digest and only then declare COMPLETE. | `false` and phase FAILED if verification does not hold |
| `bool qihse_repl_sync_may_publish(const qihse_repl_sync_t* sync)` | May this sync's outcome be published as authoritative? Only after verification. | `false` |
| `bool qihse_repl_transfer_permitted(uint32_t rejoin_step)` | A transfer may only run while the rejoin sequence is at or past TRANSFER_EVENTS. | `false` |

A transport that cannot report a peer fingerprint yields a connection that
**may be used for nothing that carries authority**; `qihse_repl_transport_t`
carries `peer_verified` for exactly that reason.

---

## 5. Transport and mTLS

Sources: `src/federation/qihse_federation_mtls.c`,
`src/federation/qihse_federation_transport.c`.
Tests: `tests/test_federation_mtls.c`, `tests/test_federation_transport.c`,
`tests/test_federation_crl.c` (node-side CRL), `tests/test_federation_ca.c`
(the out-of-process CA tool).

### 5.1 Federation CA — `include/qihse_federation_mtls.h`

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_federation_ca_create(const char* dir, qihse_sig_alg_t alg, qihse_federation_ca_t* out)` | Create an ML-DSA federation CA plus self-signed certificate. The private key is written to `<dir>/federation-ca.key` at 0600 and is deliberately never returned or cached. A pre-quantum CA is refused. | `false` |
| `bool qihse_federation_ca_issue_node(const char* ca_key_path, const qihse_federation_ca_t* ca, const qihse_federation_node_identity_t* node, uint64_t enrollment_epoch, char* out_cert_pem, size_t out_cap)` | Issue a node certificate binding the node's existing identity key to its UUID; carries the enrollment epoch. | `false` |
| `bool qihse_federation_cert_fingerprint(const char* cert_pem, uint8_t* out_fingerprint)` | SHA-384 fingerprint of a certificate's public key, computed identically at issuance and verification. | `false` |
| `bool qihse_federation_cert_verify(const char* cert_pem, const qihse_federation_ca_t* ca)` | Verify the certificate's own signature against the CA. | `false` |
| `const char* qihse_peer_verdict_name(qihse_peer_verdict_t v)` | Verdict name. | `NULL` |
| `qihse_peer_verdict_t qihse_federation_peer_verify(void* store, void* user, const uint8_t* cert_fingerprint, size_t fingerprint_len, qihse_uuid_t* out_node_id, qihse_runtime_trust_t* out_trust)` | The three-layer peer decision, layers 2 and 3 (fingerprint match and runtime trust). Layer 1 (key possession) has already happened in the handshake. | `QIHSE_PEER_REJECT_NO_CERT` / `_UNKNOWN_FINGERPRINT` / `_NOT_YET_APPROVED` / `_REVOKED` / `_UNTRUSTED` / `_MALFORMED` |
| `const char* qihse_federation_tls_group_list(void)` | Hybrid post-quantum key-exchange group list (X25519MLKEM768). | `NULL` |
| `const char* qihse_federation_tls_min_version(void)` | Minimum accepted TLS version. | `NULL` |
| `bool qihse_federation_crl_load(void* operator_user, const char* crl_path)` | Load (or reload) the append-only CRL file the out-of-process CA tool writes (format `QIHSE-FED-CRL-V1`). The file and the KV `fednode:` record compose: either source saying REVOKED refuses the peer at layer 2 of `qihse_federation_peer_verify()`, with the same verdict. A malformed configured record fails the whole load and leaves the check failing closed (sticky) until a valid CRL is loaded or `crl_path == NULL` explicitly clears the source. Requires an operator context holding `QIHSE_SCOPE_NODE_REVOKE`; `NULL` is refused. | `false` |
| `bool qihse_federation_crl_check(const qihse_uuid_t* node_id, const uint8_t* node_fingerprint, bool* out_revoked)` | Strict lookup against the loaded snapshot, matching by node UUID or by fingerprint. No I/O, no context — the authority gate is at load time. | `false` only when the configured CRL failed to load (fail closed); never verifies as clean |
| `void qihse_federation_crl_state(qihse_federation_crl_status_t* out)` | Snapshot state for diagnostics: entry count, whether a CRL path is configured, whether the last load failed. | n/a |

`QIHSE_FEDERATION_PEM_MAX` is 16384 bytes: an ML-DSA-87 certificate carries a
2592-byte public key and a 4627-byte signature, so a pre-quantum-sized buffer
would silently truncate.

### 5.2 TLS transport — `include/qihse_federation_transport.h`

| Function | Purpose | On failure |
|---|---|---|
| `qihse_fed_tls_server_t* qihse_federation_tls_server_create(const qihse_federation_ca_t* ca, const char* node_cert_pem, const char* node_key_path, void* store, void* user)` | Build an mTLS server context. A pre-quantum CA, or a certificate that does not verify against it, is refused so a misconfigured node fails to start. | `NULL` |
| `void qihse_federation_tls_server_destroy(qihse_fed_tls_server_t* server)` | Release the context. | n/a |
| `bool qihse_federation_tls_server_requires_client_cert(const qihse_fed_tls_server_t* s)` | True by default; exposed so the setting is visible and testable. | `false` |
| `qihse_fed_tls_session_t* qihse_federation_tls_accept_fd(qihse_fed_tls_server_t* server, int fd, qihse_peer_verdict_t* out_verdict)` | Server-side handshake on a connected fd; the three-layer decision runs inside the verify callback, so an unauthorised peer never gets a channel. | `NULL` (no certificate, or refused peer) |
| `qihse_fed_tls_session_t* qihse_federation_tls_connect_fd(qihse_fed_tls_server_t* ctx_holder, int fd, int timeout_ms, qihse_peer_verdict_t* out_verdict)` | Client-side handshake on an already-connected fd. `timeout_ms` bounds the handshake; the same asymmetry as `_connect_to` applies. | `NULL` |
| `void qihse_federation_tls_session_destroy(qihse_fed_tls_session_t* session)` | Close the session. | n/a |
| `bool qihse_federation_tls_peer_identity(const qihse_fed_tls_session_t* session, qihse_uuid_t* out_node_id, qihse_runtime_trust_t* out_trust)` | The verified peer identity. | `false` — never treat as "any peer" |
| `bool qihse_federation_tls_negotiated(const qihse_fed_tls_session_t* session, char* out_group, size_t group_cap, char* out_version, size_t version_cap)` | Negotiated group and TLS version, so a deployment can prove it is running post-quantum key exchange. | `false` |
| `qihse_fed_listener_t* qihse_federation_listener_open(qihse_fed_tls_server_t* server, const char* bind_address, uint16_t port)` | Bind and listen. `bind_address` is required and is never defaulted to a wildcard; port 0 asks the kernel for an ephemeral port. | `NULL` if the address is unusable or the bind fails |
| `void qihse_federation_listener_close(qihse_fed_listener_t* listener)` | Close the listener. | n/a |
| `uint16_t qihse_federation_listener_port(const qihse_fed_listener_t* listener)` | The port actually bound. | `0` |
| `qihse_fed_tls_session_t* qihse_federation_listener_accept(qihse_fed_listener_t* listener, int timeout_ms, qihse_peer_verdict_t* out_verdict)` | Accept one connection and complete the handshake. A timeout is not an error and leaves the listener usable. | `NULL` on timeout or refusal; `out_verdict` distinguishes the two |
| `qihse_fed_tls_session_t* qihse_federation_tls_connect_to(qihse_fed_tls_server_t* server, const char* host, uint16_t port, int timeout_ms, qihse_peer_verdict_t* out_verdict)` | Connect and handshake as a client. | `NULL`. Note the TLS 1.3 asymmetry documented in the header: a completed client handshake means "I verified the peer", **not** "the peer accepted me" |
| `bool qihse_federation_tls_session_peer_gone(qihse_fed_tls_session_t* session, int timeout_ms)` | True if the peer sent a fatal alert or closed. This is the reliable post-handshake refusal check. | `false` if the peer is still there |
| `qihse_fed_frame_result_t qihse_federation_tls_control_write(qihse_fed_tls_session_t* session, const uint8_t* frame, size_t length, int timeout_ms)` | Send one QMSC v1 frame (92-byte header, at most 16 KiB payload) on the same verified TLS session after current-trust recheck; exclusive session I/O, TLS frame deadline 1–10000 ms (synchronous trust-store checks may take longer). | `OK`, `CLOSED`, `TIMEOUT`, `INVALID`, `UNTRUSTED` or `IO_ERROR`; discard session on failure |
| `qihse_fed_frame_result_t qihse_federation_tls_control_read(qihse_fed_tls_session_t* session, uint8_t* frame, size_t capacity, size_t* out_length, int timeout_ms)` | Read one bounded QMSC v1 frame with current-trust checks before and after reading; require `capacity >= QIHSE_FED_CONTROL_MAX_FRAME`; validate sender/receiver/challenge against verified TLS identity in the Rust control layer. | Same result enum; `out_length=0` on failure |
| `qihse_repl_transport_ops_t qihse_federation_tls_transport_ops(qihse_fed_tls_session_t* session)` | Transport ops bound to a verified session; `peer_fingerprint` always succeeds by construction. | n/a |

`QIHSE_FED_TLS_HANDSHAKE_TIMEOUT_SEC` is 10.

---

## 6. Key-value store — `include/qihse_kv_store.h`

Source: `src/black_hole/qihse_kv_store.c`.
Tests: `tests/test_kv_read_integrity.c`, `tests/test_kv_security_regression.c`,
`tests/test_blob_persistence_regression.c`, `tests/test_incremental_export.c`
(change sequence and delta export, `make test-incremental-export`),
`tests/test_kv_compaction.c` (SSTable merge, degraded-index recovery, replica
compaction; `make test-kv-compaction`), and `tests/test_kv_durable_batch.c`
(WAL-preserving authenticated durable batch; `make test-kv-durable-batch`, run
serially because it uses process-global auth/storage state), and
`tests/test_python_kv_durable_batch.py` (`make test-python-kv-durable-batch`,
authenticated Python append and reopen), and
`tests/test_kv_change_meta_auth.c` (`make test-kv-change-meta-auth`,
low-clearance and SCI denial for live and tombstone metadata).

The KV store is the storage substrate the federation APIs write through. The
`_user` variants are the authorization-aware forms; the context-free forms are
intentionally restricted to unclassified data.

| Function | Purpose | On failure |
|---|---|---|
| `qihse_kv_store_t* qihse_kv_store_create(void)` | Create a store. | `NULL` |
| `void qihse_kv_store_destroy(qihse_kv_store_t* store)` | Destroy a store. | n/a |
| `bool qihse_kv_set(qihse_kv_store_t* store, const char* key, const char* value, uint16_t classification, uint16_t sci_compartment)` | Context-free write, unclassified data only. | `false` |
| `bool qihse_kv_set_user(qihse_kv_store_t* store, const char* key, const char* value, uint16_t classification, uint16_t sci_compartment, qihse_user_t* user)` | Classified/SCI-capable write with an explicit authenticated user. | `false` (denied or storage failure) |
| `bool qihse_kv_set_batch_durable_user(qihse_kv_store_t* store, const qihse_kv_batch_set_record_t* records, size_t count, qihse_user_t* user)` | WAL-preserving durable SET batch under one store write lock. Preflights every incoming and existing label, rejects duplicate keys, empty/oversized batches, bulk mode, replica read-only and recovery-pending state. Success performs one checked `fflush` and exactly one checked `fdatasync`, without memtable rotation. It is not transactional: after mutation starts, failure may leave a recoverable WAL prefix and fences all data operations on that handle until authenticated reopen. | `false`; preflight refusal leaves store state unchanged |
| `char* qihse_kv_get_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user)` | Read with authorization. Caller frees the result. | `NULL` |
| `qihse_kv_bounded_result_t qihse_kv_get_bounded_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user, size_t max_value_len, char** out_value)` | Authenticated read capped before value materialization; caller frees `*out_value` only on `QIHSE_KV_BOUNDED_OK`. `NULL` user reads public data only; denied/missing/expired share `MISS`, oversized authorized values return `OVERSIZE`, and index/I/O failures return `ERROR`. | `QIHSE_KV_BOUNDED_ERROR` |
| `char* qihse_kv_get(qihse_kv_store_t* store, const char* key)` | Inline wrapper: `qihse_kv_get_user(store, key, NULL)`. | `NULL` |
| `bool qihse_kv_del_user(...)`, `bool qihse_kv_del(...)` | Delete with/without authorization. | `false` |
| `bool qihse_kv_exists_user(...)`, `bool qihse_kv_exists(...)` | Existence with/without authorization. | `false` |
| `bool qihse_kv_change_meta_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user, qihse_kv_change_meta_t* out)` | Authorized live/tombstone change sequence, label and tombstone state for durable retry reconciliation. Requires a live principal and enforces classification/SCI before returning metadata. | `false` for missing, denied or unavailable; `out` is zeroed |
| `bool qihse_kv_expire(qihse_kv_store_t* store, const char* key, uint64_t ttl_ms, qihse_user_t* user)` | Set a TTL. | `false` |
| `int64_t qihse_kv_ttl_ms_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user)` | Remaining TTL in ms. | `-1` when the key has no expiry; `-2` when it is missing, denied, or already expired |
| `void qihse_kv_sweep_expired(qihse_kv_store_t* store)` | Evict expired keys **and** run SSTable compaction (see below). | n/a |
| `bool qihse_kv_sstable_stats(qihse_kv_store_t* store, qihse_kv_sstable_stats_t* out)` | Storage health: live SSTable count, monotonically increasing SSTable counter, index-degraded flag. | `false` |
| `bool qihse_kv_store_is_under_attack(qihse_kv_store_t* store)` | System-guard saturation probe. | `false` |
| `int qihse_kv_save_user(qihse_kv_store_t* store, const char* filepath, qihse_user_t* user)` | Authorized export. Denies the whole export if any live record is outside the caller's clearance/SCI. | non-zero |
| `int qihse_kv_load_user(qihse_kv_store_t* store, const char* filepath, qihse_user_t* user)` | Authorized import, same rule. | non-zero |
| `int qihse_kv_save(...)`, `int qihse_kv_load(...)` | Legacy forms that run as NULL/unclassified and therefore cannot export or import classified records. | non-zero |
| `void qihse_kv_bulk_load_begin(qihse_kv_store_t* store)` / `void qihse_kv_bulk_load_end(...)` | Disable WAL buffering and automatic flush during a bulk load. Authorization rules remain in force. | n/a |
| `bool qihse_kv_foreach_user(qihse_kv_store_t* store, qihse_user_t* user, qihse_kv_iter_cb cb, void* user_data)` | Authorization-aware enumeration; callback returns `false` to stop. | `false` on compaction/storage failure |
| `bool qihse_kv_foreach_key_user(qihse_kv_store_t* store, qihse_user_t* user, qihse_kv_key_iter_cb cb, void* user_data)` | Key-only authorization-aware enumeration over the in-memory memtable trie and `sst_meta` index without reading or decompressing SSTable values on disk. Used by RESP `KEYS` (`qihse_resp_keys_collect`, which has legacy prefix/value fallbacks), the new fail-closed SCAN iterator, and slot reclamation (`qihse_cluster_reclaim_step`). | `false` when `user` is `NULL`/inactive or `sst_meta` is degraded |
| `bool qihse_kv_foreach_key_expiry_user(qihse_kv_store_t* store, qihse_user_t* user, qihse_kv_key_iter_cb cb, void* user_data, uint64_t* earliest_expiry_ms)` | Same authorized key-only enumeration; returns the earliest unexpired visible key TTL (Unix milliseconds) under the KV read lock, zero if none. A changed store sequence/epoch or elapsed TTL invalidates SCAN continuation. | `false` for unavailable/denied iterator |
| `bool qihse_kv_foreach_prefix_user(qihse_kv_store_t* store, const char* prefix, qihse_user_t* user, qihse_kv_iter_cb cb, void* user_data)` | Match the key prefix **before** applying the caller's normal classification/SCI authorization and invoking the callback. Unrelated classified rows do not generate access-grant audit events or reach the callback. A `NULL` principal can receive only unclassified rows. For a nonempty prefix, the native path scans in-memory keys and SST index metadata, then reads only matching SST values by indexed file offset; it does not yet provide an ordered key-prefix seek. Python `KVStore.foreach_prefix`, `keys(prefix)`, `items(prefix)`, and `iteritems(prefix)` require this native symbol for a non-`None` prefix and do not fall back to a full authorized enumeration. | `false` on invalid arguments or compaction/storage failure |
| `void qihse_kv_foreach(qihse_kv_store_t* store, qihse_kv_iter_cb cb, void* user_data)` | Context-free enumeration. | n/a |
| `size_t qihse_kv_clear_user(...)`, `size_t qihse_kv_clear(...)` | Clear entries; returns the number removed. | `0` |
| `size_t qihse_kv_count_user(...)`, `size_t qihse_kv_count(...)` | Count entries. | `0` |
| `uint64_t qihse_kv_change_seq(qihse_kv_store_t* store)` | The store-global atomic change sequence: advanced on every authorized mutation, never on reads or unauthorized mutations. Stored as the 7th field of the KV record header; older 5/6-field records decode with the default sequence 0. | `0` |
| `int qihse_kv_export_incremental_user(qihse_kv_store_t* store, qihse_user_t* user, uint64_t since_seq, qihse_kv_delta_record_t** out_records, size_t* out_count, uint64_t* out_resume_seq)` | In-memory delta: exactly the mutations strictly greater than `since_seq`, in ascending sequence order, tombstones included, authorization-filtered at the KV layer. The resume point is the highest sequence the principal may see — never the global high-water, so hidden mutations cannot be counted from it. | non-zero |
| `int qihse_kv_save_delta_user(qihse_kv_store_t* store, const char* filepath, qihse_user_t* user, uint64_t since_seq, uint64_t* out_resume_seq)` | File form of the same delta stream; `qihse_backup_incremental_user()` ([§2.3](#23-snapshot-backup--includeqihse_backuph)) seals it into a `BACKUP_INCREMENTAL` container. | non-zero |
| `void qihse_kv_delta_records_free(qihse_kv_delta_record_t* records, size_t count)` | Release a delta record array. | n/a |
| `qihse_kv_directeye_mutate_user(...)` | Atomically persist one authenticated canonical mutation and its outbox event in QKV8; exact operation retries return the original generation/cursor. See below. | `false` |
| `qihse_kv_directeye_feed_read_user(...)` | Read a bounded tenant/clearance/SCI-filtered page for a provisioned read-only index identity. | `false` |
| `qihse_kv_directeye_feed_ack_user(...)` | Persist that index identity's monotonic ACK after the consumer has durably published. | `false` |
| `qihse_kv_directeye_feed_events_free(...)` | Free a feed page and its event JSON. | n/a |

RESP `SCAN 0 [MATCH glob] [COUNT n]` uses the authenticated session's principal through `qihse_kv_foreach_key_expiry_user` (the same key-only ACL iterator, with earliest visible TTL returned under its read lock); it returns lexically ordered pages of at most 4096 visible keys, including keys beyond the old one-page cap. A nonzero decimal cursor is a 63-bit random, one-use token bound to that connection, principal, pattern, count, and store instance/sequence/epoch. Explicit continuation `MATCH`/`COUNT` must match the cursor's original pattern/page size; duplicate options are rejected. Continue on the same connection (`SCAN <cursor>`); restart at `0` after invalidation, identity change, cursor expiry (60 seconds), any visible key's TTL expiry, or a server error. Each page scans at most one million authorized keys; exceeding this work ceiling fails explicitly rather than reporting completion. The in-process single-command executor can serve a complete first page but rejects a partial page because it cannot hold a continuation. `KEYS` remains a capped single reply, not a paginated export.

RESP `HSCAN hash 0 [COUNT n]` reads hash fields through the authenticated key-only iterator and bounded KV point reads; it does not materialize the entire hash like `HGETALL`. It returns `*2` containing a decimal continuation token and an alternating field/value array, ordered lexically, with 0–64 fields per page (default cap 64) and at most 64 KiB on the wire, including RESP framing reserves. Hash key and field names are limited to 1024 bytes; a single too-large authorized field is refused, not truncated. Each nonzero token is one-use, bound to the connection, principal, hash key and page size, and invalidated by any store mutation, visible expiry, reauthentication or 60-second timeout; restart at zero. The legacy 1-million-key scan work ceiling applies. This is a RESP-only contract (no HTTP route or new SDK ABI); `HGETALL`, set, sorted-set and list preview ceilings are unchanged.

RESP `SSCAN set 0 [COUNT n]` is an experimental, authenticated set-member pager. Its `*2` reply is `[decimal cursor, [member...]]`, lexically ordered with at most 64 members and at most 64 KiB including framing. Set key and member names are limited to 1024 bytes; an authorized oversized member or more than one million visited authorized keys fails closed. It uses the principal-bound KV key/expiry iterator, not `SMEMBERS` or a materialized value scan, so classified, SCI-restricted and foreign-tenant members are not disclosed. Continuation is a random one-use token scoped to the persistent connection, principal, set key, count, store instance/sequence/epoch and 60-second deadline. `SCAN`, `HSCAN`, `SSCAN` and `ZSCAN` tokens are mutually incompatible; re-AUTH, mutation or expiry invalidates continuation. Restart at `0` after invalidation. No SDK or HTTP entry point is added.

RESP `ZSCAN key cursor [COUNT n]` is an authenticated native sorted-set pager returning `[decimal cursor, [member, score, ...]]` in **lexicographic member order**, not score-rank order (`ZRANGE` remains the score-ranked read). Its default and maximum page is 64 member/score pairs and 64 KiB including RESP framing; collection keys and member names are limited to 1024 bytes and score text to 64 bytes. Scores must parse as finite numbers. The key-only principal/expiry iterator selects visible member records before bounded score point reads (`qihse_kv_get_bounded_user`); classified, SCI-restricted and foreign-tenant records are never returned. Like `HSCAN`/`SSCAN`, its random one-use cursor is scoped to the persistent connection, operation, key, principal, count, store instance/projection/sequence and earliest visible expiry; `AUTH` and mutation invalidate it. More than one million visited authorized keys or an oversized visible member/score fails closed, without a partial response. A new `0` starts over.

RESP `LSCAN key cursor [COUNT n]` is experimental, authenticated positional list pagination, not large-list parity or an unbounded `LRANGE`. It returns `[decimal cursor, [element...]]` in stored order, at most 64 elements and 64 KiB framed per page (default COUNT 64). Only serialized lists up to 1 MiB and 1024 elements are supported; larger lists return `ERR LSCAN list too large`, and an element too large for a single framed page returns `ERR LSCAN element too large`, without a partial success. The serialized `__list__:key` value is retrieved only through `qihse_kv_get_bounded_user`, which enforces its authoritative whole-list clearance/SCI label before copying the bounded value; no per-element labels exist. The one-use random cursor binds the connection, principal, list key, effective count, store instance/projection and 60-second lifetime; mutation, re-AUTH, cross-key, cross-command, replay or expiry invalidates it. Clients must restart at cursor `0` after invalidation; no stored-data migration is needed. Rebuild the engine (`make -j 30 libqihse.so`) and any native clients against its matched SDK export before use.

### DIRECTEYE durable canonical/outbox APIs

These APIs reserve the `t:<tenant>/directeye/canonical/v1/` and
`t:<tenant>/directeye/outbox/v1/` key namespaces. Ordinary KV SET/DEL paths
refuse those keys; a canonical mutation and its outbox event are committed in
one QKV8 WAL frame. The checksum detects accidental corruption; it is not a
cryptographic authenticator. Mutations are unavailable in CT, bulk-load,
durable-batch, recovery-pending, and replica-read-only modes.

| Function | Purpose | On failure |
|---|---|---|
| `qihse_kv_directeye_mutate_user(...)` | Authenticated canonical upsert/tombstone plus immutable outbox event. The builder receives the reserved generation, cursor, and QIHSE commit timestamp. An identical retry returns the original generation/cursor; conflicting operation-ID reuse fails. | `false`; a partial WAL write fences the store until reopen/recovery |
| `qihse_kv_directeye_feed_read_user(...)` | Bounded page for a provisioned KEYSTONE index identity; page limit is 1–128. QIHSE applies tenant, clearance, and SCI filtering from that authenticated identity. Caller frees the returned array with `qihse_kv_directeye_feed_events_free()`. | `false` |
| `qihse_kv_directeye_feed_ack_user(...)` | Persist the index identity's monotonic feed ACK using an atomic replacement and directory sync. The consumer must ACK only after its projection is durably published. | `false` for unauthorized identity, regression, invalid cursor, or I/O failure |
| `qihse_kv_directeye_feed_events_free(...)` | Free event JSON strings and the page returned by `feed_read_user`. | n/a |

**Group baseline scope.**
`qihse_kv_ct_lane_baseline_scope_digest(snapshot, principal, out_digest)` returns
the immutable 32-byte membership digest captured by
`qihse_kv_ct_lane_source_baseline_snapshot_create()`. It requires the snapshot's
authenticated principal and rejects ordinary unscoped snapshots; failure zeros
the output. A receiver checks this digest and the source's current membership
against its own group before replacing data. A source membership change does
not change the scope of an existing snapshot handle. Group STATUS appends the
current scope digest (14 fields total), and group BASELINE STATUS appends the
snapshot scope digest (8 fields total).

### Durable batch SET contract

`qihse_kv_set_batch_durable_user()` accepts 1–4,096 records and at most 64 MiB
per call. Each `qihse_kv_batch_set_record_t` contains a NUL-terminated `key`,
NUL-terminated `value`, absolute Unix-millisecond `expire_time_ms` (zero means
no expiry), `classification`, and `sci_compartment`. The byte bound counts 40
WAL-header bytes per record plus key/value bytes, excluding their terminators.
The authenticated principal must be active and authorized for every incoming
and existing label. Duplicate keys are rejected. This is a durable group, not
an atomic transaction: success means the complete batch reached the WAL and its
flush/sync checks passed; a failure after mutation begins can leave a recoverable
prefix and fences the store until it is reopened.

The Python wrapper exposes the same operation as
`KVStore(user=native_user).set_batch_durable(records, user=native_user)`, where
each mapping requires string `key`/`value` fields and may include
`expire_time_ms`, `classification`, and `sci_compartment`. The explicit
`user` argument is mandatory; the native pointer must remain valid for the call.

---

### SSTable layout, compaction and storage health

Writes accumulate in a memtable that is flushed to `sstable_<n>.db` once it
exceeds `LSM_MEMTABLE_MAX` (512 KiB). Reads consult an in-memory key metadata
index (`sst_meta`) that maps a key to the exact `(sstable_id, offset)` holding
its newest copy; a point read is therefore one file probe, not a scan.

`qihse_kv_sweep_expired()` is the periodic compaction trigger. Once
`KV_SSTABLE_COMPACT_THRESHOLD` (16) live files exist — or any indexed record is
expired — it merges every SSTable into a single new file, re-indexes it, and
drops shadowed/expired/tombstoned copies. The other trigger is the fast bulk
clear path (`qihse_kv_clear_user(..., fast)`), which compacts when it removed
anything so tombstones do not linger on disk.

`KV_SSTABLE_HARD_CEILING` (64) is a backstop that does not depend on the sweep
clock: the flush path merges inline once that many live files exist, so a
disabled cadence, a sweeper thread that failed to start, or a run of merge
failures cannot let the file count run away. It is deliberately far above the
normal threshold, so it only fires when compaction has genuinely stopped, and
the cost is one slow write (`qihse-kv: hard-ceiling compaction fired ...`)
rather than unbounded read slowdown.

Degraded index: if the metadata index cannot be built (allocation failure, or a
failed re-index after a merge), `sst_meta->degraded` is set. Newest-copy
detection then falls back to *first occurrence while scanning newest-first*,
which yields the same answer without an index, so compaction still runs and the
post-merge re-index clears the flag. A degraded index must never block the
merge that repairs it. A store left degraded answers every read by scanning all
files: 7,150 files / 691 MiB measured 7.7 s per GET and 14 s for DBSIZE, versus
0.08 s / 5 s once merged.

Read-only replicas: `qihse_kv_store_enable_replica_read_only()` refuses logical
mutations, and `qihse_kv_sweep_expired()` therefore skips expiry-tombstoning on
such a store. It still compacts above the threshold, because merging is a
physical rewrite that preserves the newest copy of every key. Without that, a
replica grew one file per replication pull indefinitely (measured: 277 and 324
files in two caches, each 7 MiB).

Health surface:

| Signal | Meaning |
|---|---|
| `qihse_sst_live_files` (INFO) | Files a read may have to probe. Alert as it climbs past a few dozen. |
| `qihse_sst_index_degraded` (INFO) | `1` means every read is scanning all files. |
| `qihse_kv_sweep_interval` (INFO) | `0` means the periodic sweep is off; only the hard ceiling will compact. |
| `qihse_kv_sweeper_running` (INFO) | `0` means the sweep thread failed to start — a logged startup error, not a silent state. |
| `qihse-kv: compacted N sstable(s) into M live file(s), <index> index` | A merge completed; names the post-merge index state. |
| `qihse-kv: compacted N replica sstable(s) into M live file(s)` | The read-only replica path above. |
| `qihse-kv: sstable compaction failed; N live file(s) retained` | A merge failed; reads stay on the scan path. |
| `qihse-kv: hard-ceiling compaction fired at N sstable(s)` | Compaction had stopped; the flush path merged inline. Investigate the sweep. |
| `qihse-kv: sstable metadata index degraded (...)` | Degradation at the point it happens, not inferred from latency. |

The daemon sets the cadence with `--kv-sweep-interval SECONDS` (default 30,
`0` disables) and warns at startup when a store opens above 64 files, stating
explicitly when the sweeper is disabled.

## 7. Security and authentication — `include/qihse_auth.h`

### Initializing from a host runtime (CGO, ctypes, plugins)

`qihse_auth_init()` aborts the process when the audit context fails a policy
check — wrong owner, group/other-writable directory, or an unopenable
directory. That is deliberate for a daemon, which must not write without audit
continuity, but it also kills the host process of any library caller: a Go test
that calls into libqihse dies with `SIGABRT` inside `TestMain`, not with a
return code it can inspect.

Embedders therefore ask first:

```c
char reason[256];
if (!qihse_audit_context_usable(reason, sizeof(reason))) {
    /* skip, or point QIHSE_DATA_DIR at a private directory and retry */
}
if (!qihse_auth_init()) { /* library-level failure, no abort */ }
```

`qihse_audit_context_usable()` applies the same directory predicates as init
without aborting, without creating the audit file and without touching the
writer lock (so it never contends with a live daemon). `qihse_audit_writer_lock_available()`
is its companion: it takes the single-writer lock non-blockingly, releases at
once, and reports whether a live daemon already owns it. Both report the
specific reason, which is also what lands in the daemon's
`[QIHSE AUDIT] Integrity continuity failure:` line.

The two failures are distinct and easy to confuse:

| Situation | `context` | `lock` | Initializing aborts with |
|---|---|---|---|
| Private dir, no daemon | ok | ok | — |
| Dir unreadable to this uid | refused | refused | `cannot access directory` |
| **Live daemon using that dir** | ok | **refused** | `audit writer lock is unavailable or unsafe` |

The third row is the trap: audit is single-writer by design, so privilege does
not help — a root process pointed at a running daemon's data directory still
aborts. An embedder that needs live data must read it through the daemon's RESP
interface; one that only needs the library initialized must use its own
`QIHSE_DATA_DIR`.

The audit directory is `QIHSE_DATA_DIR` when set, otherwise the current
directory; it must be owned by the calling euid and not group/other writable.
An embedder that has not chosen a data directory is using its own working
directory, which is rarely private — hence the abort.



Source: `core/qihse_auth.c`.
Tests: `tests/test_auth_privilege_boundary.c`, `tests/test_object_acl.c`,
`tests/test_tenant_privilege_ladder.c`, `tests/test_tenant_security_regression.c`,
`tests/test_sci_compartment_regression.c`, `tests/test_operator_mode.c`,
`tests/test_fido_auth.c`.

Roles are `QIHSE_ROLE_OPERATOR` (0), `QIHSE_ROLE_ANALYST` (1),
`QIHSE_ROLE_GUEST` (2). Object ACL flags are `QIHSE_ACL_READ` (0x01),
`QIHSE_ACL_WRITE` (0x02), `QIHSE_ACL_ADMIN` (0x04). Tenant identifiers
include `QIHSE_TENANT_SYSTEM` (0) and `QIHSE_TENANT_INVALID` (`UINT32_MAX`).
Password verifiers are PBKDF2-HMAC-SHA-384 with a 128-bit salt, a 48-byte hash,
and a production iteration floor of `QIHSE_PW_MIN_ITERATIONS` (600000).

### Operating Modes: Default Single-User God-mode vs. Opt-In Security

- **Default Single-User God-Mode (`auth_required == false`):**
  By default, QIHSE runs in frictionless single-user god-mode. User 0 (`GODMODE_OP`,
  clearance `0xFFFF`, SCI compartments `0xFFFF`) is pre-authorized and operates
  without mandatory password bootstrapping or friction. Local and single-user
  workflows incur zero security barriers.
- **Opt-In Security Mode (`auth_required == true`):**
  When opt-in security mode is enabled (via configuration, `--require-auth`, or
  explicit operator password setup), strict security gates activate:
  unauthenticated requests fail closed (`NOAUTH`), tenant boundaries (`t:<id>/`)
  are strictly enforced, User 0 cannot be destroyed or modified by tenant operators,
  and row-level clearance/SCI checks are mandatory.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_auth_init(void)` | Initialise the auth context. Fails closed if FIPS/crypto policy cannot be satisfied. | `false` |
| `bool qihse_auth_bootstrap_operator(const char* initial_password)` | Create the system operator with an explicit password. | `false` |
| `qihse_user_t* qihse_auth_create_user(const qihse_user_t* creator, uint32_t user_id, uint16_t role, uint16_t classif, uint16_t sci, const char* plaintext_password, bool requires_hw_token)` | Create a user. An operator, or a creator holding `can_create_users`, may create; a non-operator creator cannot produce a principal above itself. | `NULL` |
| `qihse_user_t* qihse_auth_create_tenant_user(const qihse_user_t* creator, uint32_t tenant_id, uint32_t user_id, uint16_t role, uint16_t classif, uint16_t sci, const char* plaintext_password, bool requires_hw_token)` | Tenant-scoped creation. A tenant-scoped creator may only create inside its own tenant and can never create a system-domain (tenant 0) principal. | `NULL` |
| `qihse_user_t* qihse_auth_get_user(uint32_t user_id)` | Look up a live principal. | `NULL` |
| `bool qihse_auth_destroy_user(const qihse_user_t* actor, uint32_t target_user_id)` | Destroy a user; only an OPERATOR may. Destroying the operator requires `QIHSE_ALLOW_DESTROY_OPERATOR`. | `false` |
| `bool qihse_auth_modify_user(const qihse_user_t* operator_user, uint32_t target_user_id, const char* new_username, const char* new_password, int new_requires_hw_token, int new_can_create_users, int new_classification, int new_sci)` | Operator-only modification. `-1`/`NULL` means "do not change". `new_classification`/`new_sci` are the only elevation path; OPERATOR-role targets are pinned to `0xFFFF/0xFFFF`. | `false` |
| `bool qihse_auth_set_hardware_token(qihse_user_t* user, bool present, const char* credential_id)` | Set hardware-token state. | `false` |
| `bool qihse_auth_can_access(const qihse_user_t* user, uint16_t data_classif, uint16_t data_sci)` | Row-level clearance/SCI check. | `false` |
| `bool qihse_auth_can_access_object(const qihse_user_t* user, uint32_t namespace_id, uint64_t resource_id, uint8_t required_flags)` | Object ACL check. A read-only grant cannot satisfy a write requirement. | `false` |
| `bool qihse_auth_grant_object(const qihse_user_t* operator_user, qihse_user_t* target_user, uint32_t namespace_id, uint64_t resource_id, uint8_t access_flags)` | Operator-only ACL grant. | `false` |
| `bool qihse_auth_revoke_object(const qihse_user_t* operator_user, qihse_user_t* target_user, uint32_t namespace_id, uint64_t resource_id)` | Operator-only ACL revoke. | `false` |
| `bool qihse_auth_is_operator_password_default(void)` | True while the operator password is still the default; network services refuse to bind in that state. | `false` |
| `qihse_user_t* qihse_auth_authenticate(const char* username, const char* password)` | Authenticate by username. | `NULL` |
| `qihse_user_t* qihse_auth_authenticate_from(uint32_t source_ip, const char* username, const char* password)` | Authenticate with IP rate limiting. | `NULL` |
| `qihse_user_t* qihse_auth_authenticate_id(uint32_t user_id, const char* password)` | Authenticate by user id. | `NULL` |
| `qihse_user_t* qihse_auth_authenticate_id_from(uint32_t source_ip, uint32_t user_id, const char* password)` | Authenticate by id with IP rate limiting. | `NULL` |

Read-only accessors (authoritatively resolved against internal state, so a
forged handle does not yield privilege):
`qihse_user_get_id`, `qihse_user_get_role`,
`qihse_user_get_classification`, `qihse_user_get_sci`,
`qihse_user_get_tenant_id`, `qihse_user_get_username`,
`qihse_user_get_fido2_credential_id`, `qihse_user_has_hardware_token`,
`qihse_user_requires_hardware_token`, `qihse_user_can_create_users`.

Revocation and liveness:

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_auth_user_is_active(const qihse_user_t* user)` | Re-validate a presented handle; returns `false` once the principal is destroyed or the handle is forged. Call once per command, not per row. | `false` |
| `void qihse_auth_user_active_and_tenant(const qihse_user_t* user, bool* out_active, uint32_t* out_tenant)` | Combined liveness + tenant probe under one lock round-trip. | `out_active` is `false` |

Auth rate limiting (brute-force protection):

| Function | Purpose | On failure |
|---|---|---|
| `void qihse_auth_init_rate_limiter(uint32_t max_attempts, uint32_t window_seconds, size_t max_entries)` | Configure the limiter (defaults: 5 attempts / 60 s / 1024 entries). | n/a |
| `void qihse_auth_shutdown_rate_limiter(void)` | Shut the limiter down. | n/a |
| `bool qihse_auth_check_rate_limit(uint32_t source_ip)` | Is this source allowed to attempt? | `false` when limited |
| `void qihse_auth_rate_limit_reset(uint32_t source_ip)` | Clear a source's counters. | n/a |
| `void qihse_auth_rate_limit_cleanup(void)` | Expire stale entries. | n/a |

Auth volume limiting (auth-storm protection):

| Function | Purpose | On failure |
|---|---|---|
| `void qihse_auth_init_volume_limiter(uint32_t max_attempts, uint32_t window_seconds, size_t max_entries)` | Configure the volume limiter (defaults: 120 attempts / 60 s / 1024 entries). | n/a |
| `void qihse_auth_shutdown_volume_limiter(void)` | Shut the volume limiter down. | n/a |
| `bool qihse_auth_check_volume_limit(uint32_t source_ip)` | Check whether IP has exceeded the overall connection/attempt volume ceiling. | `false` when limited |
| `void qihse_auth_volume_limit_reset(uint32_t source_ip)` | Reset volume limiter counters for an IP. | n/a |

Password verifier cache:

| Function | Purpose | On failure |
|---|---|---|
| `void qihse_auth_cache_configure(uint32_t ttl_seconds, size_t capacity)` | Configure PBKDF2 verifier cache TTL and capacity (defaults: 300 s / 256 entries). | n/a |
| `void qihse_auth_cache_clear(void)` | Invalidate all cached password verifications. | n/a |
| `void qihse_auth_cache_stats(uint64_t* out_hits, uint64_t* out_misses, uint64_t* out_stores)` | Retrieve cumulative cache hit, miss, and store metrics. | n/a |


---

### 7.1 Standalone principal maintenance — `include/qihse_auth_maintenance.h`

**Source contract; deployment not activated.** This subsection is checked against
source, not a claim that an old running binary or the previously built shared
object exports it. Discover capability on the actual running source first; an
old process without supported export cannot be migrated losslessly by restarting
it. See [PRINCIPAL_MIGRATION.md](PRINCIPAL_MIGRATION.md).

| API | Contract |
|---|---|
| `qihse_auth_bootstrap_provision(file, username, password, requires_hardware_token, credential_id, can_create_users)` | Offline create-only private bootstrap verifier; never a plaintext-password dump. |
| `qihse_auth_maintenance_start(config, &recovery)` | One-shot protected pre-serve provision/recovery before ordinary auth initialization. |
| `qihse_auth_maintenance_recovery_release(recovery)` | Revoke the startup recovery capability. |
| `qihse_auth_maintenance_capabilities(actor, &caps)` | Authenticated mode/readiness/export/import/checkpoint support and position. |
| `qihse_auth_maintenance_transfer_config(actor, binding, recipient_pin, signer_pin, &config)` | Authenticate and resolve pinned configured transfer keys; returned file paths are borrowed, not supplied by wire clients. |
| `qihse_auth_maintenance_export(actor, expected, transfer, &sealed)` | Bounded encrypted portable archive with explicit key/binding configuration. |
| `qihse_auth_maintenance_checkpoint(actor, expected, &position)` | Durable local checkpoint at an exact expected position. |
| `qihse_auth_maintenance_import(actor, expected, request_id, transfer, sealed, sealed_len, &position)` | Durable import with nonzero 16-byte request identity and retry receipt. |
| `qihse_auth_maintenance_recover_import(recovery, expected, request_id, transfer, sealed, sealed_len, &position)` | Same import through an opaque protected startup capability, not `NULL` authorization. |
| `qihse_auth_sealed_data/size/free(sealed)` | Borrow immutable ciphertext bytes/length; explicitly free the owning sealed object. |
| `qihse_auth_maintenance_status_string(status)` | Stable status text; callers must distinguish errors from success. |

A `qihse_auth_position_t` contains 16-byte history, 16-byte node, epoch and
generation. It is not a consensus index. `qihse_auth_startup_config_t` selects
explicit authority mode/action, private state directory/bootstrap, local
`archive_keys`, separate `transfer_keys`, authority ID, node/epoch, expected
recovery history and minimum generation. Transfer support is directional:
export requires recipient-public/signer-private; import requires
recipient-private/signer-public, with both explicit pins. Absent transfer keys
do not disable local durability; they disable the corresponding transfer
capability. Live export/import resolve configured transfer keys and ignore
caller-supplied host paths.
`DISABLED` is legacy volatile; `STANDALONE` is permanent local durability;
`CONSENSUS` is unsupported principal authority, not an automatic fallback.

`qihse_auth_archive_config_t` carries explicit recipient/signing key files,
SHA-384 DER SubjectPublicKeyInfo pins and a binding: version, purpose
(`DURABLE` or `TRANSFER`), mode, source/target authorities and positions,
archive ID and explicit node-relocation permission. No implicit key lookup or
process-layout serialization is part of the contract. Archives are capped by
`QIHSE_AUTH_ARCHIVE_MAX_BYTES` (160 MiB).

Maintenance requires an authoritative full-clearance/full-SCI system Operator
with a verifier and any required hardware-token presence. Import cannot replace
protected UID 0 or resurrect tombstones; it is not a token-policy relaxation
route. Sessions, caches and hardware-token presence are not restored.

Status values are `OK`, `INVALID`, `DENIED`, `UNSUPPORTED`, `NOT_READY`,
`CONFLICT`, `IO`, `CORRUPT`, `LIMIT`, `UNCERTAIN`. An uncertain result is not
proof of non-commit. An identical lost-ACK import retry preserves the original
request ID, expected position, binding and ciphertext; the durable receipt
returns its recorded result and conflicting reuse fails. The bounded receipt
ledger cannot silently evict history to admit another request.

Durable-before-ACK and readiness fencing cover auth mutations in standalone
mode. Local crash consistency is **not entire-volume rollback protection** and
is not cross-host fencing or principal consensus. No operational rollout is
claimed; current LAN ownership/GC conflicts block activation.

#### RESP/QKP maintenance grammar

Source: `src/spinnaker/qihse_resp_engine.c` authority handler and
`tools/qihse_admin_cli.c`. Commands execute against the actual authenticated
session actor and are rejected in `MULTI`; there are no server-side transfer
handles, resumable chunks or restored sessions.

```text
AUTHORITY.CAPABILITIES
AUTHORITY.EXPORT <expected-position-hex96> <descriptor-binary253>
AUTHORITY.IMPORT <expected-position-hex96> <request-id-hex32> <descriptor-binary253> <ciphertext>
AUTHORITY.CHECKPOINT <expected-position-hex96>
```

Capability reply is the eight-element RESP array
`["QIHSE_AUTHORITY_V1", mode, ready, export, import, checkpoint, max_ciphertext_bytes, position_hex]`;
mode/flags/limit are integers, marker/position are bulk strings. Positions encode
`history[16] || node[16] || epoch_BE64 || generation_BE64` as 96 hex digits
(output lowercase). Export returns a ciphertext bulk string; import/checkpoint
return a position bulk string. Maintenance errors use `ERR AUTHORITY_<status>`;
authentication/authorization errors are not unsupported-capability results.

The exact 253-byte descriptor is:

| Offset | Field |
|---:|---|
| 0, 4, 8 | Version, purpose, mode (each BE32) |
| 12 | Source authority (16 bytes) |
| 28 | Source position (48 binary bytes) |
| 76 | Target authority (16 bytes) |
| 92 | Target position (48 binary bytes) |
| 140 | Archive ID (16 bytes) |
| 156 | Allow-node-relocation byte (0 or 1) |
| 157 | Recipient SHA-384 SPKI pin (48 bytes) |
| 205 | Signer SHA-384 SPKI pin (48 bytes) |

Transfer uses version 1, purpose 2, standalone mode 1. The descriptor carries
no host paths. The API validates the binding/pins and resolves server-configured
transfer keys. Source/target must share authority/history and epoch; moving to
a different node requires explicit relocation. Import rejects an older source
generation than the destination and preserves local tombstones/lockout floors.

The one-shot wire ciphertext ceiling is **8 MiB**, distinct from the C archive
ceiling of 160 MiB. Oversize export returns `LIMIT`, never truncation. Larger
archives have no supported chunk/resume path in this wire contract.

`qihse-admin-cli` adds `--authority-capabilities`, `--authority-export FILE`,
`--authority-import FILE`, `--authority-checkpoint`, `--expected-position HEX`,
`--request-id HEX` and `--transfer-config FILE` atop its normal authenticated QKP
connection. Import/checkpoint require expected position; import requires request
ID; export/import require a private 253-byte descriptor file. Capability
negotiation precedes maintenance. Unsupported export is exit 6,
`UNSUPPORTED_EXPORT_API`, without restarting or mutating the source.

## 8. Additional public C surfaces

These are public entry points that sit outside the nine headers of
[§1](#1-federation-core--includeqihse_federationh)–[§7](#7-security-and-authentication--includeqihse_authh).
They are documented here because an operator, a controller or a protocol adapter
is expected to call them; each was verified against its header and against the
built `libqihse.so` by the same method as the sections above.

### 8.1 Replication apply — `include/qihse_repl.h`

Source: `src/spinnaker/qihse_repl.c`.
Tests: `tests/test_repl.c` (`make test-repl`); the replay itself also by the
`repl-apply-wal` workload in `tests/gold/pack.v1.gold`.

`qihse_repl_apply_wal()` **replays** an accepted record into the store bound
with `qihse_repl_set_store()`. The record is not re-parsed here: the bytes are
staged as the single record of a private WAL segment and replayed through
`qihse_wal_replay()`, so the length rules and the CRC32 check that decide
whether a record is valid are the WAL layer's, not a second copy of them. The
store mutation happens in the replay callback, which the WAL layer invokes only
after it accepted the record, so a refused record cannot be partially applied.

| Function | Purpose | On failure |
|---|---|---|
| `int qihse_repl_set_store(qihse_repl_context_t* ctx, qihse_kv_store_t* store)` | Bind the local store that apply replays into. The store is **borrowed**, never owned, and must outlive the context. Passing `NULL` unbinds, after which apply refuses every record. | `-1` for a `NULL` context |
| `qihse_kv_store_t* qihse_repl_get_store(qihse_repl_context_t* ctx)` | The bound store. | `NULL` when none is bound |
| `int qihse_repl_apply_wal(qihse_repl_context_t* ctx, const uint8_t* wal_data, size_t len, uint64_t lsn)` | Apply one received `[LSN][length][data]` frame payload. On success the mutation has reached the store and `replay_lsn`/`flush_lsn` advance to the record's LSN. Ordering is enforced by a monotonic in-memory watermark: a record at or below it is not applied twice and still reports success, so a retransmission is a no-op. | `-1` with nothing applied and no LSN advanced |

Refused, with nothing applied: a `NULL`/empty record, a context with no bound
store, `QIHSE_WAL_INVALID_LSN`, a record whose own LSN is not the `lsn`
argument, declared field lengths that disagree with `len`, bytes the WAL layer
rejects (truncated tail, checksum mismatch, unknown op), and a mutation the
store refuses. The applier writes through the KV layer's unclassified-only
entry points: a WAL record carries no classification or SCI, so it cannot
express a classified write, and a mutation the store refuses (for example an
overwrite of a classified row) refuses the whole record. The watermark is in
memory and is not recovered after a restart, which is safe for
INSERT/UPDATE/DELETE because reaching the same key state twice is idempotent,
but a caller that needs durable exactly-once semantics must persist the
position itself.

### 8.2 Table-store DML primitives — `include/qihse_table_store.h`

Source: `src/tractable/qihse_table_store.c`.
Test: `tests/test_sql_dml_exec.c` (`make test-sql-dml-exec`), which drives
these through `qihse_uwp_sql_execute_dml()`.

The mutable table store is the only in-tree store with in-place update and
delete primitives, which is why the SQL `UPDATE`/`DELETE` executor targets it
(see [sql_engine.md §3.5](architecture/sql_engine.md)).

| Function | Purpose | On failure |
|---|---|---|
| `qihse_table_store_t* qihse_table_store_create(void)` / `void qihse_table_store_destroy(qihse_table_store_t* store)` | Create/destroy the store. | `NULL` |
| `qihse_table_t* qihse_table_store_create_table(qihse_table_store_t* store, const char* name, const qihse_col_def_t* cols, size_t num_cols)` | Create a table. | `NULL` |
| `qihse_table_t* qihse_table_store_find_table(qihse_table_store_t* store, const char* name)` | Look up a table by name. | `NULL` |
| `int qihse_table_insert(qihse_table_t* table, const qihse_col_value_t* values, size_t num_values)` | Insert a row; string values are deep-copied. | `-1` |
| `int qihse_table_update(qihse_table_t* table, int (*pred)(const qihse_col_value_t* values, size_t num_cols, void* ctx), void* pred_ctx, const int* update_cols, const qihse_col_value_t* new_values, size_t num_updates)` | Atomically update the rows the predicate accepts: the columns in `update_cols` are set to the corresponding `new_values` (strings deep-copied). | `1` when rows changed, `0` when no row matched, `-1` on invalid input or allocation failure; the table is unchanged on error |
| `bool qihse_table_delete(qihse_table_t* table, int (*pred)(const qihse_col_value_t* values, size_t num_cols, void* ctx), void* pred_ctx)` | Delete (tombstone) the rows the predicate accepts; the table is compacted periodically. | `false` when no row matched or direct durable mutation was refused |
| `size_t qihse_table_row_count(const qihse_table_t* table)` | Live (non-deleted) row count. | `0` |
| `void qihse_table_scan(const qihse_table_t* table, qihse_table_row_cb cb, void* ctx)` | Scan live rows; the callback's value pointer is valid only during the call and returning `false` stops the scan. | n/a |
| `size_t qihse_table_num_cols(const qihse_table_t* table)` / `const qihse_col_def_t* qihse_table_col_def(const qihse_table_t* table, size_t idx)` / `int qihse_table_find_col(const qihse_table_t* table, const char* name)` / `const char* qihse_table_name(const qihse_table_t* table)` | Introspection. | `0` / `NULL` / `-1` |

The SQL executor above these primitives reports the rows actually changed, not
a match count, and refuses a zero-condition DELETE instead of turning it into a
match-all; see [sql_engine.md §3.5](architecture/sql_engine.md) for the
executor-level contract.

#### 8.2.1 Durable lifecycle and ownership

Also declared in `include/qihse_uwp_sql_txn_schema.h`; implemented by
`src/spinnaker/qihse_uwp_sql_txn_schema.c` (`uwp_sql_open_durable_locked`,
`qihse_uwp_sql_close_durable`).

| API | Contract |
|---|---|
| `qihse_table_store_open_durable(path)` | Returns an owned raw store or `NULL`; reads native snapshot v1–v5, writes v5. Raw open does not bind SQL or create a missing catalog. `qihse_table_store_destroy` releases its lifetime-exclusive `path.lock` lock and all tables. |
| `qihse_uwp_sql_open_durable(ctx, path)` | Returns `0` or `-1`. Binds the single process-wide SQL row store to this context, before requests start; refuses an already-created/bound row store. A new store requires `ctx->schema`; recovery adopts the embedded registry when it is `NULL`, otherwise requires byte-identical serialized schema. Validates catalog/table correspondence and supported keys. |
| `qihse_uwp_sql_durable_ready(ctx)` | True only for the bound owner context and an unpoisoned, current-process durable store with a catalog. Not merely a test for a non-NULL path. |
| `qihse_uwp_sql_close_durable(ctx)` | After all sessions and transactions finish, the owning context closes the store and releases its lock; another context cannot close it. Does not destroy `ctx->schema`: the caller owns that registry even when recovered by open. |
| `qihse_uwp_sql_table_store()` | Borrowed process-wide store, not a new caller-owned handle. Do not destroy it directly when SQL owns it. |

The path's parent must already exist, be owned by the effective uid and have no
group/other permission bits (for example `./data/sql/` mode `0700`). Existing
snapshot and lock files must be owned, private, singly linked regular files;
final-component symlinks are refused. Use a local filesystem with working
atomic rename and fsync. A durable handle is not usable after fork; open a
fresh handle in the process that will own it. Path arguments are deployment
configuration, not hardcoded installation locations.

Persistence writes a private temporary file, fsyncs it, renames it over the
snapshot, then fsyncs the parent directory (`ts_persist` in
`src/tractable/qihse_table_store.c`). Success acknowledges this sequence. A
failure **after rename is ambiguous**, not proof of rollback: the on-disk
snapshot may contain the operation while live state has not been published.
The handle is poisoned. Close/destroy, reopen, then inspect the recovered
state/retry receipt before another write. Do not blindly replay a failed write.

#### 8.2.2 Explicit authentication and typed rows

The context-free functions in the preceding table, raw transaction snapshots,
row counts, `table_count`/`table_at`/`find_table`, and raw schema images are
**engine primitives, not classified-capable protocol/SDK adapter entry points**.
They do not acquire an authenticated identity by being called from an adapter.
Propagate the actual principal to the authenticated APIs; enforce write/DDL
permissions and constraints before raw publication. Never use `NULL` as a
security-disabled mode or derive retry principal/tenant bindings from untrusted
request strings.

| API | Authorization, result and lifetime |
|---|---|
| `qihse_table_scan_user(table, user, cb, ctx)` / `qihse_table_scan_ids_user(...)` | Require an active non-NULL principal, a valid label layout and table READ ACL. Rows outside tenant/clearance/SCI never reach the callback. Return `false` on invalid/denied context; `true` includes callback-requested early termination. Callback values are borrowed only during the call; copy anything retained. |
| `qihse_table_generation_user(table, user, &generation)` | Authenticated table READ check; copies the generation on success. Not an authorization grant for later row access. |
| `qihse_table_row_get_user(table, user, generation, row_id, cb, ctx)` | Rechecks table and row authorization and generation before invoking the callback. Returns `false` for stale, missing or denied rows; `true` means a row was delivered (the callback return does not determine success). IDs are snapshot-local, not stable external identifiers. |
| `qihse_table_txn_scan_user` / `qihse_table_txn_scan_ids_user` / `qihse_table_txn_generation_user` / `qihse_table_txn_row_get_user` | Authenticated equivalents for a transaction-local snapshot. They do not make a raw, unauthorized snapshot acquisition safe; choose the correct acquisition API first. |

The reserved columns `__qihse_tenant_id`, `__qihse_classification`, and
`__qihse_sci` must appear together as INT32. Partial/invalid labels fail closed.
Unlabeled rows are system-tenant unclassified data, not a fallback for tenant
principals. See `ts_table_access_context`, `ts_transform_row_allowed` and the
`*_user` implementations in `src/tractable/qihse_table_store.c`.

`qihse_col_value_t.is_null` is independent of empty text/zero/false. STRING,
UUID, JSONB, NUMERIC and TSVECTOR carry owned text; inserted text is copied.
TIMESTAMPTZ uses signed microseconds since the Unix epoch. NUMERIC is exact
base-10 text, not binary float; `qihse_ts_numeric_valid` and
`qihse_ts_tsvector_valid` validate their respective representations.

#### 8.2.3 Transactions and atomic catalog publication

| API | Contract |
|---|---|
| `qihse_table_txn_begin(table)` / `qihse_table_txn_begin_user(table, user)` | Owned, thread-local deep snapshot with a captured generation, or `NULL`. The raw form has no authorization; the user form requires READ and refuses if **any** live row is inaccessible, rather than returning a partial source. Keep the borrowed table/store alive until completion. |
| `qihse_table_txn_insert` / `qihse_table_txn_update` / `qihse_table_txn_delete` | Mutate only the private shadow; no uncommitted live rows. Insert returns row ID or `-1`; update returns `1`/`0`/`-1` (changed/no match/error), leaving the shadow unchanged on error; delete returns a boolean, not a diagnostic status. |
| `qihse_table_txn_transform(txn, user, pred, pred_ctx, transform, transform_ctx)` | Requires an authenticated principal; only authorized rows reach callbacks. The transform supplies a complete typed candidate row, with caller-owned text valid through callback return. Callback failure/invalid output leaves the shadow unchanged; returns `1`/`0`/`-1`. |
| `qihse_table_txn_commit(txn)` / `qihse_table_txn_commit_group(txns, count)` | Check captured generations while holding participating write locks, then publish all or none in live memory. Durable groups persist the complete store first and cannot mix stores. Consume transactions on success **and failure** for a valid nonempty group; never pass duplicate transaction pointers. Caller retains ownership of the pointer array, not the consumed shadows. |
| `qihse_table_txn_validate_group(txns, count)` | Read-only generation validation, consumes valid shadows without publishing/persisting; refuses poisoned stores. |
| `qihse_table_txn_rollback(txn)` | Consumes/discards the private snapshot; no live publication. |
| `qihse_table_store_set_schema_image` / `qihse_table_store_replace_schema_image` / `qihse_table_store_schema_image` | Initial installation requires an empty durable store without an image; replacement compares expected catalog bytes before persistence. Inputs are copied. Readback is raw borrowed bytes, invalid after replacement/destruction: serialize access and copy if retaining. |
| `qihse_table_store_create_table_with_schema` / `qihse_table_store_create_tables_with_schema` | Publish table(s) and final catalog in one snapshot; the group fences the expected catalog bytes. Do not publish an adapter's staged registry unless successful. These raw helpers do not authorize DDL. |
| `qihse_table_store_create_tables_seeded_with_schema` | Copies typed initial rows privately, authorizes destination rows for WRITE and complete source rows for READ, and fences source generations plus expected catalog before persistence. Source handles remain store-owned. Empty/unseeded cases still require caller-level DDL authorization. |

Direct `qihse_table_insert`, `qihse_table_update` and `qihse_table_delete`
are rejected for durable stores (`-1`, `-1`, `false` respectively). Raw
`qihse_table_store_create_table` does not update the SQL catalog, so use atomic
catalog/table publication for bound SQL stores; standalone raw/legacy stores
can have no SQL catalog. In-memory direct mutations remain available.
Neither a failed publication nor a false commit proves that a
post-rename durable write is absent; use the reopen contract above.

The SQL transaction layer supports bounded DDL-only catalog publication and
separate DML shadow groups, not arbitrary mixed DDL/DML, savepoints or
transparent cross-model atomicity. Explicit native DML enlistment in the durable
coordinator is the bounded exception described in the native upgrade inventory;
it does not extend pgwire COMMIT or admit mixed DDL/DML. The `QSC1` schema serializer writes **v4**, reads
**v1–v4**, and refuses unsupported definitions rather than silently persisting
an incomplete catalog (`src/tractable/qihse_schema.c`,
`qihse_schema_serialize` / `qihse_schema_deserialize`).

#### 8.2.4 Typed Describe/Execute and authenticated catalogs

Declared in `include/qihse_uwp_sql_txn_schema.h`, implemented in
`src/spinnaker/qihse_uwp_sql_txn_schema.c`. These return `uwp_sts_result_t`,
not PostgreSQL SQLSTATE values; protocol adapters map errors separately.

| API | Contract |
|---|---|
| `qihse_uwp_sql_describe(ctx, sql, user, declared_oids, nparams, metadata)` | Parses and checks supported SQL/schema/permissions without executing or reading rows. Zero parameter OIDs request inference; unsupported/ambiguous forms fail closed. Metadata is copied into caller-owned `qihse_uwp_sql_metadata_t`, not borrowed catalog storage. |
| `qihse_uwp_sql_execute_params(ctx, sql, params, nparams, current_txn, user, write_fn, write_ctx)` | Parses original SQL and binds typed AST leaves, never SQL string interpolation. Uses the supplied transaction pointer and normal reply envelope. Caller retains parameter bytes through synchronous return; `oid=0` requests inference, `format=0/1` is text/binary, and only `is_null` represents SQL NULL (text `"NULL"` is ordinary text). Unsupported types/formats/lengths fail, not fall back to textual SQL substitution. |
| `qihse_sql_execute_user(ctx, sql, params, nparams, current_txn, user, write_fn, write_ctx)` | Streaming embedded SQL API. No-bind statements use the authenticated SQL dispatcher; parameterized statements use typed AST binding. Emits the normal tab-separated response stream. For owned typed results, use `qihse_uwp_sql_execute_typed_user()`. |
| `qihse_uwp_sql_execute_typed_user(ctx, sql, params, nparams, current_txn, user, &result)` | Embedded typed-result API. Uses the context-backed authenticated SQL dispatcher and caller-owned transaction pointer; pass the same `qihse_txn_t **` across calls to keep transaction state. `BEGIN` starts a transaction; statements execute within it; successful `COMMIT` or `ROLLBACK` ends it and clears `*current_txn`. Parameter bytes need remain valid through synchronous return. SELECT cells are copied as `qihse_col_value_t`, preserving SQL NULL separately from zero/empty values. Columns include names, QIHSE types and PostgreSQL OIDs; DDL/DML return statement type and affected-row count. Caller releases each successful result with `qihse_uwp_sql_result_free()`. On error, `*result_out` is NULL; inspect `*current_txn`, since a failed operation may abort and clear the transaction. Limits: 64 columns, 100,000 rows and 64 MiB retained string data; excess fails rather than truncates. Unsupported SELECT shapes fail closed; rows are not reconstructed from TSV. |
| `qihse_uwp_sql_result_free(result)` | Frees the result, column metadata, rows and owned string cells. |
| `qihse_uwp_sql_select_type_oids(ctx, ast, user, result_names, count, oids)` | Copies result OIDs from the catalog under the dispatch lock after authenticated supported single-table SELECT. Never guesses types from serialized row values or exposes borrowed catalog pointers. |
| `qihse_uwp_sql_catalog_tables(ctx, user, &names, &count)` | Copies sorted committed names visible under table READ ACL from the bound durable context; refuses incomplete catalog/row state. |
| `qihse_uwp_sql_catalog_indexes(ctx, user, table, &names, &count)` | Copies committed names only for relations with readable ACL/labels. Protected or absent relations yield an empty result; `table=NULL` enumerates accessible committed relations atomically. |

The legacy `qihse_execute_sql_user(vdb, user, sql)` in
`qihse_vector_db.h` is deprecated: its vector-only result cannot represent
relational rows or commands, and it returns `NULL` with `ENOTSUP` instead of
fabricating results. Use QQL for vector search and the context-backed typed API
above for SQL.

Both catalog APIs require active authenticated principals. The caller frees
every returned name and then the array. Describe is metadata-only: it is not a
substitute for Execute's row authorization. The declared bounds include 64
result columns and 1 MiB per bind value; see header constants for parameter
count limits.

#### 8.2.5 Retry identity and snapshot transfer

`qihse_ts_retry_identity_t` binds a nonempty key to authenticated principal and
tenant strings (each at most 128 bytes) and a 32-byte digest over the canonical
operation, typed parameters, targets and ordering. These are copied into the
ledger, not authenticated by the raw store itself. There is no ledger eviction:
capacity exhaustion fails closed rather than permitting duplicate execution.

- `qihse_table_store_retry_lookup` returns `COMMITTED` with the original
  `affected_rows`/`command_count`, `ABSENT`, `MISMATCH`, or `ERROR`.
  Mismatched identity never discloses another principal's outcome.
- `qihse_table_txn_commit_group_retry` consumes a valid nonempty group on every
  result. A fresh `COMMITTED` persists rows and the supplied outcome together;
  matching replay returns the original outcome without publishing new shadows.
  `ABSENT` means a generation conflict, `MISMATCH` means key reuse, and `ERROR`
  includes capacity/I/O failures, possibly ambiguous. Reopen before lookup after
  ambiguous persistence failure.
- `qihse_uwp_sql_txn_bind_retry` copies identity fields into a transaction with
  staged SQL writes. Caller-owned status/outcome output storage must remain
  valid until synchronous COMMIT returns. This is not permission to accept
  arbitrary client-provided principal/tenant bindings.

`qihse_table_store_backup(store, user, backup_path)` and
`qihse_table_store_restore(user, backup_path, target_path)` require the **active
bootstrap Operator, id 0 and tenant 0**, not arbitrary Operators. They borrow
principals/handles and return `bool`; neither stops, starts nor rebinds a service.
Backup borrows an open unpoisoned durable store and holds its mutex across
capture. Restore opens/locks both paths itself: close source and target handles
first. All paths must satisfy the private-directory/file checks above.

Transfer accepts committed **v3–v5** snapshots containing a catalog, preserving
the exact image and retry ledger rather than upgrading/reconstructing it; v1/v2
are recoverable by raw open but not transferable through these APIs. The
**destination must not exist**: no replacement of a live store or erasure of
its retry history. A private temp file is fsynced, published with a no-replace
link, unlinked and followed by directory fsync. If unlink/directory fsync fails
after publication, `false` may leave a destination image present. Inspect/reopen
it instead of deleting or overwriting it. Source contracts are implemented in
`ts_copy_snapshot`, `ts_backup_authorized`, `qihse_table_store_backup` and
`qihse_table_store_restore` in `src/tractable/qihse_table_store.c`.

### 8.3 Parallel query — `include/qihse_parallel_query.h`

Source: `src/tractable/qihse_parallel_query.c`.
Test: `tests/test_parallel_query.c` (`make test-parallel-query`); also the
`parallel-query` workload in `tests/gold/pack.v1.gold`.

Every entry point returns `QIHSE_PARALLEL_OK` (0) or a negative code, and a
refusal exposes no partial result — so a caller can tell "the query ran and
matched nothing" from "the query could not run".

| Function | Purpose | On failure |
|---|---|---|
| `qihse_parallel_ctx_t* qihse_parallel_init(int num_workers)` | Create a context with 1..`QIHSE_PARALLEL_MAX_WORKERS` (64) workers. A new context has no user bound, i.e. it sees unclassified data only. | `NULL` for an out-of-range worker count or an allocation/mutex failure |
| `int qihse_parallel_set_user(qihse_parallel_ctx_t* ctx, qihse_user_t* user)` / `qihse_user_t* qihse_parallel_get_user(qihse_parallel_ctx_t* ctx)` | Bind (or clear, with `NULL`) the security context inherited by every operation. Borrowed: the caller keeps ownership. | `QIHSE_PARALLEL_ERR_ARGS` / `NULL` |
| `int qihse_parallel_scan(qihse_parallel_ctx_t* ctx, qihse_kv_store_t* kv, const char* table_prefix, qihse_parallel_scan_t* out_scan)` | Scan every key under `table_prefix` and partition the rows across the workers. Success with `total_rows == 0` means the traversal ran and found no key — a KV store has no schema, so an empty table and an absent one are the same thing. | a negative code, `out_scan` zeroed |
| `void qihse_parallel_scan_free(qihse_parallel_scan_t* scan)` | Release the rows and arrays a scan owns. Safe on a zeroed struct. | n/a |
| `void qihse_parallel_cleanup(qihse_parallel_ctx_t* ctx)` | Release the context. | n/a |
| `int qihse_parallel_join(qihse_parallel_ctx_t* ctx, qihse_kv_store_t* kv, const char* left_table, const char* right_table, const char* join_key, qihse_parallel_join_t* out_join)` | Parallel hash join on a shared column name. A row participates when its key is under the table prefix and its final component equals `join_key`; two rows match when their join values are byte-equal. `left_keys`/`right_keys`/`left_join_rows`/`right_join_rows` report what was examined, so success with `matched_rows == 0` is evidence the join ran. | `QIHSE_PARALLEL_ERR_NO_RESULT` when either table has no key carrying the join column — nothing could ever have matched, and reporting that as "0 rows matched" is the false success this module exists to remove |
| `void qihse_parallel_join_free(qihse_parallel_join_t* join)` | Release the pairs a join result owns. Safe on a zeroed struct. | n/a |
| `int qihse_parallel_aggregate(qihse_parallel_ctx_t* ctx, qihse_kv_store_t* kv, const char* table_name, const char* agg_column, const char* agg_func, double* out_result)` | Aggregate the rows under `table_name`. `agg_column` selects the column (final key component) to aggregate; `NULL` aggregates each row's own value. `agg_func` is `count`/`sum`/`avg`/`min`/`max`, case-insensitive. | `count`/`sum` have a defined answer for an empty table (0); `avg`/`min`/`max` return `QIHSE_PARALLEL_ERR_NO_RESULT` rather than 0. A non-numeric value in a numeric aggregate is `_ERR_DATA`; an `agg_column` no key carries is `_ERR_NO_RESULT` for every function |

Error codes: `QIHSE_PARALLEL_ERR_ARGS`, `_UNSUPPORTED`, `_THREAD`, `_NOMEM`,
`_STORE`, `_DATA`, `_NO_RESULT`, `_LIMIT`.

**What is not parallel, stated in the header and here:** `qihse_kv_foreach_user()`
is the only enumeration the KV layer exposes and it has no prefix, range or
resume form, so the keyspace traversal runs once on the calling thread and
materialises the rows before partitioning them. Only the per-row work — the row
copies, the numeric parse, the hash build/probe — is parallel.

### 8.4 AI memory and embeddings — `include/qihse_ai_memory.h`

Source: `src/spinnaker/qihse_ai_memory.c`.
Tests: `tests/test_ai_memory.c` (`make test-ai-memory`, including the RBAC
negative test) and `tests/test_ai_memory_embed.c`
(`make test-ai-memory-embed`); also the `fabric-semantic-recall` workload in
`tests/gold/pack.v1.gold`. W10 coverage is grouped by `make test-w10-aimem`;
`tests/test_aimem_knowledge.c` covers QH-04 lineage, competing writers,
temporal reads, project grants and low-clearance/high-data denial.
`tests/test_aimem_qh05_08.c` covers stable authorized query snapshots,
revocation between pages, restart-safe reversible maintenance, restricted-row
export exclusion, manifest tamper rejection, logical round-trip import and
redacted index health.
`tests/test_aimem_qh08.c` kills dedicated rebuild processes after the durable
BUILDING and candidate-entry fences, then verifies monotonic recovery, explicit
provider failure and ordinary-principal redaction. `tests/test_aimem_qh08_resp.c`
covers Operator-only wire control, tenant isolation and restart status.

Legacy records live in the system-domain `aimem:` KV namespace. Scoped records
and their idempotency keys use tenant-prefixed namespaces, and are indexed for
authorized scope recall; vectors are stored under `aimemv:<id>`, bound to the
name of the embedder that produced them. Tenant principals cannot use legacy
unscoped APIs. Every entry point takes an explicit security
context — there is no context-free variant — and every ranking mode resolves
candidates through the same authorization-aware read, so no mode can rank,
score, or even count a record the principal cannot see.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_ai_memory_set_embedder(const qihse_ai_memory_embedder_t* provider)` | Install an embedding provider; `NULL` restores the built-in one. A provider declares `name`, `dim` and an `embed` callback. Vectors from different providers are never compared. | `false` |
| `size_t qihse_ai_memory_embedding_dim(void)` | Dimension of the active embedder. Capped at `QIHSE_AIMEM_MAX_DIM` (1024). | `0` |
| `const char* qihse_ai_memory_embedder_name(void)` | The active embedder's name. | `""` when none is usable |
| `bool qihse_ai_memory_store(qihse_resp_server_t* server, qihse_user_t* user, const char* text, uint32_t kind, char out_id[QIHSE_AIMEM_ID_LEN + 1u])` | Remember: store `text` and index it for recall. `kind` is `QIHSE_AIMEM_EPISODIC` (1) or `QIHSE_AIMEM_SEMANTIC` (2). | `false` when the store or index rejects the write, including insufficient clearance |
| `size_t qihse_ai_memory_recall_mode(qihse_resp_server_t* server, qihse_user_t* user, const char* query, size_t limit, qihse_ai_memory_mode_t mode, qihse_ai_memory_hit_t* out, size_t out_cap)` | Recall with an explicit ranking mode: `QIHSE_AIMEM_MODE_BM25` (lexical), `_SEMANTIC` (vector similarity, so a query can match a memory that shares no words with it) or `_HYBRID` (reciprocal rank fusion of both). | number of hits written; `0` when nothing matched |
| `size_t qihse_ai_memory_recall(qihse_resp_server_t* server, qihse_user_t* user, const char* query, size_t limit, qihse_ai_memory_hit_t* out, size_t out_cap)` | BM25 recall over visible memories. | as above |
| `bool qihse_ai_memory_get(qihse_resp_server_t* server, qihse_user_t* user, const char* id, qihse_ai_memory_hit_t* out)` | Fetch one memory by id (RBAC enforced by the store). | `false` |
| `bool qihse_ai_memory_forget(qihse_resp_server_t* server, qihse_user_t* user, const char* id)` | Delete the record. The search index may retain a stale posting; recall skips records whose KV entry is gone. | `false` |
| `size_t qihse_ai_memory_count(qihse_resp_server_t* server, qihse_user_t* user)` | How many memories the caller can see. | `0` |
| `bool qihse_ai_memory_store_scoped(qihse_resp_server_t*, qihse_user_t*, const char*, uint32_t, const qihse_ai_memory_scope_t*, char out_id[QIHSE_AIMEM_ID_LEN + 1u])` | Store a versioned record under a required project and optional worktree, workstream and session coordinates; bind ownership to the authenticated actor. | `false` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_store_scoped_idempotent(qihse_resp_server_t*, qihse_user_t*, const char*, uint32_t, const qihse_ai_memory_scope_t*, const char*, char out_id[QIHSE_AIMEM_ID_LEN + 1u])` | Retry-safe scoped admission. The deterministic identity includes tenant, actor, scope and idempotency key. | `QIHSE_AIMEM_WRITE_FAILED` or `QIHSE_AIMEM_WRITE_CONFLICT` |
| `size_t qihse_ai_memory_recall_scoped(qihse_resp_server_t*, qihse_user_t*, const char*, size_t, qihse_ai_memory_mode_t, uint32_t, const qihse_ai_memory_scope_t*, qihse_ai_memory_hit_t*, size_t)` | BM25, semantic or hybrid recall over an authenticated scope-filtered corpus. Classification, SCI, actor and scope checks precede candidate ranking. | `0` |
| `bool qihse_ai_memory_get_scoped(qihse_resp_server_t*, qihse_user_t*, const char*, const qihse_ai_memory_scope_t*, qihse_ai_memory_hit_t*)` | Direct-ID read constrained to the requested scope and owner, explicit project reader grant, or Operator context; record labels still apply. | `false` |
| `bool qihse_ai_memory_forget_scoped(qihse_resp_server_t*, qihse_user_t*, const char*, const qihse_ai_memory_scope_t*)` | Delete only by the record owner or Operator; a read grant does not grant delete authority. | `false` |
| `qihse_ai_memory_query_snapshot_t* qihse_ai_memory_query_begin(...)` / `qihse_ai_memory_query_next(...)` | Materialize and page a bounded, stable QH-05 curated-knowledge result. Type, status, current-only, ingestion-time and text filters run after KV authorization and before materialization. Every page rechecks actor, grant and labels. | `NULL` / `0` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_maintenance_plan/apply/rollback(...)` | Create a dry-run or durable one-lineage `QHM1` plan, append its replacement as an immutable QHK successor, and reversibly append the original content. | `FAILED`; stale/conflicting lineage is not overwritten |
| `bool qihse_ai_memory_export_scope(...)` / `qihse_ai_memory_import_scope(...)` | Export an authenticated canonical `QAX1` projection with SHA-256 trailer; validate or idempotently import it without exposing raw KV files. Labels, scope, owner and every QHK ledger are checked. | `false`, `FAILED`, or `CONFLICT` |
| `qihse_ai_memory_export_authenticated/stream(...)` / `qihse_ai_memory_import_authenticated/stream(...)` | Export/import a bounded `QAX2` event and QHK2 projection authenticated with caller-managed HMAC-SHA-256 key material. Streaming chunks are capped at 64 KiB; imports preflight all rows, reject changed collisions and resume after a durably fenced partial application. | `false`, `FAILED`, or `CONFLICT` |
| `bool qihse_ai_memory_index_rebuild(...)` / `qihse_ai_memory_index_recover(...)` / `qihse_ai_memory_health(...)` | Fully cleared Operator generation rebuild/recovery persists `QHI2` BUILDING/READY/FAILED state and immutable label-preserving vector entries. Provider failure is explicit. Ordinary health returns only provider/dimension/readiness; Operator health adds generations, high-water and content-free metrics. | `false` |
| `size_t qihse_ai_memory_count_scoped(qihse_resp_server_t*, qihse_user_t*, uint32_t, const qihse_ai_memory_scope_t*)` | Count only classified/SCI-visible records in the requested scope and actor boundary. | `0` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_event_append(...)` | Append a bounded registered `QHEV1` lifecycle event with immutable producer/event identity, source/receive times and summary digest. The RESP wrapper provides the durable ACK fence. | `WRITE_FAILED` or `WRITE_CONFLICT` |
| `bool qihse_ai_memory_event_get(...)` | Read and verify the event envelope through scoped, classification/SCI-authorized retrieval. | `false` |
| `bool qihse_ai_memory_project_grant(...)` / `..._project_revoke(...)` | Add/remove durable, same-tenant read membership for a project. Grants do not bypass per-record labels and do not permit a grantee to delete another owner's record. | `false` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_migrate_legacy(...)` | System-Operator-only two-phase migration from a legacy global record into an explicit scope. Preserves UUID, timestamp, kind, payload and labels; fences the destination before deleting and fencing the source. Exact retries return `WRITE_REPLAY`. | `WRITE_FAILED` or `WRITE_CONFLICT` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_knowledge_create(...)` | Create revision 1 of a bounded tenant-scoped `QHK1` knowledge chain. Only an Operator may create directly in approved state. The RESP command fsyncs before acknowledging. | `WRITE_FAILED` or `WRITE_CONFLICT` |
| `qihse_ai_memory_write_result_t qihse_ai_memory_knowledge_revise(...)` | Atomically close the expected predecessor and append one successor using the authorization-aware KV compare-and-set primitive. The expected version and revision prevent lost updates. Project read grants do not grant revision authority. | `WRITE_FAILED` or `WRITE_CONFLICT` |
| `bool qihse_ai_memory_knowledge_get(...)` | Resolve an exact historical version through authenticated tenant, scope, classification and SCI checks. | `false` |
| `bool qihse_ai_memory_knowledge_latest(...)` | Read the current version of a named knowledge chain through the same authorization boundary. | `false` |
| `bool qihse_ai_memory_knowledge_as_of(...)` | Read the version whose half-open ingestion interval contains the requested timestamp. | `false` |
| `void qihse_ai_memory_knowledge_free(...)` | Release content owned by a returned knowledge-version value. | n/a |
| `bool qihse_aimem_onnx_embedder_install(const char* model_dir)` (`qihse_aimem_onnx_embedder.h`) | Load an ONNX BERT-family model (`model.onnx` + `vocab.txt`) and install it as the active embedder (name `onnx:<dir>`). The standalone server calls this for `--embedder-onnx`; failure is fatal there. | `false` on any error; built-in embedder remains active |
| `void qihse_ai_memory_hits_free(qihse_ai_memory_hit_t* hits, size_t count)` | Release the `text` of every hit. | n/a |
| `void qihse_ai_memory_reset(void)` | Drop the process-local search index (tests / shutdown). | n/a |

#### Durable scoped writes and source-aware knowledge

`qihse_ai_memory_store_scoped_idempotent_with_seq()` returns the canonical row's
stable local sequence, not a durable acknowledgement.
`qihse_ai_memory_store_scoped_durable()` returns NEW/REPLAY only after the local
WAL/SSTable/directory sync fence. Its opaque retry-stable receipt binds principal,
scope, canonical ID and row sequence, **not** a replication/quorum acknowledgement.
NOT_DURABLE returns no receipt; retry the same key and payload to resolve survival.
`qihse_ai_memory_forget_scoped_receipt()` supplies an exact-scope owner-authorized
durable delete receipt; project read grants do not grant delete authority.

`qihse_ai_memory_knowledge_create_ex()` / `..._revise_ex()` accept provenance with
an optional exact `qihse_ai_memory_source_ref_t`; QH-05 queries filter exact source
events or external sources. External identity is caller-supplied opaque metadata:
a trusted provider must authenticate the exact revision/range before citation
use. It is not proof of fetching a document or HTTPS response. Native knowledge
mutation alone does not promise a durable ACK: serialize mutation plus
`qihse_kv_sync_store()` under the server KV lock. Authenticated RESP
`CREATE-EX-SOURCE` / `REVISE-EX-SOURCE` wrappers supply that fence; `GET-SOURCE`
provides scoped source retrieval. Source provenance, local fsync receipts,
semantic-provider readiness and cluster acceptance are distinct guarantees.

The built-in embedder is a **deterministic lexical vector**, not a learned
model: it hashes tokens into a fixed-width space, so similarity reflects shared
vocabulary rather than meaning. It exists so the storage, ranking, fusion and
filtering paths are complete and testable with no model present; a real model
plugs into the same interface and everything downstream is unchanged.

### 8.5 KEYSTONE change feed — `include/qihse_keystone.h`

Source: `src/black_hole/qihse_keystone.c` (feed), `src/spinnaker/qihse_resp_engine.c`
(the wire surface).
Test: `tests/test_keystone_feed_w25.c` (`make test-keystone-feed-w25`).

The feed lets an indexer consume federation change events **without** becoming
authoritative: the index identity is a tenant-scoped ANALYST holding
`QIHSE_SCOPE_FEDERATION_READ` only, so it cannot publish, enrol, revoke or
create principals. Records above the reader's clearance, outside its SCI
compartments, in another tenant, larger than the configured cap, or malformed
are skipped and counted — never delivered, not even as metadata. The clearance
decision is made per record at delivery time, so rewinding or transplanting a
cursor cannot replay past a denial.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_keystone_feed_encode(const qihse_keystone_feed_record_t* record, const void* payload, size_t payload_len, uint8_t* out, size_t out_cap, size_t* out_len)` | Encode header + body (`QIHSE_KEYSTONE_FEED_MAGIC` `"KSFD"`, record version 1). | `false` when the record or body is outside the contract (oversized payload, out-of-range fields) |
| `bool qihse_keystone_feed_decode(const uint8_t* payload, size_t payload_len, qihse_keystone_feed_record_t* out_record, const uint8_t** out_body, size_t* out_body_len)` | Decode a journal payload, validating the declared body length against both the encoded length and the fixed header size. `*out_body` points into the caller's buffer. | `false` — an undecodable record can never reach the index |
| `qihse_user_t* qihse_keystone_feed_identity_provision(const qihse_user_t* creator, uint32_t tenant_id, uint32_t user_id, uint16_t clearance, uint16_t sci, const char* plaintext_password)` | Provision the index identity: a tenant-scoped ANALYST at exactly the requested clearance/SCI, with no user-creation delegation. Refused for tenant 0 and for any creator that does not already hold every privilege it is granting (`AGENTS.md` invariant 2). | `NULL` |
| `bool qihse_keystone_feed_identity_is_indexer(const qihse_user_t* user)` | True only for a principal provisioned by the call above that is still an active ANALYST in a non-system tenant. | `false` |
| `bool qihse_keystone_feed_identity_revoke(const qihse_user_t* actor, uint32_t user_id)` | Operator-only: drop the feed binding so the principal loses change-feed access immediately, without waiting for account destruction. | `false` |
| `bool qihse_keystone_feed_publish(qihse_federation_journal_t* journal, const qihse_user_t* publisher, const qihse_uuid_t* origin_node, const char* event_type, const char* resource_id, const qihse_keystone_feed_record_t* record, const void* payload, size_t payload_len, qihse_federation_event_t* out_event)` | Publish one feed record to the journal. Requires `QIHSE_SCOPE_FEDERATION_WRITE`, so it is denied for the index identity; the publisher may not publish above its own clearance/SCI nor outside its own tenant. | `false` |
| `qihse_keystone_feed_t* qihse_keystone_feed_open(qihse_federation_journal_t* journal, const qihse_user_t* reader, const qihse_keystone_feed_config_t* config)` | Open a feed for an authenticated reader. Allowed for the provisioned index identity and for an operator; any other principal — including a plain analyst — is refused. | `NULL` — including for a `NULL` reader or `NULL` journal |
| `void qihse_keystone_feed_close(qihse_keystone_feed_t* feed)` | Release the feed. | n/a |
| `bool qihse_keystone_feed_next(qihse_keystone_feed_t* feed, qihse_federation_event_t* out_event, qihse_keystone_feed_record_t* out_record, uint8_t** out_payload, size_t* out_payload_len)` | Deliver the next record the reader is cleared for. On success `*out_payload` is a heap copy the caller frees. | `false` at end-of-journal |
| `bool qihse_keystone_feed_ack(qihse_keystone_feed_t* feed, uint64_t offset)` | Acknowledge events up to `offset` (at-least-once: unacked events are re-delivered on resume). | `false` |
| `bool qihse_keystone_feed_resume(qihse_keystone_feed_t* feed, uint64_t cursor)` | Resume from a saved cursor. A cursor beyond the current end of the journal is refused. | `false` |
| `uint64_t qihse_keystone_feed_cursor(const qihse_keystone_feed_t* feed)` / `uint64_t qihse_keystone_feed_last_ack(const qihse_keystone_feed_t* feed)` | Current cursor / highest acknowledged offset. | `0` |
| `size_t qihse_keystone_feed_denied(const qihse_keystone_feed_t* feed)` / `size_t qihse_keystone_feed_malformed(const qihse_keystone_feed_t* feed)` | How many records were withheld and how many were malformed. | `0` |
| `bool qihse_keystone_feed_cursor_save(const qihse_keystone_feed_t* feed, const char* path)` / `bool qihse_keystone_feed_cursor_load(const qihse_user_t* reader, const char* path, uint64_t* out_cursor)` | Persist/restore the resume cursor. The file records the principal that minted it and loading it as a different principal is refused, so a cursor minted for a wider identity cannot be transplanted onto the index identity. Writes are atomic (tmp + rename) and 0600. | `false` |

`qihse_keystone_feed_config_t` carries a resource-id prefix filter ("" = all), a
resume cursor (0 = from the beginning) and a maximum payload size
(0 = `QIHSE_KEYSTONE_FEED_MAX_PAYLOAD`, 256 KiB).

### 8.6 KEYSTONE fabric index — `include/qihse_fabric_index.h`

Source: `src/spinnaker/qihse_fabric_index.c`.
Test: `tests/test_fabric_index.c`.

KEYSTONE is a **soft dependency**: located via `dlopen` at first use, so QIHSE
builds and runs without it and every index call fails closed with
`QIHSE_FABRIC_INDEX_EUNAVAILABLE`. The index keeps candidate postings only —
KEYSTONE never retains artifact content, so no second copy of classified data
exists outside the authoritative KV store.

| Function | Purpose | On failure |
|---|---|---|
| `int qihse_fabric_index_init(const char* index_dir, const char* library)` / `void qihse_fabric_index_shutdown(void)` / `bool qihse_fabric_index_is_available(void)` | Bring the soft dependency up, drop it, and report whether it is usable. `index_dir` falls back to `QIHSE_FABRIC_INDEX_DIR` then a `/tmp` path; `library` falls back to `QIHSE_KEYSTONE_LIB`, then a conventional checkout path, then the loader search path. Init is idempotent: re-initialising with a different configuration returns the current state without reloading. Shutdown is safe to call twice. | `QIHSE_FABRIC_INDEX_OK` when KEYSTONE is loaded, `QIHSE_FABRIC_INDEX_EUNAVAILABLE` when it is not (the index is then a no-op but every call remains safe), `EINVAL` on bad arguments |
| `int qihse_fabric_index_artifact_user(const char* key, const char* value, size_t value_len, uint16_t classification, uint16_t sci_compartment, qihse_user_t* user)` | Classify and trigram-index one artifact. Called from the write path after the KV write is authorized and persisted; the write-time classification/SCI is recorded with the index record so later lookups can be gated, and the caller's context is checked against the declared classification (defence in depth on top of the KV write gate). Keys containing tabs/newlines or exceeding 255 bytes are rejected. | non-zero (`EINVAL` for a bad key, `QIHSE_FABRIC_INDEX_EUNAVAILABLE` when the soft dependency is missing) |
| `int qihse_fabric_index_lookup_user(const char* pattern, qihse_user_t* user, qihse_fabric_index_record_t* out_records, size_t max_records, size_t* out_count)` | Trigram candidate lookup: indexed records whose content contains `pattern`. Candidates are substring postings — verify exact content against the authoritative KV store. Every candidate is filtered through `qihse_auth_can_access()`; a `NULL` user is denied outright. Patterns shorter than three bytes match every record. Records whose artifact was overwritten in KV remain listed until compaction; `seq` orders versions. | non-zero |
| `int qihse_fabric_index_by_class_user(qihse_fabric_index_class_t cls, qihse_user_t* user, qihse_fabric_index_record_t* out_records, size_t max_records, size_t* out_count)` | Semantic-class listing; `QIHSE_FABRIC_CLASS_UNKNOWN` selects low-confidence artifacts. Same authorization rules as `_lookup_user`. | non-zero |
| `size_t qihse_fabric_index_record_count(void)` / `const char* qihse_fabric_index_class_name(qihse_fabric_index_class_t cls)` / `const char* qihse_fabric_index_keystone_version(void)` | Introspection; the version string is `NULL` when the library is unavailable. | `0` / `NULL` |
| `int qihse_fabric_index_export_node_cap(const char* node_id, uint8_t* out_buf, size_t buf_size)` | Export a KEYSTONE NODE_CAP frame (50 bytes) into `out_buf`. | `QIHSE_FABRIC_INDEX_EUNAVAILABLE` when KEYSTONE is not loaded or lacks the symbol |

### 8.7 MongoDB wire protocol — `include/qihse_mongo_wire.h`

Source: `src/spinnaker/qihse_mongo_wire.c`.
Tests: `tests/test_mongo_wire.c` (`make test-mongo-wire`) and
`tests/test_mongo_wire_security.c` (`make test-mongo-wire-security`); also the
`mongo-wire` and `protocol-compat-probe` workloads in `tests/gold/pack.v1.gold`.

Seventeen `mongo_*` / `qihse_mongo_*` symbols are exported by `libqihse.so`.
The adapter is authorization-aware end to end: the catalog carries the bound
principal, the dispatcher refuses a `NULL` principal with code 13 and no
payload, and every reply document passes one gate — the static
`mongo_reply_doc()` in `src/spinnaker/qihse_mongo_wire.c` — which drops any
document the principal may not see and strips the stored classification/SCI
metadata before the frame is written.

| Function | Purpose | On failure |
|---|---|---|
| `int mongo_msg_parse(const uint8_t* data, size_t len, mongo_msg_t* out)` | Parse a framed message. Accepted only when the declared `message_length` fits inside `len`, the opcode is one this adapter implements, and the opcode's own header is present. | `-1`, nothing written to `out`, no byte past `len` read |
| `bson_t* mongo_msg_get_document(const mongo_msg_t* msg, size_t* offset)` | Materialise the next BSON document of the body as a heap copy the caller owns. On the first call (`*offset == 0`) the opcode's own header is skipped automatically, so a caller can walk the documents of an OP_MSG/OP_QUERY/OP_INSERT/OP_UPDATE/OP_DELETE in order. | `NULL` on a malformed document or the end of the body; `*offset` is left untouched when the document is refused |
| `mongo_catalog_t* mongo_catalog_create(qihse_document_store_t* ds)` / `mongo_catalog_t* mongo_catalog_create_auth(qihse_document_store_t* ds, qihse_user_t* user)` | Create the in-memory catalog, with or without a principal bound. The user-less accessors fail closed until a principal is bound. | `NULL` |
| `int mongo_catalog_bind_user(mongo_catalog_t* cat, qihse_user_t* user)` / `qihse_user_t* mongo_catalog_get_user(const mongo_catalog_t* cat)` / `void mongo_catalog_destroy(mongo_catalog_t* cat)` | Bind, read and release the catalog principal. | non-zero / `NULL` / n/a |
| `mongo_database_t* mongo_catalog_get_db(mongo_catalog_t* cat, const char* db)` / `mongo_collection_t* mongo_db_get_collection(mongo_database_t* db, const char* name)` / `mongo_collection_t* mongo_catalog_get_collection(mongo_catalog_t* cat, const char* db, const char* coll)` / `int mongo_catalog_drop_collection(mongo_catalog_t* cat, const char* db, const char* coll)` | Catalog navigation and collection drop. | `NULL` / non-zero |
| `bson_t* mongo_dispatch_command_as(mongo_catalog_t* cat, qihse_user_t* user, const char* db_name, const bson_t* cmd)` / `bson_t* mongo_dispatch_command(mongo_catalog_t* cat, const char* db_name, const bson_t* cmd)` | Dispatch a command document. The `_as` form takes an explicit authenticated principal; a `NULL` user is refused with error code 13 and no document bytes. The user-less form inherits the catalog's bound principal and fails closed the same way when none is bound. Implemented: `ping`, `hello`/`isMaster`, `find`, `count`, `distinct`, `aggregate`, `insert`, `update`, `delete`, `drop`, `dropDatabase`, `listCollections`, `listDatabases`. Refused loudly: `findAndModify`, `getMore` (every cursor is a single batch with id 0), `createIndexes`, `listIndexes`. | a BSON error reply the caller owns |
| `qihse_mongo_server_t* qihse_mongo_server_create(uint16_t port, void* doc_store)` / `int qihse_mongo_server_start(qihse_mongo_server_t* srv)` / `int qihse_mongo_server_stop(qihse_mongo_server_t* srv)` / `void qihse_mongo_server_destroy(qihse_mongo_server_t* srv)` | The TCP server and its per-client threads. | `NULL` / non-zero |
| `int bson_match(const bson_t* doc, const bson_t* filter)` / `int bson_match_operator(const bson_t* doc, const char* key, const bson_element_t* field, const char* op, const bson_element_t* opval, const uint8_t* raw)` / `int bson_apply_update(bson_t* doc, const bson_t* update, int is_insert)` / `bson_t** bson_aggregate(const bson_t* const* input, size_t n_in, const bson_t* pipeline, size_t n_stages, size_t* out_count)` | The matcher, the update applier and the pipeline. Implemented stages: `$match`, `$limit`, `$skip`, `$sort`, `$count`, `$project` (inclusion/exclusion only), `$unwind` and `$group` (`$sum`/`$avg`/`$min`/`$max`/`$first`/`$last`/`$push`). `n_stages == 0` runs every stage in the pipeline. | `0`/negative for the matcher; `NULL` with `*out_count == 0` for the pipeline — `$lookup`, `$facet`, `$graphLookup` and computed `$project` expressions are refused rather than silently dropped, and the dispatcher then answers `NOT_IMPLEMENTED` |

`$where` is not evaluated — there is no server-side JavaScript — and a filter
using it is refused rather than silently matching everything.

### 8.8 Cluster node federation UUID — `include/qihse_cluster_slot.h`

Source: `src/spinnaker/qihse_cluster_slot.c`.
Test: `tests/gold/workloads/gold_fabric_durable_caps.c` (the
`gold-fabric-durable-caps` workload), which asserts that a topology node derives
its federation UUID with no caller setting it and that the derived UUID resolves
to the durable capability record across a restart.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_cluster_node_federation_uuid(const char* node_id, uint8_t out[16])` | The federation UUID of a cluster node id: **derived, not configured**. This is the single definition of the mapping; every topology node gets one automatically at upsert, so there is no caller to forget and no node that is silently unreachable in the durable stores. | `false` |

**The result is an index, not a credential.** A topology node id can arrive from
an unauthenticated path — `qihse_bus_handle_meet` upserts nodes straight from a
MEET datagram, and overlay discovery supplies hints of the same kind. What that
buys an attacker is a lookup key that resolves to an identity record they cannot
make APPROVED; enrollment remains the gate, and the durable accessors re-read
the identity record, so a discovered-but-unenrolled node resolves to nothing
usable. Nothing may treat this UUID as evidence of identity.

### 8.8a Startup failover hold — `include/qihse_cluster_failover.h`

A staged restart can retain canonical slot ownership while configured peers are
still absent. Start `qihse-cluster-daemon --failover-start-paused` to install the
hold **before the first listen**; normal startup remains unpaused. This pauses
failover only: it does not block ordinary writers. For a restart-safe data-plane
fence, also use `--startup-maintenance-held` (section 8.8b), which starts the
maintenance gate non-admitting and seals it HELD before the listener starts.

Embedding APIs:

- `bool qihse_resp_server_start_failover_paused(server, authenticated_grantor)`
  (`include/qihse_resp_engine.h`) requires failover enabled, authentication enabled,
  and an actual active authenticated SYSTEM-domain Operator. NULL, forged,
  revoked, low-role and foreign-tenant handles are rejected. Call before the first
  listen/client handling; stopping a server does not reopen this startup window.
- `qihse_cluster_failover_create_paused(config)` constructs a held coordinator
  before its worker starts. `qihse_cluster_failover_pause_startup(fo)` is only for
  startup: the embedding caller must ensure the coordinator has not been exposed
  to bus callbacks or manual promotion. It is not a runtime pause operation.
- `qihse_cluster_failover_is_paused(fo)` observes the hold;
  `bool qihse_cluster_failover_resume(fo)` releases it and returns whether it had
  been paused. These coordinator controls are trusted in-process APIs; external
  adapters must enforce authorization before calling them.

On a real authenticated SYSTEM Operator connection, send:

```text
CLUSTER FAILOVER.RESUME
```

The exact RESP reply is `+RESUMED\r\n`, or `+ALREADY-RUNNING\r\n` on a repeated
release. Unauthenticated sessions, tenant Operators, lower roles and pinned
replication principals cannot release the hold. Failure detection continues
while held; after release, normal failover can take over an already-failed peer.

**This is a startup ownership hold, not a live drain.** It blocks coordinator
promotion and failback, not writes, gossip ownership updates, migration, or
reclaim/GC. Pair it with an independent client-ingress fence and the correct
canonical ownership journals on every restarting node. Verify the restored
ownership/peer state before releasing the hold; do not use it as a data or
maintenance fence.

Regression coverage: `make test-cluster-daemon-shutdown` uses real pinned QKP,
an absent peer past the default 5000 ms detection window, retained canonical
ranges, and takeover after Operator release. `make test-replication-multi-peer`
covers setter authority/lifetime checks and release denial on real replication
and low-authority sessions.

### 8.8b Cluster maintenance gate — `include/qihse_cluster_maintenance.h`

Source: `src/spinnaker/qihse_cluster_maintenance.c`.
Tests: `tests/test_cluster_maintenance.c` (`make test-cluster-maintenance`)
and `tests/test_cluster_maintenance_resp.c`
(`make test-cluster-maintenance-resp`).

An opaque `qihse_cluster_maintenance_t` gates every writer path that can move
durable state, so a staged cutover can hold the node before logical
snapshots are taken. States: `OPEN`, `DRAINING`, `HELD`, fail-closed
`EXPIRED_HELD` when a lease runs out before trusted release, and
`STARTUP_PENDING`, which denies writer admission while daemon components
register their coverage.

Embedding APIs:

- `qihse_cluster_maintenance_begin(gate, timeout_ms, lease_ms, &generation,
  token[32])` starts a finite-lease hold. It requires **complete coverage**:
  every writer class must be registered, and it returns the generation and a
  fresh `RAND_bytes` token that the caller owns and must `OPENSSL_cleanse`.
- The daemon's `--kv-sweep-interval SECONDS` (default 30, `0` disables) sets
  `kv_sweep_interval_seconds`. The RESP sweeper thread only starts when it is
  non-zero; that sweep calls `qihse_kv_sweep_expired()`, which also triggers
  SSTable compaction past `KV_SSTABLE_COMPACT_THRESHOLD` live files. Compaction
  requires the RECLAIM writer admission, so it is fenced out during a hold.
  With a degraded metadata index, newest-copy detection falls back to
  first-occurrence-while-scanning-newest-first, and the post-merge re-index
  clears the degraded state.
- `qihse_cluster_maintenance_create_startup_pending()` starts non-admitting
  from gate creation. `qihse_cluster_maintenance_seal_startup()` succeeds only
  after complete, instrumented registration and zero active writers; it creates
  a non-expiring HELD state with a fresh token. The startup hold remains closed
  across daemon restart when `--startup-maintenance-held` is configured; this
  is a cutover tool, and production runs without it so a restart resumes
  serving writes immediately.
  `qihse_cluster_maintenance_startup_token()` returns that token only while the
  startup-created hold is HELD.
- `qihse_cluster_maintenance_release_trusted(gate, generation, token)` is the
  only trusted release path; it constant-time compares the token with
  `CRYPTO_memcmp` and rejects mismatches and stale generations.
- `qihse_cluster_maintenance_enter/leave(gate, writer_class)` admit
  **individually registered** writer classes while OPEN — a class that is
  registered participates even if other classes are not, so gate wiring can
  be added incrementally without deadlocking the node. `begin` remains the
  strict whole-node barrier.
- `qihse_cluster_maintenance_status(gate, &st)` exposes state, generation,
  lease expiry, coverage, per-class registered flags and active counters.

Writer classes (11, in STATUS order): `resp`, `bgsave`, `bus_slot`,
`failover`, `reclaim`, `bus_group`, `bus_federation`, `replica`, `expiry`,
`task_worker`, `brain`. Coverage shipped: synchronous RESP dispatch,
BGSAVE worker, UDP SLOT_UPDATE, bus GROUP_UPDATE/GROUP_ACK, federation
statement+heartbeat acceptance, failover/promotion/failback, startup
foreign-slot GC, daemon `ae_main` anti-entropy pull, and RESP expiry. The
optional brain stays uncovered when enabled, which makes BEGIN fail closed;
the daemon also disables its task queue, workers and scheduler.

RESP surface (authenticated active SYSTEM-domain Operator only):

```text
CLUSTER MAINTENANCE STATUS
CLUSTER MAINTENANCE BEGIN <timeout_ms 0..5000> <lease_ms 1000..1800000>
CLUSTER MAINTENANCE RELEASE <generation> <64-hex-token>
CLUSTER MAINTENANCE STARTUP_TOKEN
```

STATUS replies with a 21-entry array. Indices are fixed; read them by index,
not by counting:

| Index | Field |
|---|---|
| 0 | state name (`OPEN`, `DRAINING`, `HELD`, `EXPIRED_HELD`, `STARTUP_PENDING`) |
| 1 | generation |
| 2 | lease expiry in ms (`0` for a startup-created hold: it never expires) |
| 3 | writer coverage complete |
| 4-14 | active counters, in writer-class order |
| 15 | pending failback count |
| 16-18 | rejected SLOT_UPDATE / GROUP / federation counters (monotonic) |
| 19 | failover paused |
| 20 | nested list of 11 `[name, registered]` pairs |

The rejected counters are cumulative and never decrease; they record holds that
refused a peer update, so a non-zero value after a maintenance window is
expected and is not evidence of ongoing churn. Confirm quiescence by sampling
twice, not by expecting zero. STATUS never includes a token. `STARTUP_TOKEN` returns generation and token only to an authenticated
active SYSTEM-domain Operator and only for a startup-created HELD state; the
returned token is consumed by the existing RELEASE command. BEGIN is refused
while a pending failback ledger exists. The daemon startup flag requires
successful authenticated SYSTEM Operator startup credentials and fails closed
if any writer coverage is incomplete.

During `STARTUP_PENDING` and startup-created `HELD`, RESP additionally admits
`AUTH`/`HELLO` for control-session setup. All HELD states admit `PING`, `INFO`,
`CLUSTER HEALTH/TOPOLOGY/INFO/NODES/SLOTS`, `REPL.SNAPSHOT.*`, and
`OWNER.SNAPSHOT.*`; other commands
are rejected with `BUSY cluster maintenance is held` except authenticated
maintenance controls. Ordinary finite-lease holds do not admit `AUTH`/`HELLO`.
`DBSIZE` is
deliberately excluded from the whitelist (it can fall back to compaction
when metadata is degraded). Note `CLUSTER`-prefixed dot-form commands
(`CLUSTER.HEALTH`, `CLUSTER.TOPOLOGY`) are also admitted.

### 8.9 Scoped consensus — `include/qihse_consensus.h`

Source: `src/federation/qihse_consensus.c`.
Test: `tests/test_consensus.c` (`make test-consensus`, part of the default
`make test` list; 20 deterministic scenarios).

A tick-driven, single-threaded state machine that gives one scoped replication
group a leader term, a replicated log, and majority commitment: persistent
term/voted-for/fencing-epoch state written before it takes effect, log matching
with conflicting-suffix truncation, election restricted to up-to-date
candidates, commit only on strict majority plus the current-term rule,
step-down on a higher term, stale fencing epochs rejected before any term or
log logic, leader-side log compaction with digest/fencing-validated follower
snapshot install, and single-server membership changes. It is deliberately NOT
named Raft; the header states what is absent (joint consensus, pre-vote,
leadership transfer, leader-lease reads, client-session dedup — the F2 ledger
owns that — and peer authentication, which belongs to the injected transport).
All time enters through the caller-supplied tick; there are no threads and no
wall-clock reads, so a scenario reproduces exactly.

| Function | Purpose | On failure |
|---|---|---|
| `qihse_consensus_t* qihse_consensus_open(const qihse_consensus_config_t* cfg, qihse_consensus_send_fn send)` | Open a group member (record file, base member set, timeouts). | `NULL` |
| `void qihse_consensus_close(qihse_consensus_t* cs)` | Release the member. | n/a |
| `void qihse_consensus_tick(qihse_consensus_t* cs, uint64_t now_ms)` | Advance time: elections, heartbeats, retries, compaction re-evaluation. | n/a |
| `void qihse_consensus_receive(qihse_consensus_t* cs, const qihse_consensus_msg_t* msg)` | Ingest one message from the injected transport. | n/a |
| `bool qihse_consensus_propose(qihse_consensus_t* cs, const qihse_user_t* user, const void* payload, size_t payload_len, uint16_t classif, uint16_t sci)` | Append a DATA entry on the leader. The classification metadata rides with the entry and is only disclosed through the committed-read path below, per entry, with an authenticated principal. | `false` |
| `bool qihse_consensus_propose_membership(qihse_consensus_t* cs, const qihse_user_t* user, qihse_consensus_membership_op_t op, const qihse_uuid_t* member)` | Propose a one-member transition (leader only, one in flight, refused not queued). Operator-grade: `user` must be a non-NULL OPERATOR; a lesser role or `NULL` is refused outright. | `false` |
| `bool qihse_consensus_read_committed(const qihse_consensus_t* cs, const qihse_user_t* user, uint64_t from_index, qihse_consensus_entry_t* out_entries, size_t max_entries, size_t* out_count)` | Read committed entries with per-entry authorization; entries at or below the snapshot index are served from the snapshot under the same check. | `false` |
| `bool qihse_consensus_get_membership(const qihse_consensus_t* cs, qihse_consensus_membership_t* out)` | Introspection: effective member set, majority size, pending transition, self-removed. | `false` |
| `qihse_consensus_role_t qihse_consensus_role(const qihse_consensus_t* cs)` | Current role. | n/a |
| `uint64_t qihse_consensus_term(const qihse_consensus_t* cs)` / `qihse_consensus_fencing_epoch(...)` / `qihse_consensus_commit_index(...)` / `qihse_consensus_last_log_index(...)` / `qihse_consensus_last_log_term(...)` / `qihse_consensus_snapshot_index(...)` | Introspection getters; no payload disclosure. | `0` |
| `bool qihse_consensus_voted_for(const qihse_consensus_t* cs, qihse_uuid_t* out)` / `bool qihse_consensus_leader_id(const qihse_consensus_t* cs, qihse_uuid_t* out)` | Vote/leader identity probes. | `false` when the vote is open / no leader is recognized |
| `bool qihse_consensus_is_stale_epoch(const qihse_consensus_t* cs, uint64_t epoch)` | Fenced-off test for a caller-supplied epoch. | `false` |
| `bool qihse_consensus_group_available(const qihse_consensus_t* cs, uint64_t now_ms)` | Strong-write availability for THIS GROUP ONLY — never for LOCAL namespaces. | `false` |
| `void qihse_consensus_get_counters(const qihse_consensus_t* cs, qihse_consensus_counters_t* out)` | Observability counters (elections, rejections, snapshots, membership). | n/a |
| `const char* qihse_consensus_role_name(qihse_consensus_role_t role)` | Role name. | `NULL` |

### 8.10 Controller C client — `include/qihse_controller.h`

Source: `src/controller/qihse_controller.c`.

The C reference client for the `FEDERATION.*` RESP command surface:
explicit authentication, RESP2/RESP3, and the same decoder bounds as the
server (`QIHSE_CTRL_MAX_BULK` 16 MiB, `QIHSE_CTRL_MAX_ITEMS` 1 Mi items,
`QIHSE_CTRL_MAX_DEPTH` 32). The 80 declared `qihse_ctrl_*` wrappers cover the
node, trust, namespace, lease, epoch, group, watch, snapshot, schema, supply
chain, build and security-audit command families. The Python and Rust SDKs are
higher-level ports of the same surface — see
[§9](#9-python-sdk--pythonqihse) and the note at the end of it.
The Rust `ControllerClient` additionally caps each complete RESP reply at 32 MiB of
wire bytes (`MAX_REPLY_BYTES`) and 1 Mi total nested array members (`MAX_ITEMS`).
`ReplyTooLarge` or `TooManyReplyItems` marks the connection dead; no partial
result is returned. The C and Python clients retain their existing per-field
bounds. See [Rust controller reply bounds migration](RUST_CONTROLLER_REPLY_BOUNDS_MIGRATION.md)
for client rebuild and compatibility impact.

For sealed C connections, `qkp_expected_peer_node_id` optionally pins the
canonical server label and requires `qkp_expected_peer_dsa_pub_path` to pin its
ML-DSA public key. These fields apply only with `qkp_identity_dir`; they do not
upgrade a cleartext connection. A missing or mismatched required pin fails
before AUTH and releases the negotiated session. The two added config fields
change the C struct ABI: regenerate matched SDK exports and rebuild consumers
against the same header/library pair. Stored data needs no migration. Run
`make test-controller-qkp` for C, Python and Rust pin/authorization coverage;
the C negative case also asserts negotiated-session cleanup.

### 8.11 Incremental export — `include/qihse_export.h`

Source: `src/black_hole/qihse_export.c`.
Test: `tests/test_incremental_export.c` (`make test-incremental-export`).

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_export_incremental_user(qihse_kv_store_t* kv, qihse_user_t* user, uint64_t since_seq, qihse_kv_delta_record_t** out_records, size_t* out_count, uint64_t* out_resume_seq, char* err, size_t err_cap)` | The export-layer form of the delta ([§6](#6-key-value-store--includeqihse_kv_storeh)): the mutations strictly above the cursor, filtered at the KV layer, with the no-leak resume point. Unlike the raw KV form, this surface REFUSES a `NULL` user outright. | `false`, with `*out_records` `NULL` and nothing partially returned |
| `bool qihse_export_tenant_user(qihse_kv_store_t* kv, qihse_blob_store_t* blobs, uint32_t tenant_id, qihse_user_t* user, const char* out_path, char* err, size_t err_cap)` | Whole-tenant export; a principal may only export its own tenant, `NULL` is denied. | `false` |

### 8.12 Vector database classification access — `include/qihse_vector_db.h`

Source: `src/broad_oak/qihse_vector_db.c`.
Test: `tests/test_vector_db.c`, `tests/test_auth_privilege_boundary.c`.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_vector_db_get_vector_by_id_user(qihse_vector_db_t vdb, qihse_user_t* user, uint64_t vector_id, float* out_vector, size_t* out_dims)` | Retrieve a single vector by external ID with mandatory security-context enforcement. In default god-mode or when the principal satisfies clearance/SCI, returns vector float data and dimension count. Under opt-in security, unauthorized or low-clearance calls fail closed. | `false` (missing ID, insufficient clearance, or invalid user) |

---

### 8.13 Event stream — `include/qihse_event_stream.h`

Source: `src/marmalade/qihse_event_stream.c`.
Tests: `tests/qihse_event_stream_test.c` (`make test-event-stream`),
`tests/test_python_event_stream_batch.py` (`make test-python-event-stream-batch`).

The legacy V1 record header remains 88 bytes and its append C ABI returns physical
byte offset + 1 (zero denotes failure). V1 APIs are context-free and must only be
used for unclassified data. New V2 batch APIs require an active principal; they
bind the physical topic to the authenticated tenant, logical topic, classification
and SCI, and fail closed on unauthorized access or committed digest corruption.
V2 files are not addressable through the legacy topic-name APIs.

| Function | Purpose | On failure |
|---|---|---|
| `bool qihse_event_stream_append_batch(qihse_event_stream_t*, const qihse_user_t*, const qihse_es_scope_t*, const qihse_es_batch_record_t*, size_t, qihse_es_batch_result_t*)` | Append up to 1,024 authenticated V2 records / 64 MiB payload under one topic lock. Identical ID/schema/payload retries return the original physical offset; ID reuse with changed schema or payload fails. A successful FDATASYNC batch has checked pre-commit and post-commit syncs; it is group commit, not a transaction. | `false`; after ambiguous I/O failure retry with the same stable IDs |
| `bool qihse_event_stream_read_batch(qihse_event_stream_t*, const qihse_user_t*, const qihse_es_scope_t*, uint64_t*, qihse_es_read_record_t*, size_t, size_t, size_t*)` | Read a bounded authorized page at a byte cursor; cursor advances only on success. Every payload digest is verified before disclosure. | `false` for denied scope, invalid cursor/budget, corruption or I/O failure |
| `void qihse_event_stream_batch_free(qihse_es_read_record_t*, size_t)` | Free payloads returned by the batch reader. | n/a |
| `bool qihse_event_stream_archive_id(..., const char* scan_version, uint32_t schema_id, uint8_t out_id[48])` / `bool qihse_event_stream_member_id(...)` | Domain-separated stable identities bind archive/member content, exact member name, scan version and schema version. | `false` |

### 8.14 Core search and numerical contracts — source/test addendum (2026-11-15)

**Status: implemented in source; targeted regression checks.** This subsection
records the core correction, not a new full-library ABI certification. It is
excluded from the historical `libqihse.so` inventory claim above. The complete
suite remains `make test TEST_JOBS=32`; report its result separately from focused
checks and mathematical experiments.
Subsequent real-library integration and full-suite status are recorded in the
[validation follow-up](plans/qihse_core_validation.md), without changing the
historical benchmark measurements.

Headers: `include/qihse.h`, `include/qihse_math.h`,
`include/qihse_math_types.h`, `include/qihse_search.h`, and
`algorithms/qihse_verification.h`. Sources: `core/qihse.c`,
`core/qihse_helpers.c`, `src/bombe/qihse_math.c`, and the corresponding
`algorithms/` implementations. This correction does not change database schemas
or durable memory formats.

#### Exact lookup with a numerical candidate hint

`qihse_search(data, n, query, table, config)` returns an index only after comparing
the original record with the query. The RFF score supplies a candidate; neither
its magnitude nor a collapse confidence value substitutes for equality.
`QIHSE_VERIFY_EXACT` or enabled classical fallback scans the remaining records
when the candidate fails. `NOT_STISLA_NOT_FOUND` represents absence or a rejected
call; argument/resource errors set `errno` where documented by the source.

For INT64, UINT64 and DOUBLE, the streaming candidate scorer uses the **signed**
inner product of query and row features. Its scalar numeric cost is O(nD), with
O(D) kernel/feature scratch, followed by at most O(n) exact verification. It does
not allocate an n-by-D complex state. Integer-to-double projection collisions do
not authorize a match: final comparison uses the original integer records.
Non-numeric records use their fixed-width descriptor and equality directly;
STRING uses NUL-terminated slots, BINARY/STRUCT use byte equality, and CUSTOM
requires `compare_fn`. Callers supply the non-numeric record width.

`qihse_batch_search` uses the descriptor's element stride for both records and
queries. It now shares one basis and streamed row projections across a tile of
queries, using the phase-cosine method with a default tile size of 16. This is
bounded CPU reuse within one call, not a persistent feature cache or parallel
device execution. The streaming core does not dispatch the experimental
amplification, GPU/NPU or multi-pipeline functions; related configuration fields
remain for compatibility.
The anchor-table argument is retained but is not consumed by this path.
`timeout_ms` and `verification.max_verification_time_us` are not enforced by
the scalar core; they are not operation deadlines.

`qihse_config_init` initializes numeric record widths, `rff_gamma=1.0`,
`random_seed=42`, automatic dimensions bounded by 64 and 2048, and exact
verification with classical fallback. Hardware and parallel acceleration are
disabled for this core path. `fixed_dimensions=256` applies when automatic
dimensions are disabled. The dimension choice is a size heuristic, not a measured
entropy, effective rank, or proof of approximation accuracy.

The scalar compatibility entries `qihse_verify_result` and
`qihse_verify_search_result` both validate typed equality for INT64, UINT64 and
DOUBLE. Their signatures lack a record descriptor and cannot verify the
non-numeric cases supported by `qihse_search`. A caller-provided candidate index
alone is insufficient. Non-default modes can return a false
negative when exhaustive fallback is disabled, but cannot return an unchecked
false match. Use the default exact configuration when lookup completeness matters.

#### Selectable methods and per-call measurements

The additive `qihse_search_ex` and `qihse_batch_search_ex` interfaces separate
status from lookup results: return 0 includes an ordinary absent result; return
-1 sets `errno` for an argument/resource failure. Every successful returned
index still passes original-record equality. Existing search signatures and
`qihse_config_t` layouts are unchanged.

Initialize `qihse_search_options_t` with
`qihse_search_options_init(&options, sizeof(options))` and optional
`qihse_search_metrics_t` with
`qihse_search_metrics_init(&metrics, sizeof(metrics))`. Both carry a size and
version; undersized initialization buffers are rejected without writes. Options
default to phase-cosine RFF and `tile_size=16`; valid explicit tile sizes are
1–64. A supplied metrics object is reusable across calls. `NULL` options select
defaults, while `NULL` metrics disables the per-call report.

| `options.method` | Work and feature budget |
|---|---|
| `QIHSE_SEARCH_EXACT` | Direct typed equality scan, no projections and no owned heap scratch. Ignores projection settings; metrics report dimensions 0 and tile size 1. |
| `QIHSE_SEARCH_RFF_COSINE` | D random-phase cosine coordinates followed by original-record verification. |
| `QIHSE_SEARCH_RFF_PAIRED` | D/2 frequencies produce D interleaved sine/cosine coordinates, followed by the same verification. Requires an even resolved D. |

For finite numeric records, Q finite queries and tile size T, one basis is built
per call and each row is projected once per active tile. With no projection errors,
the row count is `n*ceil(Q/T)` rather than `n*Q`; query projections remain Q.
Dot-product work remains O(nQD), and owned scratch is O(TD), independent of n.
Tile size 1 supplies the streaming comparison. Larger tiles trade scratch for
fewer repeated projections; this does not select a different similarity method.

Metrics report actual candidate hits, fallback queries/hits, direct queries,
unprojected queries, successful query/row projections, projection failures,
original-record comparisons, kernel builds, active tiles and peak owned scratch.
Scratch excludes caller buffers, stack and allocator bookkeeping. Setup,
scoring, verification and total times include instrumentation overhead. These
per-call counters supersede guesses based on a feature score or global last-call
statistics. They do not choose an automatic winner.

`benchmarks/qihse_core_methods_bench.c` exercises these public methods on
synthetic scalar fixtures. Build and run with
`scripts/run-core-methods-bench.sh`; `--help` lists method, tile, dimensions,
dataset, size, repeat, seed, gamma and JSONL/CSV selectors. Each comparison
includes the exact baseline and validates against an independent typed oracle.
The benchmark times complete batches, including basis construction. Its
per-query timing is amortized batch time, not individual-request tail latency.

The legacy `qihse_adaptive_amplify` entry returns `-ENOTSUP`, and the void
`qihse_apply_oracle` entry sets `errno=ENOTSUP` without mutating the state: their
signatures do not supply a valid query-to-state marking rule. State experiments
must use `qihse_amplify` with explicit target indices.
The separately named `qihse_amplify_internal` and
`qihse_amplify_fixed_point` return `-1` with `errno=ENOTSUP`; the latter does not
substitute ordinary Grover rotations for a fixed-point method. Historical
untyped export stubs for superposition creation/destruction/operators and
configuration initialization also report `-1`/`ENOTSUP` instead of false success.

#### RFF basis, randomness and floating-point helpers

`qihse_rff_create(input_dims, output_dims, gamma, seed)` requires positive
dimensions and finite positive gamma. It draws frequencies with variance
`2*gamma`, so `sqrt(2/D)*cos(omega*x+b)` approximates
`exp(-gamma*||x-y||^2)`. Invalid parameters return `NULL`/`EINVAL`; checked
allocation arithmetic rejects overflow with `EOVERFLOW`.

Seeds, including zero, select deterministic kernel-local SplitMix64 streams;
kernel creation neither calls `srand` nor consumes global `rand` state. Exact
bit reproduction is limited to the same implementation/math platform. Persisted
or cached features must use the same actual basis as queries and must be rebuilt
when that basis changes; a seed is not a cross-version file-format guarantee.

The new opaque `qihse_rff_map_t` owns an explicit feature method.
`qihse_rff_map_create(..., QIHSE_RFF_PAIRED_SINCOS)` constructs
`[cos(w0.x), sin(w0.x), ...] / sqrt(D/2)` using D/2 frequencies and no phase
offsets. `QIHSE_RFF_COSINE_PHASE` preserves the original cosine map. Projection
through `qihse_rff_map_project` returns 0 or -1/`errno`; nonfinite inputs or
overflowed projections fail, and failed output must not be consumed.

`qihse_rff_map_get_descriptor` exposes basis version, method, input/output
dimensions, gamma and seed. Every field belongs in cached-feature identity;
serialize fields explicitly rather than raw struct padding. Sine/cosine and
phase-cosine vectors are not interchangeable even at the same dimension and
seed. Legacy `qihse_rff_kernel_t` and `qihse_rff_create` retain their layouts and
phase-cosine semantics. Map reproduction remains limited to compatible builds
and math libraries.

AVX2 kernel creation retains eight-coordinate output rounding and converts the
canonical basis to float. Compare against the scalar kernel using the **actual
rounded output dimension**. SIMD projection uses row-major input strides and
handles output tails. Float basis overflow is rejected with `ERANGE`. These CPU
checks establish no CUDA, GPU or NPU equivalence.

The precision enum remains ABI-compatible. `qihse_math_fast_exp`,
`qihse_math_fast_log`, `qihse_math_fast_sqrt` and `qihse_math_fast_sincos` currently
use libm for all precision selectors; the labels do not assert independently
validated error bounds or a speedup for a polynomial approximation.

#### Shared state layouts and bounded verification

`qihse_math_types.h` is the single declaration of RFF, superposition,
amplification and vector-verification structures. Algorithms must not append
private fields to these public objects or reinterpret a different struct layout.

| API | Contract |
|---|---|
| `qihse_superposition_state_fidelity(a, b)` | Typed complex-state normalized squared overlap in [0,1]. Zero/invalid mass is reported with `errno`; it is not a search success probability. |
| `qihse_superposition_fidelity(a, b, n, out)` | Preserved four-argument raw-float compatibility API; normalized squared overlap, not an unbounded dot product. Returns 0 on success, -1 with `errno` on error. |
| `qihse_verify_result_advanced_sized(query, result, ground_truth, data_size, config, verification_result)` | Explicitly bounded float-vector verification against required ground truth. Callers initialize/destroy the result with the existing verification-result helpers. |
| `qihse_verify_batch_sized(queries, results, ground_truths, data_sizes, batch_size, config, verification_results)` | Supplies an explicit length for every result/ground-truth vector. |
| Legacy `qihse_verify_result_advanced` and `qihse_verify_batch` | Retained symbols refuse unsized verification with -1 and `errno=ENOTSUP`. They must not infer a vector length from a verification mode. |

These numeric APIs operate on caller-owned arrays. They do not replace a database
authorization boundary. Similarity, fidelity and a successful scalar equality
comparison are distinct concepts; none is automatically a statistically
calibrated confidence estimate.

For sized float-vector verification, EXACT requires elementwise equality and
PRECISION requires every absolute difference to be at most `config.tolerance`.
Other supported similarity modes report bounded cosine scores, not an exact
comparison or a probability. Ground truth is mandatory, inputs must be finite
and nonempty, and NONE returns `-1` with `errno=ENOTSUP`. Destroy a populated
verification result before reusing it so any owned error message is released.

`qihse_superposition_get_measurement_confidence` is the largest normalized row
mass, not a correctness estimate. `qihse_amplify_adaptive` reports performed
rounds and uses the requested target mass. These standalone state experiments
are not invoked by the scalar exact lookup.

#### Vector candidate rerank and authorization

INT8 and binary selectors in `src/broad_oak/qihse_vector_db.c` exact-score every
admitted candidate and retain `top_k` by the requested DOT/COSINE/EUCLIDEAN
metric. Earlier approximate order cannot terminate reranking when the first k
results fill the output. Candidate selection remains approximate; exact rerank
cannot recover rows omitted from `candidate_pool_size`.

Both INT8 and binary selectors check the caller's clearance/SCI before admitting
candidates and again during exact reranking. An excluded row cannot consume a
bounded candidate slot and displace an authorized result. The binary selector
also requires an explicit user at its direct public candidate entry, rejecting
`NULL` with `EACCES`. These checks describe clearance/SCI handling, not a new
tenant/project policy or a concurrent source-snapshot fence.

Focused regression sources include `tests/test_core_search_regressions.c`,
`tests/test_core_math_regressions.c` and `tests/test_runtime_math_regressions.c`.
`tests/test_public_api_install.py` also checks the installed core headers alone
and together as C and C++. The new public candidate regression lives in
`tests/test_vector_candidate_rerank.c`; its real-principal fixture has also
passed through the library-backed target, as recorded in the validation
follow-up. That result is distinct from the isolated numerical selector checks.
The C method benchmark measures the actual core on synthetic workloads. The
separate paired-feature script in
`benchmarks/scripts/qihse_rff_pairing_experiment.py` is a **synthetic formula
experiment**, not an engine throughput or production recall benchmark. Remaining
feature-map research is described in
[Core feature experiments](plans/qihse_core_experiments.md).

#### Migration note

Rebuild consumers against the canonical headers. Replace the unsized vector
verification calls with their `_sized` forms and the actual float count; replace
query-dependent legacy amplification calls with `qihse_amplify` only when the
caller can supply explicit target indices. The typed state-fidelity function is
`qihse_superposition_state_fidelity`; the four-argument raw-float API remains
available. The old untyped export stubs have no compatible operational contract;
use typed `qihse_create_superposition`/`qihse_destroy_superposition` and the explicit
RFF/state APIs in the current headers.

To select exact scan or paired features, use the additive `_ex` search APIs and
initialized versioned options; existing calls retain phase-cosine semantics.
Legacy batches now reuse a basis and row projections in tiles of 16. This changes
their execution strategy without changing original-record equality or their
return-count signature. No benchmark-derived automatic method selection is
enabled.

Installed public layouts are preserved. Code that included the former duplicate
`algorithms/` structs must rebuild: their extra internal-state and amplification
fields are removed instead of extending the public ABI. Raw struct serialization
has no compatibility guarantee. Explicit target indices define marked states;
amplification `selectivity` remains validated reserved metadata.

No stored database schema or `.qdb` container migration is required. INT8 and
binary formats are unchanged. Regenerate any separately retained RFF features
when upgrading the RNG/basis implementation, and keep each query's feature
profile identical to the data profile. From the repository root, rebuild and
run the complete gate with:

```sh
make clean && make lib && make test TEST_JOBS=32
```

This command is upgrade guidance, not a claim that the dependency-heavy full
library suite has passed in the environment used for the source correction.

### 8.15 Codegraph tool surface — `tools/qihse_codegraph*` (2026-11-22)

The `qihse-codegraph` binary and its helper sources under `tools/` are a built,
tested public surface (linked from the top-level `Makefile` via
`CODEGRAPH_HELPERS`): chunked source ingestion, projections, generation
publishing and checksums, and the KV-backed graph store. The compact storage
layer (`tools/qihse_codegraph_packed.c` with its dictionary and CSR codecs)
adds packed records with forward migration, deduplication and garbage
collection; generation snapshots remain verifiable through the existing
checksum helpers. Verified by `make test-codegraph`, which runs the reindex
suite (`tests/test_codegraph_reindex.py`, 18 tests incl. the SIGTERM/SIGINT
stop paths for backgrounded runners), the native compact-storage/migration
tests, and the auto/query-index suites against the built binary. The packed
record frame is a tool-wire format, not a libqihse.so ABI: it is reached
through `qihse-codegraph`, never linked directly.

## 9. Python SDK — `python/qihse/`

The embedded Python APIs are `ctypes` bindings over `libqihse.so`, not
reimplementations. `python/qihse/__init__.py` lazily re-exports the public
surface and reports `__version__ = "0.3.0"`; two names are reachable only
from their module (`Container` in `python/qihse/core.py`, `UWPClient` in
`python/qihse/uwp.py`).

`import qihse` and `from qihse import Controller` do not load the embedded
runtime, initialize local authentication/audit state, or require NumPy.
Requesting an embedded export (for example `VectorDB`), importing its
module directly, or using `from qihse import *` still loads the native
bindings with their existing audit requirements. Remote QKP transport
loads the native crypto bindings when a sealed connection is requested;
its trusted public keys must be the server's **ML-DSA identity keys**, not
ML-KEM encryption keys. Transport pinning does not replace principal
authentication or row-level authorization.

| Module | Public names | Notes |
|---|---|---|
| `python/qihse/core.py` | `VectorDB`, `VectorQuery`, `VectorResult`, `DistanceMetric`, `QueryMode`, `Container` (`Container` is not re-exported by `python/qihse/__init__.py`) | Vector engine plus the `.qdb` container pack/unpack path |
| `python/qihse/kv.py` | `KVStore` | `set`/`get`/`delete`/`exists`/`expire`/`keys`/`items`/`iteritems`/`size`/`clear`/`save`/`load`; `set_batch_durable(records, *, user)` requires an explicit principal; authenticated recovery uses `KVStore(user=user)` |
| `python/qihse/timeseries.py` | `TimeSeriesDB` | `insert(series_id, timestamp, value, classification=0, sci_compartment=0)`, `average_range`, `flush` |
| `python/qihse/document.py` | `DocumentStore` | `insert_json(doc_id, payload)` over a `KVStore` |
| `python/qihse/event_stream.py` | `EventStream`, `EventRecord`, `EventScope`, `Durability` | legacy V1 methods plus authenticated `append_batch`/`read_batch`, `compute_archive_id`/`compute_member_id` |
| `python/qihse/uwp.py` | `UWPServer` (re-exported), `UWPClient`, `UWPContext`, `UWPError` and subclasses (module-level only) | TLS-first UWP client/server |
| `python/qihse/fts.py` | `FTSIndex`, `FTSResult` | `add_document(..., semantic_class=...)`, `search`, `get_semantic_class`, `save`, `load` |
| `python/qihse/fusion.py` | `MultimodalFusion`, `FusionResult` | Hybrid vector + FTS RRF search |
| `python/qihse/neural.py` | `NeuralClassifier`, `KeystoneClass` | `classify(text) -> (class, name, confidence)` |
| `python/qihse/anchor.py` | `AnchorIndex` | `lower_bound`, `search` |
| `python/qihse/hardware.py` | `HardwareProfiler`, `HardwareProfile` | `get_profile()` |
| `python/qihse/controller.py` | `Controller`, `Watch`, `Reply`, the `Controller*Error` hierarchy, and the `MAX_BULK_BYTES`/`MAX_ARRAY_ITEMS`/`MAX_DEPTH` bounds | A synchronous stdlib-only RESP client for the `FEDERATION.*` controller surface, with explicit authentication, a bounded exact parser using the same limits as the C client ([§8.10](#810-controller-c-client--includeqihse_controllerh)), and resumable watches. Verified by `python/tests/test_controller_sdk.py` (59 tests, run by CI's `unittest discover`) |
| `python/qihse/thermal.py` | `get_fleet_telemetry`, `collect_local_telemetry`, `publish_telemetry` | Fleet and node telemetry collection, fan speed, thermal zones, and Redis publishing (re-exported by `python/qihse/__init__.py`) |
| `python/qihse/aimem.py` | `Scope`, `MemoryHit`, `DurableReceipt`, `KnowledgeVersion`, `KnowledgeRelation`, `KnowledgeProvenance`, `DocumentSourceRef`, `ExtendedKnowledgeVersion`, `Handoff`, `QueryHit` | Authenticated, scoped client for the native AIMEM RESP protocol, layered on the §9 `Controller` transport: scoped memory CRUD with durable receipts, evidence-linked knowledge (`CREATE-EX`/`REVISE-EX` incl. the `-SOURCE` document-linked forms and `GET-SOURCE`), provenance fields, handoff claim/label flows, and BM25 cursor queries. Verified by `tests/test_python_aimem_sdk.py` (`make test-python-aimem-sdk`) |

Selected method signatures:

```python
VectorDB.create(path: str, dims: int) -> VectorDB
VectorDB.open(path: str, read_only: bool = False, mmap: bool = False) -> VectorDB
VectorDB.add_vectors(vectors: np.ndarray, ids: list[int] | None = None,
                     metadata: list[bytes] | None = None) -> None
VectorDB.search(query, k: int | None = None, metric=None,
                include_vectors: bool = False, mode=None) -> list[VectorResult]
VectorDB.build_graph(M: int = 16, ef_construction: int = 200) -> None
VectorDB.start_pg_wire(port: int = 5432, bind_address: str = "127.0.0.1") -> bool

KVStore.set(key, value, classification=0, sci_compartment=0, user=None) -> bool
KVStore.get(key, user=None) -> str | None
KVStore(user=native_user).set_batch_durable(records, *, user=native_user) -> bool

EventStream(log_directory, durability=Durability.FDATASYNC, read_only=False)
EventStream.append(topic: str, payload: bytes) -> bool
EventStream.append_record(topic, schema_id, event_id, payload) -> int | None
EventStream.append_batch(scope: EventScope, records, *, user) -> list[tuple[int, bool]]
EventStream.read_batch(scope: EventScope, cursor=0, *, user,
                       capacity=256, max_payload_bytes=4*1024*1024) -> tuple[list[EventRecord], int]
EventStream.compute_archive_id(archive, scan_version, schema_id) -> bytes
EventStream.compute_member_id(archive_id, member_name, scan_version, schema_id) -> bytes

UWPServer.start(port, bind_address, kv=None, vdb=None, doc=None, tsdb=None,
                tls_cert=None, tls_key=None) -> bool
UWPClient.authenticate(username: str, password: str) -> None

get_fleet_telemetry(redis_client=None) -> dict[str, dict]
collect_local_telemetry() -> dict[str, float | str | int]
publish_telemetry(redis_client, telemetry=None) -> None
```

Failure behaviour is exception-based where the native call cannot express the
error as a return value:

- `RuntimeError` when a native handle cannot be created or opened
  (`VectorDB.create`, `VectorDB.open`, `EventStream.__init__`).
- `ValueError` for an invalid argument combination that the native layer would
  not reject explicitly (for example `mmap=True` with `read_only=False`).
- `PermissionError` when a write is attempted on a read-only `EventStream`.
- `UWPAuthError` when `UWPServer.start()` is called while the default operator
  password is still active; `UWPConnectionError` when TLS material is missing or
  the TLS context cannot be created; `UWPPermissionError`,
  `UWPRateLimitError`, `UWPProtocolError` for the corresponding wire responses.

`UWPServer.start()` requires a certificate: either `tls_cert`/`tls_key` or the
`QIHSE_UWP_TLS_CERT`/`QIHSE_UWP_TLS_KEY` environment variables. There is no
default cleartext server path in the SDK.

`python/qihse/core.py` resolves `libqihse.so` from the repository root first
(`os.path.dirname` of the package), then from a list of system install
locations. If your build lives elsewhere, make it discoverable to the dynamic
linker rather than editing the search list.

**Rust controller SDK.** The same controller surface has a Rust port at
`rust/qihse-rs/src/controller.rs`: pure `std` (no Tokio, no unsafe), the
`FEDERATION.*` command wrappers over a bounded RESP parser with the C
client's limits, and a `Watch` type with at-least-once resume (a reconnect
rewinds to the last acked cursor). Its tests live in
`rust/qihse-rs/tests/controller_sdk.rs` and run in CI
(`cargo test --locked --test controller_sdk`). The compatibility SDKs under
`sdks/` are a separate, older surface — see
[§12](#12-known-gaps-and-unverified-areas).

---

## 10. Protocol compatibility

Compatibility surfaces are implemented inside QIHSE. Presence is not a claim of
byte-for-byte upstream equivalence; validate the commands your application
actually depends on.

| Protocol | Implementation | Notes |
|---|---|---|
| RESP2 / RESP3 | `src/spinnaker/qihse_resp_engine.c` | Redis-compatible command set plus `FEDERATION.*` and authenticated `DIRECTEYE.*`; see [§10.3](#103-resp-cluster-mutation-authorization-and-fts-scopes) for cluster authorization and FTS scope rules, and [§10.4](#104-directeye-authenticated-resp-commands) for canonical records/feed |
| PostgreSQL wire | `src/spinnaker/qihse_pg_wire.c` | Simple and extended query flows, transactions, virtual catalogs |
| MongoDB wire | `src/spinnaker/qihse_mongo_wire.c` | BSON, CRUD, query operators, aggregation pipeline, admin commands |
| Bolt / Cypher | `src/spinnaker/qihse_bolt.c`, `src/tractable/qihse_cypher_*.c` | Bolt 4.x handshake, PackStream, message flow |
| HTTP / REST | `src/spinnaker/qihse_http_api.c` | Route registration and JSON responses |
| Elasticsearch-style | `src/spinnaker/qihse_es_api.c` | Document/search/aggregation paths |
| ClickHouse-style | `src/spinnaker/qihse_clickhouse_http.c` | Analytical query and ingestion |
| InfluxDB-style | `src/spinnaker/qihse_influx_api.c` | Line protocol and InfluxQL-oriented paths |
| UWP (native) | `src/spinnaker/qihse_uwp.c`, `src/spinnaker/qihse_uwp_secure.c` | Unified Wire Protocol; TLS 1.3 required by default |
| RESP ↔ UWP bridge | `QIHSE_UWP_TARGET_RESP` (0x0F) | A UWP packet can execute any RESP command for an explicit principal |

### 10.1 The `FEDERATION.*` command surface

`FEDERATION.*` is restricted to the system tenant; a tenant principal receives
`NOPERM`. The following 80 subcommands are dispatched by
`qihse_resp_handle_federation()` (static) in `src/spinnaker/qihse_resp_engine.c` and were
enumerated from that function, not from a design document:

```
STATUS  STATE
NS.REGISTER  NS.UNREGISTER  NS.LIST  NS.PAGE  NS.WRITABLE
EVENT.APPEND  EVENT.REPLAY  EVENT.LENGTH
WATCH.OPEN  WATCH.NEXT  WATCH.ACK  WATCH.RESUME
OBJECT.CAS  OBJECT.GET
EPOCH.NEXT  EPOCH.CURRENT
LEASE.ACQUIRE  LEASE.READ  LEASE.RENEW  LEASE.RELEASE
MANIFEST  CONFLICT.LIST  CONFLICT.RESOLVE
GROUP.CREATE  GROUP.LIST  GROUP.SHOW  GROUP.ADD  GROUP.REMOVE  GROUP.ADVANCE
NODE.LIST  NODE.SHOW  NODE.ENROLL  NODE.APPROVE  NODE.REVOKE
SCOPE.LIST  SCOPE.CHECK  SCOPE.DEFAULTS
GOSSIP.STATUS
TRUST.STATES  TRUST.ADMISSION  TRUST.SET
SECURITY.IFACES  SECURITY.OBSERVE  SECURITY.AUDIT
SECURITY.PROFILE.GET  SECURITY.PROFILE.SET  SECURITY.NET.GET
BUILD.CREATE  BUILD.SHOW  BUILD.TRANSITION  BUILD.LIST  BUILD.STATES
PKG.MODES  PKG.SET  PKG.GET
BUILDER.CAP  BUILDER.SHOW
PROV.NODE  PROV.SHOW  PROV.EDGE  PROV.TRACE  PROV.IMPACT
SUPPLY.SBOM  SUPPLY.SBOM.GET  SUPPLY.VULN  SUPPLY.VULN.COUNT
SUPPLY.SNAPSHOT  SUPPLY.SNAPSHOT.LIST
SCHEMA.CHECK  SCHEMA.MIGRATE  SCHEMA.PROGRESS  SCHEMA.STATUS
SNAPSHOT.CREATE  SNAPSHOT.SHOW  SNAPSHOT.VERIFY
REJOIN.STEPS  REJOIN.STATUS
METRICS
```

`FEDERATION NS.PAGE <cursor> [COUNT <n>]` is a separate, authenticated namespace
continuation; it does not change `NS.LIST`. The RESP result is
`[decimal_cursor, [name, consistency, authority_uuid, local_authority, ...]]`
with four flat fields per namespace. Start at `0`; `0` in the reply ends the
page chain. `COUNT` is 1–64 (default 64), and a continuation must retain its
original count. Names are lexical; only authorized `fedns:` key metadata is
scanned before at most 64 bounded (128-byte) value reads. Visible malformed or
oversized registry values refuse the entire page, without partial output.
Cursors are random, one-use, session/principal/permission/count/store-bound,
expire after 60 seconds, and invalidate after a store change, an earliest key
expiry, or reauthentication. A page is bounded to 64 entries and under 64 KiB
of RESP framing; metadata work is capped at one million authorized keys per
page. This is a bounded per-seed page, **not** a fleet-wide namespace census.

`FEDERATION.METRICS` renders the label-bounded metric set; `FEDERATION.REJOIN.STEPS`
returns the ordered reconciliation sequence; `FEDERATION.STATUS` returns the
status object described in [§1.2](#12-f1--consistency-classes-namespaces-status).

### 10.2 The `FABRIC.*` command surface

The AI compute fabric dispatches over RESP as well. `FABRIC.CAPS` and
`FABRIC.RESULT` are refused outside the system tenant. Enumerated from
`src/spinnaker/qihse_resp_engine.c`:

```
FABRIC.CAPS                                  cluster capability map
FABRIC.SUBMIT [<type>] <min_isa> <need_npu> <payload>
FABRIC.RESULT <job-id>                       read a job record
```

`FABRIC.CAPS` prefers the durable capability record
([§1.7](#17-w24--durable-node-capability-records-federationnodeuuid)) and falls
back to the live in-memory hint, reporting `src=durable` or `src=hint` so a
caller can tell them apart.

`FABRIC.SUBMIT` executes **locally only**. The four job types named in
[ai_fabric.md](architecture/ai_fabric.md) are `embed` and `keystone-ingest`
(executors exist) and `inference` and `index-build` (REFUSED with
`job type not implemented` rather than accepted and ignored). A job whose
best-fit node is another node is recorded `queued` with the chosen target and
never runs — recorded as queued rather than done so the record does not claim a
dispatch that did not happen. Both gaps are recorded in
`tests/gold/pack.v1.gold` under the `ai-fabric` area. Job records live at
`fabric:job:<job-id>` and are what `FABRIC.RESULT` returns. Verified by
`tests/test_fabric_jobs.c` (`make test-fabric-jobs`) and the `fabric-job-model`
gold workload.

### WALCKPT checkpoint journal (opt-in, not deployed)

`qihse_resp_server_config_t` in `include/qihse_resp_wire.h` enables the opt-in authority using `wal_checkpoint_root` (existing owner-private `0700` directory); unset root disables the endpoint. The retired scope/machine/id fields must be NULL. Each explicitly enrolled canonical identity has a SHA-384-named private `0700` child with its existing `0600` journal format; HEAD, ADVANCE and FENCE never create children. Configuration without authentication is rejected; network commands require QKP protection plus a live authenticated system Operator with full classification/SCI and `SECURITY_ADMIN` scope. The authenticated in-process RESP dispatcher has the same principal gate.

`WALCKPT HEAD <scope> <machine> <wal_id_hex>` returns `[UNKNOWN,null,null]` without enrolling, or `[ENROLLED_EMPTY|ACCEPTED,canonical_head_hex,last_operation_hex]`. `WALCKPT ADVANCE <scope> <machine> <wal_id_hex> <expected_head_hex> <next_head_hex> <operation_id_hex> <descriptor_bytes>` returns `[ADVANCED|REPLAY,next_head_hex]` only on journal-confirmed durability; expected/next are canonical SHRINK SHA-384 head bodies (not digest strings), and descriptor bytes contain 1–64 ordered 81-byte entries. `WALCKPT ADMIN ENROLL <genesis_head_hex>` and `WALCKPT ADMIN FENCE <scope> <machine> <wal_id_hex> <higher_epoch_decimal>` are explicit privileged mutations; no read or advance self-enrolls. Denials and journal errors disclose no protected head. See `docs/WAL_CHECKPOINT_JOURNAL_MIGRATION.md` for required client rebuild and export pairing; no daemon deployment or production SHRINK routing is included.

### 10.3 RESP cluster mutation authorization and FTS scopes

All RESP cluster topology mutations require an active authenticated system
Operator: `MEET`, `ADDSLOTS`, `DELSLOTS`, `SETSLOT`, `REPLICATE`, `FAILOVER`,
`FAILOVER.RESUME`, `MOVESLOTS`, and `RECLAIM`. Read-only cluster queries such as
`SLOTS`, `NODES`, `INFO`, `MYID`, and `KEYSLOT` do not use that mutation gate.
Authentication-disabled and missing/inactive identities fail closed.

Default FTS commands use a separate in-memory projection for each authenticated
tenant. `FTS.BUILD <glob>` intersects the requested glob with that tenant's
allowed key scope; `FTS.SEARCH <query> [limit]` searches only the same tenant's
projection. The system-domain projection uses the configured `config.fts` index;
legacy `FTS.SAVE` and `FTS.LOAD` remain system-Operator-only. Tenant-default
projections are in-memory.

`FTS.BUILD <glob>` is a full rebuild, not an incremental/resumable operation;
it replies with a RESP integer containing the number of indexed documents.
Each build replaces the previous projection. The current implementation caps a
build at 100,000 documents and 1 MiB of text per document. If the document cap
is reached, the integer is the indexed count only: the protocol does not expose
a completion flag, total matching count, remaining count, or resume cursor, so a
count at the cap does not prove that every matching key was indexed.

An application scope must be registered in `qihse_resp_server_config_t` via
`fts_namespaces` with a tenant ID, canonical name, and allowlisted key glob.
Commands are `FTS.BUILD.APP <name>`, `FTS.SEARCH.APP <name> <query> [limit]`,
`FTS.SAVE.APP <name>`, and `FTS.LOAD.APP <name>`. The request cannot supply or
widen the registered glob. Each `(tenant, name)` has independent index state and
artifacts; sidecars bind the tenant, canonical name/digest, generation, and
index digest. Startup APP autoload uses only the explicitly configured
`fts_autoload_principal`, and restores only that tenant's registered scopes
(except a configured system Operator, who may restore the server's explicitly
registered scopes).

The server copies and validates each `qihse_resp_fts_namespace_config_t`
(`tenant_id`, `canonical_name`, `allowlisted_key_glob`) from
`qihse_resp_server_config_t.fts_namespaces` at creation; the caller retains
ownership of the input array and strings. The installed
`include/qihse_resp_fts_namespace.h` helpers expose bounded registry creation,
registration/resolution, default/registered key-scope checks, and safe
scope-derived artifact paths. Names, globs, and artifact identity are trusted
startup configuration, never request data.

Verified by `tests/test_resp_cluster.c` (`make test-resp-cluster`),
`tests/test_fts_persist_adapter.c` (`make test-fts-persist-adapter`), and
`tests/test_resp_hybrid.c` (`make test-resp-hybrid`).

### Replicated-key convergence status

The node-local replicated-key registry is managed with `REPL.MARK <glob>`,
`REPL.MARKS`, and `REPL.UNMARK <glob>`. `REPL.STATUS` returns an array of bulk
text lines: one `glob ...` line per marked pattern and one `peer ...` line per
configured peer. The glob line reports its source (`flag` or `runtime`), local
record count, and local-only/orphaned count. Peer lines report the peer address,
last successful sync time (`-1` if none), pull count, divergent-record count,
and whether the last sync succeeded. These are counts and timestamps, not
record digests or an explicit replication-lag measurement; the protocol also
does not return a separate missing-record total. `REPL.PULL <glob> <host:port>`
returns the number of records pulled. Missing records are repaired by the
anti-entropy path; conflicting values and local-only records are reported, not
automatically overwritten or deleted by that path.

For a point-in-time inventory of a CT range owner, a full-ceiling SYSTEM
Operator may use `OWNER.SNAPSHOT.BEGIN`, `OWNER.SNAPSHOT.READ <offset>
<length>`, and `OWNER.SNAPSHOT.END` on one authenticated session. BEGIN returns
`[byte_length, source_change_seq]`; READ returns at most 512 KiB and must stay
on the same session. The result contains locally owned live rows plus
node-local rows, with their normal KV snapshot metadata. BEGIN requires an
admitted CT owner and refuses the whole snapshot if any row is outside the
Operator's clearance/SCI. The immutable snapshot's sequence watermark is
captured with its bytes; once begun, READ and END can finish even if CT
admission changes while the snapshot is streamed. These commands do not
require or change `REPL.MARKS` or replication cursors. The inventory omits
tombstones and expired rows, so it supports current live-state comparison; it
is not a cross-node deletion-history backup. It is available only when the
server is a configured CT range owner with a usable CT source.

On the currently published RESP server, `INFO` reports storage-index state via
`qihse_sst_live_files` and `qihse_sst_index_degraded`; it does not expose a
structured health object, FTS projection freshness, partial-hydration state, or
failed-seed details. Acknowledged-write read-back and cold-restart recovery are
not separate RESP commands or status fields.

Implementation sequencing for these RESP gaps is tracked in the repository-root
`deps.json`; inspect it with `python3 tools/qihse_deps.py list` or `order`. This
is an engineering dependency graph, not part of the RESP protocol. Namespace
isolation is complete; resumable indexing depends on it, convergence reporting
depends on acknowledged-write recovery coverage, and degraded-health reporting
depends on the indexing and convergence signals.

### 10.4 DIRECTEYE authenticated RESP commands

These commands use the active authenticated QIHSE session (normally sealed by
QKP). Tenant, classification, and SCI are derived from QIHSE identity state;
there is no caller-supplied tenant argument or HTTP identity substitute. They
are separate from `KEYSTONE.FEED.*`, which remains the analysis-artifact feed.

```text
DIRECTEYE.RECORD.GET <record_id>
DIRECTEYE.RECORD.SEARCH <literal-keyword> <after-record-id-or-empty> <limit>
DIRECTEYE.RECORD.MUTATE <lowercase-operation-uuid> <record_id> UPSERT <expected-source-seq> <record-json-object>
DIRECTEYE.RECORD.MUTATE <lowercase-operation-uuid> <record_id> DELETE <expected-source-seq>
DIRECTEYE.FEED.READ <after-cursor> <limit>
DIRECTEYE.FEED.ACK <cursor>
```

`record_id` is 1–128 ASCII characters from `[A-Za-z0-9._-]`; operation IDs
are canonical lowercase UUIDs. UPSERT with expected sequence 0 requires an
absent row; nonzero is exact compare-and-swap. DELETE requires a live row and
its exact nonzero sequence. Mutation returns `[source_generation, outbox_cursor]`;
retries must reuse the same UUID and bytes. Conflicting UUID reuse fails.
GET returns `[source_sequence, tombstone, record_json_or_nil]`. Missing/expired
and unauthorized rows are indistinguishable (`[0,0,nil]`); an authorized retained
tombstone returns its source sequence, tombstone flag, and nil payload.

SEARCH returns `[next_record_id, count, record_id, ...]`, sorted by ASCII
record ID. The empty cursor starts from the beginning; subsequent calls pass
the returned `next_record_id` (exclusive). An empty page retains the supplied
cursor; fewer than `limit` IDs means the current traversal is exhausted. Limit
is 1–32; the nonempty UTF-8 literal keyword is at most 128 bytes, matched
case-sensitively as a substring of live canonical JSON, not tokenized or
semantically ranked. Only the authenticated principal's tenant namespace and
rows authorized by its classification/SCI are searched, and only IDs are
returned; GET retrieves each authorized payload. Provisioned KEYSTONE feed
index identities and the AIMEM service identity cannot use SEARCH; the new
command does not expand either service's capabilities. Pagination is not a
snapshot: concurrent mutations may change later pages. This is a key-index-assisted
bounded-result scan of canonical QKV8 rows, **not** an inverted full-text or
semantic index; see [DIRECTEYE search upgrade](DIRECTEYE_SEARCH_UPGRADE.md).

FEED.READ is limited to the provisioned read-only index identity and returns
`[next_cursor, count, cursor, event_json, ...]`, with at most 128 events per
page. Each event carries the source generation, outbox cursor, commit time,
record key, tenant, classification, SCI, mutation, and bounded record payload
(or tombstone). FEED.ACK is identity-scoped, durable, and monotonic. Publish and
verify the KEYSTONE generation before acknowledging its cursor. There is no
HTTP canonical-write facade or raw-store bypass in this contract.

Focused tests: `make test-directeye-outbox` and `make test-directeye-resp`
cover durable mutation/retry/conflict/tombstone/recovery, authenticated QKP
record read/write, tenant-bound canonical search and its low-clearance and
cross-tenant denial paths, identity-filtered feed, and ACK.

---

## 11. Configuration knobs

Environment variables read by `getenv()` in production code. Benchmark-only
knobs (`QIHSE_BENCH_*`) are omitted, and so are the standard environment
variables the tree consults rather than defines (`TMPDIR` for the replication
staging area in `src/spinnaker/qihse_repl.c`, `HOME` for the vector-DB default
configuration location in `src/broad_oak/qihse_vector_db.c`).

The inventory below was enumerated from the tree with
`getenv("...")` over `src/`, `core/`, `persistence/`, `memory/`, `backends/`,
`tools/`, `python/` and `sdks/`: 43 distinct names, of which 38 are QIHSE knobs
listed here, 3 are benchmark-only (`QIHSE_BENCH_DATASET`,
`QIHSE_BENCH_SWEEP`, `QIHSE_BENCH_TRINARY_SCORE`) and 2 are the standard
variables named above. Two further variables are listed because the Python SDK
reads them, through `os.environ` rather than `getenv()`:
`QIHSE_UWP_TLS_CERT` and `QIHSE_UWP_TLS_KEY`.

### 11.1 Storage and paths

| Variable | Read by | Purpose |
|---|---|---|
| `QIHSE_DATA_DIR` | `src/black_hole/qihse_kv_store.c`, `core/qihse_audit.c`, `tools/qihse_redis_server.c` | Base directory for persistent data |
| `QIHSE_CONF_FILE` | `src/broad_oak/qihse_vector_db.c` | Vector DB configuration file |
| `QIHSE_KEY_DIR` | `persistence/qihse_pqc_crypto.h` | Key directory used by the PQC helpers |
| `QIHSE_KEYS_DIR` | `tools/qihse_keygen.c` | Output directory for `qihse_keygen` |
| `QIHSE_FABRIC_INDEX_DIR` | `src/spinnaker/qihse_fabric_index.c` | KEYSTONE fabric index directory |
| `QIHSE_KEYSTONE_LIB` | `src/spinnaker/qihse_fabric_index.c` | Path to the KEYSTONE shared library |
| `QIHSE_GEOIP_DIR` | `src/broad_oak/qihse_quantum_defense.c` | GeoIP MMDB directory |

### 11.2 Security and authentication

| Variable | Read by | Purpose |
|---|---|---|
| `QIHSE_OPERATOR_PASSWORD` | `core/qihse_auth.c` | Bootstraps the operator instead of `qihse_auth_bootstrap_operator()`. Network services refuse to bind while the default password is active |
| `QIHSE_AUTH_PEPPER` | `core/qihse_auth.c` | Optional server-side pepper mixed into the password HMAC |
| `QIHSE_FIPS_MODE` | `core/qihse_auth.c` | `required` binds base and FIPS providers, validates `fips=yes`, and fails closed if unavailable |
| `QIHSE_PW_ITERATIONS` | `core/qihse_auth.c` | PBKDF2 iteration override; test builds only, and downgrades below the production floor are rejected |
| `QIHSE_ALLOW_DESTROY_OPERATOR` | `core/qihse_auth.c` | Permits destroying the operator principal |
| `QIHSE_UWP_ALLOW_INSECURE` | `src/spinnaker/qihse_uwp_secure.c` | Explicit opt-in to cleartext/legacy UWP transport |
| `QIHSE_UWP_TLS_CERT`, `QIHSE_UWP_TLS_KEY` | `python/qihse/uwp.py` | Certificate and key used by `UWPServer.start()` when no explicit arguments are given |
| `QIHSE_DISABLE_PQC` | `core/qihse_audit.c` | Disable post-quantum container crypto |
| `QIHSE_ENFORCE_INTEGRITY`, `QIHSE_SKIP_INTEGRITY` | `persistence/qihse_container.c` | Container integrity enforcement / explicit skip |
| `QIHSE_SKIP_OPTIONAL_SECTIONS` | `persistence/qihse_vector_store.c` | Skip optional sections when loading a vector store |

### 11.3 Networking and cluster

| Variable | Read by | Purpose |
|---|---|---|
| `QIHSE_UWP_REUSEPORT` | `src/spinnaker/qihse_uwp.c`, `src/spinnaker/qihse_uwp_secure.c` | Enable `SO_REUSEPORT` on the UWP listener |
| `QIHSE_XDP_IFACE`, `QIHSE_XDP_OBJ` | `src/spinnaker/qihse_uwp.c`, `src/spinnaker/qihse_uwp_secure.c`, `src/networking/qihse_af_xdp.c` | AF_XDP interface and object file |
| `QIHSE_BRAIN_WORKERS` | `src/spinnaker/qihse_cluster_brain.c` | Brain observe-pass worker count (default `min(cores, 8)`) |

### 11.4 Engines, memory, and CPU paths

| Variable | Read by | Purpose |
|---|---|---|
| `QIHSE_VDB_MAX_MEMORY_BYTES` | `src/broad_oak/qihse_vector_db.c` | Vector DB memory budget |
| `QIHSE_SEARCH_DEFAULT_K` | `src/broad_oak/qihse_vector_db.c` | Default result count |
| `QIHSE_CACHE_MAX_ENTRIES` | `src/broad_oak/qihse_vector_db.c` | Query cache capacity |
| `QIHSE_GRAPH_M`, `QIHSE_GRAPH_EF_CONSTRUCTION` | `src/broad_oak/qihse_vector_db.c` | HNSW build parameters |
| `QIHSE_MEMORY_HOT_THRESHOLD`, `QIHSE_MEMORY_COLD_THRESHOLD`, `QIHSE_MEMORY_MAINTENANCE_INTERVAL` | `src/broad_oak/qihse_vector_db.c` | Memory-maintenance thresholds and cadence |
| `QIHSE_HPU_CACHE_MB` | `memory/src/qihse_uma.c` | HPU cache size |
| `QIHSE_CRC16_BACKEND` | `src/spinnaker/qihse_crc16.c` | CRC16 implementation selection |
| `QIHSE_CRC32C`, `QIHSE_CRC_THREADS`, `QIHSE_PARALLEL_CRC` | `persistence/qihse_container.c`, `persistence/qihse_vector_store.c` | Checksum backend and parallel CRC tuning |
| `QIHSE_ENABLE_AMX`, `QIHSE_ENABLE_AVX512`, `QIHSE_ENABLE_AVX_VNNI`, `QIHSE_FORCE_FULL_FEATURES` | `backends/cpu/qihse_cpu_detect.c` | Force or disable specific CPU execution paths |

### 11.5 Persistence key prefixes

Federation and operations state is namespaced inside the caller's KV store:

| Prefix | Owner |
|---|---|
| `fedns:` | namespace registry |
| `fedreq:` | idempotency ledger |
| `fedconf:` | conflict objects |
| `fedobj:` | CAS-managed objects |
| `fedepoch:` | per-node fencing counters |
| `fedlease:`, `fedleasereq:`, `fedleaseres:` | leases, request index, fencing high-water mark |
| `fedgrp:` | replication groups |
| `fednode:` | node identity records |
| `federation/node/<uuid>` | durable node capability records ([§1.7](#17-w24--durable-node-capability-records-federationnodeuuid)) |
| `fedreplay:` | gossip replay windows |
| `federation` | journal topic in the event stream |
| `schema/migration:`, `schema/progress:` | schema evolution |
| `snapshot/manifest:` | snapshot manifests |
| `rejoin/state:` | resumable rejoin progress |
| `security/runtime-profile:<service>:<version>` | runtime hardening profiles |
| `security/runtime-network-profile:<service>:<version>` | network exposure profiles |
| `security/audit/<node>/<service>/<hlc>` | self-audit evidence records |
| `aimem:` | AI memory records (FTS-indexed) |
| `aimemv:<id>` | AI memory embedding vectors, bound to the embedder name that produced them |
| `t:<tenant>/aimem-knowledge:<uuid>` | Bounded `QHK1` immutable knowledge-version chain; classification and SCI remain in KV metadata |
| `fabric:ingest:<job-id>` | fabric artifacts indexed through KEYSTONE |
| `fabric:job:<job-id>` | fabric job records, and the result `FABRIC.RESULT` returns |

---

## Explicit replication peers (QKP/RESP)

`qihse_qkp_replication_peer_t` (`qihse_qkp.h`) contains `node_id` and
`dsa_pub_path`. `qihse_qkp_server_negotiate_with_replication_peers(fd, cfg,
peers, count, out)` accepts up to `QIHSE_QKP_MAX_REPLICATION_PEERS` (16)
additional exact signed node-ID/ML-DSA-87 key pairs, without widening general
trust. The original three-argument `qihse_qkp_server_negotiate` and configuration
layouts are unchanged. `qihse_qkp_session_is_replication_peer_any(session,
peers, count)` requires a replication-authorized server-side handshake and an
exact matching pin; client, general-trust, administrator and migration sessions
do not acquire replication authority merely by matching a supplied list.

Before the first listener startup, call
`qihse_resp_server_add_replication_peer(server, node_id, dsa_pub_path,
authenticated_grantor)` (`qihse_resp_engine.h`). It returns `bool`, deep-copies
strings, rejects conflicting keys for the same ID (including the legacy pin),
and requires an active SYSTEM Operator whose clearance, SCI and privilege
ceiling cover the configured active SYSTEM non-Operator replication principal.
NULL, forged, revoked or low-privilege grantors fail closed. Added peers share
that same service principal and its row-level authorization, not Operator or
migration permissions. Each peer's durable checkpoints retain its actual ID.
Ordinary Operator `AUTH` does not authorize the replication data plane.

The daemon accepts repeatable `--replication-allowed-peer NODE_ID PUB_FILE`
(maximum 16), only with authenticated startup Operator configuration. For
example, an owner retaining its legacy `replica-t320` pin can explicitly add
`--replication-allowed-peer replica-t420 ./keys/t420-dsa-pub.pem`; no identity
copying or general trust-anchor changes are needed. The legacy single-peer
options and receiver upstream pin remain unchanged. Regression coverage:
`make test-replication-multi-peer` (real QKP crypto and negative authorization).

## 11a. 2026-09-26/28 round — new public APIs

These landed with the improvement pass; each carries its own tests (named
below) and is wired into the `make test` aggregate.

| API | Header | What it does | Test |
|---|---|---|---|
| `qihse_uwp_dispatch_streaming()` | `qihse_uwp.h` | In-process UWP dispatch that routes SQL/TXN/GRAPH2/INDEX/SCHEMA/REPL/POOL to the REAL dispatchers with the caller's write callback (row/status streams reach the adapter instead of being dropped). NULL user on non-AUTH targets refused, as `qihse_uwp_dispatch`. | `test_bolt_result_visibility` in `tests/test_bolt.c` |
| `qihse_qkp_get_counters()` + `qihse_qkp_counters_t` | `qihse_qkp.h` | Process-wide QKP1 handshake/traffic counters: per-side negotiation success, categorized rejections (cleartext/malformed/identity/crypto/replay), sealed-frame seal/unseal/failure. | `test_pqc_handshake` scenario 9 |
| `qihse_federation_node_identity_read()` | `qihse_federation.h` | Read an enrolled node's identity record (public key, trust state, fingerprint) by UUID. No trust filtering — the caller decides policy. | `test_bus_signed_ops` (s1–s4) |
| `qihse_bus_msg_signed_class()` | `qihse_cluster_bus.h` | Predicate: which bus frame classes carry ML-DSA signature trailers (SLOT/NODE/GROUP updates). | `test_bus_signed_ops` |
| `qihse_cluster_bus_set_require_signed_ops()` | `qihse_cluster_bus.h` | Hardened receive policy: refuse unsigned signed-class ops frames. | `test_bus_signed_ops` (s4) |
| `qihse_federation_ca rotate-node` (CLI) | `tools/qihse_federation_ca.c` | Issue a successor node identity and revoke the predecessor onto the CRL in one step; fail-closed on partial failure. | verified live; composition of tested issue/revoke paths |

Protocol changes in the same round:

- **Joint consensus** in the scoped consensus module: `qihse_consensus_propose_joint()` — two-phase C_old,new bulk membership transitions with a dual-majority quorum (majority of C_old AND of the current fold) and a survivor rule against mid-joint stranding. Tests j1–j4 in `tests/test_consensus.c`.
- **Signed bus ops frames**: SLOT/NODE/GROUP updates carry an ML-DSA-87 trailer verified against the signer's ENROLLED identity (algorithm of record from the enrollment, never a wire-claimed byte). Daemon flags: `--node-key PATH`, `--require-signed-ops`. Ordinary signed datagrams allow the full 8,192-byte payload plus header and signature trailer (12,860 bytes total); persisted CT1 promotion certificates retain their separate 8,192-byte envelope limit.
- **Lease wire TTL contract**: FEDERATION LEASE.ACQUIRE/RENEW take a TTL in ms from the server's now (default `QIHSE_FEDERATION_LEASE_DEFAULT_TTL_MS`, 60s); the server stores the absolute expiry. The core APIs remain absolute.
- **Audit fork safety**: `pthread_atfork` handlers fence the audit signer around fork and restart it in the child — a forked process no longer inherits frozen audit mutexes.

## 11b. W7 CITADEL-substrate round — new public APIs

Every row carries its own tests, wired into the `make test` aggregate and
the gold pack (`make test-gold`).

| API | Header / Module | What it does | Test |
|---|---|---|---|
| `qihse_consensus_member_role_t` + weights, `qihse_consensus_propose_membership_role()` | `qihse_consensus.h` | VOTER/WITNESS/LEARNER roles and per-member u16 voter weights; weighted-majority quorum in commit, elections and liveness; a learner weighs 0, never campaigns, never grants votes. Zero-filled arrays = weight-1 voters, so every pre-W7 config/record decodes unchanged. | `make test-consensus` (roles/learner/witness suites) |
| Baseline-drift fail-closed (`B` record line) | `qihse_consensus.c` | Record creation pins a digest of the baseline membership (members/roles/weights); an open() with a drifted baseline refuses before any log replays. Pre-W7 files carry no B line and are tolerated. | `make test-consensus` (`test_baseline_drift`) |
| `qihse_federation_snapshot_xfer_*` (QSX1) | `qihse_federation_snapshot_xfer.h` | Chunked, resumable transfer of a sealed backup-container v3 over the verified replication transport; per-chunk CRC, atomic resume sidecar, container-signature authority. | `make test-snapshot-xfer` |
| `QIHSE_FEDERATION_MUTATION_TOMBSTONE` + `qihse_federation_journal_append_tombstone()` | `qihse_federation.h` | Delete events in the F2 journal envelope (reserved flags bit — no on-disk format change); generation-gated so deletes order against upserts. | `make test-federation-ingest` |
| `qihse_federation_ingest_*` | `qihse_federation_ingest.h` | The §5.2 consumer contract: `boot(C)` exact-cursor snapshot handshake, snapshot-seeded generation gates, event-id dedup ring, tombstone lifecycle reset, at-least-once/idempotent apply, fail-closed checkpoints. | `make test-federation-ingest` |
| Controller QKP config (`qkp_*` fields) | `qihse_controller.h` | The C controller performs the CNSA 2.0 handshake at connect and runs sealed frames on both I/O paths — cleartext is never used; a failed handshake fails the connect. | `make test-controller-qkp` |
| `Controller(qkp_identity_dir=…)` / `python/qihse/qkp.py` | `python/qihse/controller.py` | Python SDK over QKP1: ctypes bindings drive the library handshake on the caller's fd (the library is the only crypto); sealed-socket shim keeps the bounded parser unchanged. | `make test-controller-qkp` (Python 3/3) |
| `INTROSPECTION.QKP / .BUS / .CRL / .RECORD.META` | RESP engine | System-domain-gated operator observability: QKP rollout counters, bus traffic counters incl. signed-ops verdicts, CRL snapshot state, and per-record classification/SCI/expiry/flags via a KV getter returning only metadata with the IDENTICAL clearance gate as value reads (miss/expired/not-cleared indistinguishable — no classification oracle; authorized values are still materialized internally). | `make test-browser` (36 checks) |
| `qihse_kv_meta_user()` + `qihse_kv_record_meta_t` | `qihse_kv_store.h` | The metadata-returning getter behind RECORD.META; authorization precedes guarded payload reads, but authorized values are still internally materialized. | `make test-browser` |
| `KEYSTONE.FEED.OPEN [prefix] [cursor]` | RESP engine | The §5.1 snapshot-bootstrap handshake in one round trip; the cursor is an END-of-record position from STATUS/ACK (positional grammar — a lone cursor argument would be read as a prefix filter). | `make test-keystone-feed-wire` |
| `Controller.keystone_feed_open()` → `KeystoneFeed`/`FeedEvent`/`FeedStatus` | `python/qihse/controller.py` | Typed Python access to the 16-field §4 change-feed envelope with ack/resume/status. | `make test-keystone-feed-wire` (15 checks) |
| `qihse_backend_busy_microseconds_total{backend}` | RESP engine telemetry | Cumulative wall time each engine backend spends inside command dispatch (atomic u64 µs at the same chokepoint as backend_queries_total) — utilization is busy time, not dispatch share. | `gold_backend_busy` in the gold pack |
| `qihse_hash_index_bytes()` / `qihse_index_manager_bytes()` | `qihse_hash_index.h` / `qihse_index_manager.h` | Non-vector index byte accounting: the save-format accounting (struct + header words + capacity × slot_stride) per hash index, summed read-locked across the manager's list. | `gold_index_bytes` in the gold pack |
| `./qihse browse` (operator browser) | `python/qihse/browser/` + `dashboard/` | Web dashboard + loopback bridge: operator-context default (no login wall, FIDO-touch-gated actions) or per-principal 2FA mode; records census, cluster/federation views, guarded action allowlist; `--dump` headless mode; `--qkp-*` sealed transport. | `make test-browser` + `make test-browser-unit` |

## 12. Known gaps and unverified areas

Stated plainly rather than omitted:

**Live owner-backup status (2026-11-11):** revision `8a8593e` permits online
backup when CT2 transfer history is terminal (source committed, target activated
or target aborted). An active fence or import remains refused. Authenticated
exports from all three live owners passed offline container verification;
T420's export also restored into an isolated store with 8,858 authorized rows,
matching its live count. The SDK now reports bounded server error replies from
`OWNER.SNAPSHOT.BEGIN BACKUP` rather than masking them as invalid manifests.
See the [deployment record](validation/cluster_range_groups_20261110.md#live-owner-backup-repair--2026-11-11).

1. **Backup writer — implemented.** An earlier revision of this list (and of
   the ROADMAP) said the writer that produces the referenced data was not
   written. The writer and reader exist in `src/federation/qihse_backup.c`,
   are declared in `include/qihse_backup.h`, are exported by `libqihse.so`, and
   are verified by `tests/test_federation_backup.c`, `tests/test_backup_auth.c`
   and `tests/test_incremental_export.c`, all part of the default `make test`
   list. The *whole-store* surface in `src/tractable/qihse_backup.c` is no
   longer a stub either — see [§2.3](#23-snapshot-backup--includeqihse_backuph).
2. **Backup authentication — implemented.** The container is signed: the v3
   form's ML-DSA signature covers the whole header (manifest checksum, data
   and WAL digests, signer identity/algorithm inside the signed region), the
   signer is re-checked against the enrolled identity at restore/verify time,
   and v1/v2 are retired with wrong-version refusals. The residual boundary
   is the deliberate `QIHSE_SCOPE_SECURITY_ADMIN` override, which skips only
   the signature gate. Verified by `tests/test_backup_auth.c`. See
   [§2.3](#23-snapshot-backup--includeqihse_backuph).
3. **Federation consensus — implemented, and still not called Raft.**
   `include/qihse_consensus.h` / `src/federation/qihse_consensus.c` implement
   the leader/term/log/commit/snapshot/membership mechanics for one scoped
   group ([§8.9](#89-scoped-consensus--includeqihse_consensush)), verified by
   `tests/test_consensus.c` (20 deterministic scenarios, `make test-consensus`).
   The name is deliberately not Raft and the header's stated absences (joint
   consensus, pre-vote, leadership transfer, leader-lease reads) still hold.
4. **The `qihse_raft` module is separate and untested.** `include/qihse_raft.h`
   and `src/spinnaker/qihse_raft.c` implement a Raft-shaped state machine
   (election timeout, AppendEntries handling, ML-DSA-signed WAL entries) with no
   test target in `tests/` and no entry in the CI test list. The cluster
   failover path that *is* tested uses `qihse_cluster_failover`, a coordinator
   rather than Raft. Treat the Raft module as unverified. It is unrelated to
   the scoped consensus module of [§8.9](#89-scoped-consensus--includeqihse_consensush),
   which does not use or embed it.
5. **Python federation SDK — implemented.** `python/qihse/controller.py`
   ([§9](#9-python-sdk--pythonqihse)) exposes the `FEDERATION.*` controller
   surface with explicit authentication and the C client's RESP bounds;
   `python/tests/test_controller_sdk.py` (59 tests) runs under CI's
   `unittest discover`.
6. **Rust compatibility SDK — implemented, unverified against the C surface.**
   An earlier revision of this document said `sdks/rust/` contained only
   `Cargo.toml` and `Cargo.lock`. It now contains nine modules under
   `sdks/rust/src/` (`lib.rs`, `client.rs`, `query.rs`, `http.rs`, `mongo.rs`,
   `cdc.rs`, `metrics.rs`, `types.rs`, `error.rs`). There is still no Rust test
   target and no entry in the CI test list for this directory, so the honest
   label for this surface is `partial — status unverified`: the source exists,
   nothing in the tree exercises it. This is the older *compatibility* SDK; the
   federation controller SDK at `rust/qihse-rs/` is separate and IS tested in
   CI (see the end of [§9](#9-python-sdk--pythonqihse)).
7. **Federation transport CA provisioning — external.** QIHSE can create and
   use a federation CA, but certificate provisioning for a real fleet is an
   operator procedure outside the process. The header states this.
8. **Per-connection revocation re-check — implemented.**
   `qihse_federation_tls_session_recheck()` in
   `src/federation/qihse_federation_transport.c` re-reads the peer's
   certificate from the wire, recomputes the fingerprint, and re-runs
   `qihse_federation_peer_verify()` on an established session, refreshing the
   recorded trust on accept. The fabric dispatch executor calls it after a
   frame arrives and before dispatch, so a node revoked or quarantined
   mid-session loses the connection on its next request rather than keeping
   it for the connection's life. Verified by `tests/test_fabric_dispatch.c`
   (`test_session_recheck`: a live session flips to `REJECT_REVOKED` after
   revocation).
9. **`local_node` is currently unused** in
   `qihse_federation_namespace_writable()`; the header reserves it for finer
   authority checks. Passing it is still required for future compatibility.
10. **Failure modes not documented in headers.** A few functions (for example
    `qihse_federation_watch_resume()` and `qihse_schema_progress_set()`) return
    `bool` without stating in the header which condition produces `false`. Their
    behaviour is consistent with the module conventions in
    [Conventions](#conventions), but the specific reject reasons are not
    enumerated in the header.
11. **Detached signature primitives have no direct test — `partial — status
    unverified`.** `qihse_federation_sign()`, `qihse_federation_verify()` and
    `qihse_federation_pkey_sig_alg()` ([§1.6](#16-f5--trust-plane)) are used in
    production paths and are reached indirectly by
    `tests/test_brain_fed_journal.c`, but no test calls them directly.
12. **`FABRIC.SUBMIT` does not dispatch to another node — partial.** The two
    local executors and the refusal path are tested
    (`tests/test_fabric_jobs.c`); remote dispatch and the `inference` and
    `index-build` executors are not built. See
    [§10.2](#102-the-fabric-command-surface) and the `ai-fabric` area of
    `tests/gold/pack.v1.gold`.
13. **The Rust, C and Python compatibility SDKs under `sdks/` are outside this
    reference.** Only `python/qihse/` ([§9](#9-python-sdk--pythonqihse)) is
    enumerated here. `sdks/python/` (native CPython bindings),
    `sdks/c/qihse_libpq.h`, `sdks/c/qihse_mongo_c.h` and `sdks/rust/` exist and
    are not verified by this document.

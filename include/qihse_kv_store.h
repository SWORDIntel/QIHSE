#ifndef QIHSE_KV_STORE_H
#define QIHSE_KV_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "qihse_trinary_trie.h"
#include "qihse_auth.h"
#include "qihse_ct1_recovery_manifest.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle for the QIHSE Key-Value Store. */
typedef struct qihse_kv_store qihse_kv_store_t;
typedef struct qihse_kv_replica_snapshot qihse_kv_replica_snapshot_t;
typedef struct qihse_kv_ct_range_snapshot qihse_kv_ct_range_snapshot_t;

/* CT storage protocol. IDs are stable, printable 1..64-byte configuration
 * identifiers. The 32-byte owner capability is generated or supplied at
 * initialization, persisted, and retrievable only by an active Operator for
 * internal control-plane setup. CT mode is opt-in and persisted. */
#define QIHSE_KV_CT_ID_MAX 64u
#define QIHSE_KV_CT_TOKEN_BYTES 32u
#define QIHSE_KV_CT_MAX_GROUP_RECORDS 4096u
#define QIHSE_KV_CT_LANE_ID_MAX 64u
#define QIHSE_KV_CT_SLOT_BITMAP_BYTES 2048u
#define QIHSE_KV_CT_MAX_LANES 16384u /* one context per possible cluster slot */
#define QIHSE_KV_CT_CERTIFICATE_MAX_BYTES 8192u
typedef struct qihse_kv_ct_writer_scope qihse_kv_ct_writer_scope_t;
typedef struct qihse_kv_ct_proof qihse_kv_ct_proof_t;

typedef enum {
    QIHSE_KV_CT_LANE_AUTH_TRANSFER = 1,
    QIHSE_KV_CT_LANE_AUTH_PROMOTION = 2
} qihse_kv_ct_lane_authority_op_t;

/* Immutable input to the quorum verifier. The reservation fields are required
 * for every proof; final-decision fields are additionally required by cutover
 * and membership mutation. */
typedef struct {
    qihse_kv_ct_lane_authority_op_t operation;
    char transfer_id[QIHSE_KV_CT_ID_MAX + 1u];
    char source_group_id[QIHSE_KV_CT_LANE_ID_MAX + 1u];
    char target_group_id[QIHSE_KV_CT_LANE_ID_MAX + 1u];
    char source_qkp_id[QIHSE_KV_CT_ID_MAX + 1u];
    char target_qkp_id[QIHSE_KV_CT_ID_MAX + 1u];
    char source_generation[QIHSE_KV_CT_ID_MAX + 1u];
    char target_generation[QIHSE_KV_CT_ID_MAX + 1u];
    char successor_qkp_id[QIHSE_KV_CT_ID_MAX + 1u];
    uint8_t slots[QIHSE_KV_CT_SLOT_BITMAP_BYTES];
    uint64_t grant_epoch;
    uint64_t reserve_index;
    uint8_t reserve_digest[32];
    uint64_t final_decision_index;
    uint8_t final_decision_digest[32];
    uint64_t source_cut;
    uint64_t target_cursor;
    uint8_t range_digest[32];
    uint8_t image_digest[32];
    uint8_t certificate_head_digest[32];
    uint8_t promotion_event_digest[32];
} qihse_kv_ct_lane_authority_claim_t;

typedef bool (*qihse_kv_ct_lane_authority_verify_fn)(
    void* context, const qihse_kv_ct_lane_authority_claim_t* claim,
    bool require_final_decision);

typedef enum {
    QIHSE_KV_CT_LANE_SOURCE = 1,
    QIHSE_KV_CT_LANE_RECEIVER = 2
} qihse_kv_ct_lane_mode_t;

/* Per-range CT1 replication context. The lane ID is stable while slot_bitmap
 * changes as ownership transfers; generation identifies one stream epoch. */
typedef struct {
    char lane_id[QIHSE_KV_CT_LANE_ID_MAX + 1u];
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char peer_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    qihse_kv_ct_lane_mode_t mode;
    uint8_t slot_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES];
    uint64_t baseline_row_seq;
    uint64_t baseline_stream_cut; /* CT position at this image, separate sequence domain. */
    uint64_t durable_position;
    uint64_t acknowledged_position;
    uint64_t retained_bytes;
    uint64_t limit_bytes;
    unsigned char baseline_digest[32];
    unsigned char slot_bitmap_digest[32];
    unsigned char certificate_head_digest[32];
    unsigned char certificate_ack_digest[32];
    bool baseline_sealed;
    bool admitted;
    bool promotion_pending; /* Source stream is ready, but mesh FINAL is absent. */
    bool baseline_refresh_needed; /* Cached image no longer matches slot_bitmap. */
} qihse_kv_ct_lane_status_t;

typedef struct {
    char transfer_id[QIHSE_KV_CT_ID_MAX + 1u];
    char lane_id[QIHSE_KV_CT_LANE_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    uint64_t reserve_index;
    uint64_t source_cut;
    bool source_cut_known;
} qihse_kv_ct_lane_staging_candidate_t;

typedef struct {
    bool active;
    uint8_t phase; /* 0 none, 1 reserved, 2 imported, 3 finalized intent */
    bool source_fenced;
    bool target_imported;
    uint64_t source_cut;
    uint64_t target_cursor;
    uint8_t range_digest[32];
    uint8_t image_digest[32];
    qihse_kv_ct_lane_authority_claim_t claim;
} qihse_kv_ct_lane_transfer_status_t;

typedef enum {
    QIHSE_KV_CT_ACTOR_USER = 1,
    QIHSE_KV_CT_ACTOR_EXPIRY = 2,
    QIHSE_KV_CT_ACTOR_REPLICA = 3
} qihse_kv_ct_actor_t;
typedef enum {
    QIHSE_KV_CT_TENANT_EXACT = 1,
    QIHSE_KV_CT_TENANT_SYSTEM_ALL = 2
} qihse_kv_ct_tenant_policy_t;

typedef struct {
    char* key;
    char* value; /* NULL for tombstone */
    uint64_t change_seq;
    uint64_t expire_time_ms;
    uint32_t actor_id;
    uint32_t actor_tenant_id;
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
    qihse_kv_ct_actor_t actor_kind;
    bool tombstone;
} qihse_kv_ct_record_t;

typedef struct {
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    uint64_t stream_position; /* dense committed group ordinal */
    uint64_t first_seq;
    uint64_t last_seq;
    qihse_kv_ct_record_t* records;
    size_t count;
} qihse_kv_ct_group_t;

typedef struct {
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    char successor_id[QIHSE_KV_CT_ID_MAX + 1u];
    uint64_t durable_lsn; /* dense group position, not row change_seq */
    uint64_t oldest_lsn;
    uint64_t acknowledged_lsn;
    uint64_t retained_bytes;
    uint64_t limit_bytes;
    uint64_t baseline_row_seq;
    unsigned char baseline_digest[32];
    bool admitted; /* source reconciled with its pinned successor this process */
} qihse_kv_ct_source_status_t;

typedef struct {
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    uint64_t durable_cursor; /* dense group position */
    uint32_t tenant_id;
    qihse_kv_ct_tenant_policy_t tenant_policy;
    bool baseline_sealed;
    unsigned char baseline_digest[32];
} qihse_kv_ct_receiver_status_t;

/* A thread-bound writer scope lets existing KV mutators called by RESP use
 * the persisted CT owner capability. It is tied to this store and principal;
 * direct calls outside the scope fail closed. The caller must leave on every
 * path before returning to a pooled thread. */
bool qihse_kv_ct_writer_scope_enter(qihse_kv_store_t* store,
    qihse_user_t* principal, const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    qihse_kv_ct_writer_scope_t** out_scope);
void qihse_kv_ct_writer_scope_leave(qihse_kv_ct_writer_scope_t* scope);
/* Call only after releasing any outer server KV lock. Waits for the durable
 * successor ACK covering every mutation issued in this scope, then leaves
 * the scope. False means the write outcome is unresolved for the caller. */
bool qihse_kv_ct_writer_scope_finish(qihse_kv_ct_writer_scope_t* scope,
    uint32_t timeout_ms, uint64_t* out_last_seq);
bool qihse_kv_ct_owner_token_get(qihse_kv_store_t* store,
    qihse_user_t* principal, unsigned char out[QIHSE_KV_CT_TOKEN_BYTES]);

/* Group-scoped CT1 replication. One store may be source for some lanes and
 * receiver for others. Lane IDs are stable 64-character lowercase hex IDs;
 * generations are unique per configured lane. Slot membership is exact and
 * may be updated by a durable range-transfer transition. */
bool qihse_kv_ct_lane_source_enable(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id,
    const uint8_t slot_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES],
    const char* source_id, const char* successor_id, const char* generation,
    unsigned char out_owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t max_retained_bytes);
bool qihse_kv_ct_lane_receiver_bind(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id,
    const uint8_t slot_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES],
    const char* source_id, const char* target_id, const char* generation,
    qihse_kv_ct_tenant_policy_t tenant_policy, uint32_t tenant_id,
    uint64_t baseline_row_seq,
    unsigned char out_owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_receiver_empty_baseline_seal(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    unsigned char out_digest[32]);
bool qihse_kv_ct_lane_status(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* lane_id,
    qihse_kv_ct_lane_status_t* out_status);
/* Resolve a nonempty exact slot bitmap to its unique admitted source lane.
 * No match, multiple matches, cross-lane bitmap, or unready lane fails closed. */
bool qihse_kv_ct_lane_source_for_slots(qihse_kv_store_t* store,
    qihse_user_t* operator_principal,
    const uint8_t slot_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES],
    qihse_kv_ct_lane_status_t* out_status);
bool qihse_kv_ct_lane_owner_token_get(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id,
    unsigned char out[QIHSE_KV_CT_TOKEN_BYTES]);
int qihse_kv_ct_lane_source_baseline_snapshot_create(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* lane_id,
    qihse_kv_replica_snapshot_t** out_snapshot,
    uint64_t* out_baseline_row_seq, unsigned char out_digest[32]);
/* Authenticated immutable membership digest of a lane baseline snapshot.
 * Ordinary unscoped snapshots are rejected; failed calls zero the output. */
bool qihse_kv_ct_lane_baseline_scope_digest(
    const qihse_kv_replica_snapshot_t* snapshot, qihse_user_t* principal,
    unsigned char out_digest[32]);
bool qihse_kv_ct_lane_receiver_baseline_install(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, qihse_user_t* data_principal,
    const char* lane_id,
    const uint8_t selected_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES],
    const char* snapshot_filepath,
    uint64_t baseline_row_seq, uint64_t source_cut,
    const unsigned char expected_digest[32],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_source_reconcile_peer(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, qihse_user_t* replication_principal,
    const char* lane_id, const char* peer_id, const char* generation,
    const unsigned char receiver_baseline_digest[32],
    uint64_t peer_durable_position);
bool qihse_kv_ct_lane_source_read(qihse_kv_store_t* store,
    qihse_user_t* replication_principal, const char* lane_id,
    const char* generation, uint64_t after_position, size_t max_groups,
    size_t max_bytes, qihse_kv_ct_group_t** out_groups, size_t* out_count,
    uint64_t* out_resume_position);
bool qihse_kv_ct_lane_source_ack(qihse_kv_store_t* store,
    qihse_user_t* replication_principal, const char* lane_id,
    const char* peer_id, const char* generation, uint64_t durable_position);
bool qihse_kv_ct_lane_receiver_apply(qihse_kv_store_t* store,
    qihse_user_t* replication_principal, const char* lane_id,
    const qihse_kv_ct_group_t* group, uint64_t* out_durable_position);
bool qihse_kv_ct_lane_certificate_append(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* lane_id, const char* generation,
    const void* certificate, size_t certificate_len,
    unsigned char out_digest[32]);
/* Page contains zero or more records encoded as big-endian uint32 length,
 * 32-byte SHA-256 digest, then exact certificate bytes. Records are never split. */
bool qihse_kv_ct_lane_certificate_page(qihse_kv_store_t* store,
    qihse_user_t* replication_principal, const char* lane_id,
    const unsigned char after_digest[32], void* buffer, size_t capacity,
    size_t* out_len, unsigned char out_last_digest[32], bool* out_more);
bool qihse_kv_ct_lane_certificate_ack(qihse_kv_store_t* store,
    qihse_user_t* replication_principal, const char* lane_id,
    const char* peer_id, const char* generation,
    const unsigned char certificate_digest[32]);
bool qihse_kv_ct_writer_scope_enter_lane(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* lane_id,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    qihse_kv_ct_writer_scope_t** out_scope);
/* Explicit native-WAL scope for the existing node-local metadata namespace.
 * It never grants slot-owned writes and carries no lane token/cursor. */
bool qihse_kv_ct_node_local_scope_enter(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_kv_ct_writer_scope_t** out_scope);

/* Source capture and exact bounded ordered history. A successful read never
 * coalesces intermediate overwrites. The active principal is checked at the
 * lowest read layer before any protected body allocation. */
bool qihse_kv_ct_source_enable(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* source_id, const char* successor_id, const char* generation,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t max_retained_bytes);
bool qihse_kv_ct_source_status(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_kv_ct_source_status_t* out);
int qihse_kv_ct_source_baseline_snapshot_create(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_kv_replica_snapshot_t** out_snapshot,
    uint64_t* out_baseline_row_seq, unsigned char out_digest[32]);
bool qihse_kv_ct_source_read(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* generation, uint64_t after_seq, size_t max_groups,
    size_t max_bytes, qihse_kv_ct_group_t** out_groups, size_t* out_count,
    uint64_t* out_resume_seq);
void qihse_kv_ct_groups_free(qihse_kv_ct_group_t* groups, size_t count);

/* Local read-only legacy (non-lane, QCTST003) retained source query. Requires
 * an active Operator or configured replication principal authorized for ALL
 * retained frames. Exact persisted identity/bounds and clean WAL EOF must
 * agree. Only an unacknowledged, unexpired, single-SET group is returned.
 * No mutation, admission, ACK, remote peer attestation or recovery authority.
 * The original QKV6 bytes are captured during authorized decoding, never
 * reconstructed. Memory is bounded by the codec's per-frame limit, not WAL
 * size. On success the caller owns frame and key and must free() both; key is
 * NUL-terminated. Free a previous result before reuse. Failure zeroes out.
 * SHA256 covers ALL original frame bytes, including its codec checksum. */
#define QIHSE_KV_CT_SOURCE_RETAINED_FRAME_V1 1u
typedef struct {
    uint32_t version; /* QIHSE_KV_CT_SOURCE_RETAINED_FRAME_V1 */
    uint32_t size;    /* sizeof(qihse_kv_ct_source_retained_frame_request_t) */
    const char* source_id;
    const char* successor_id;
    const char* generation;
    uint64_t baseline_row_seq;
    unsigned char baseline_digest[32];
    uint64_t acknowledged_position;
    uint64_t durable_position;
    uint64_t stream_position;
    const char* key;
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
    uint64_t row_change_seq;
} qihse_kv_ct_source_retained_frame_request_t;
typedef struct {
    uint32_t version;
    uint32_t size;
    unsigned char* frame;
    size_t frame_length;
    unsigned char frame_sha256[32];
    char* key;
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
    uint64_t stream_position;
    uint64_t row_change_seq;
    uint64_t expire_time_ms;
} qihse_kv_ct_source_retained_frame_result_t;
bool qihse_kv_ct_source_retained_frame_v1(qihse_kv_store_t* store,
    qihse_user_t* principal,
    const qihse_kv_ct_source_retained_frame_request_t* request,
    qihse_kv_ct_source_retained_frame_result_t* out);
/* Local source-only quote prerequisite, NOT a signer or frozen-file attestation.
 * Requires an active Operator AND the exact configured, active, non-Operator
 * system replication principal. Under exclusive store and directory locks,
 * validates sealed persisted baseline/generation/bounds, exact row high-water
 * and original QKV6
 * bytes via the retained-frame reader. frame_offset is the measured byte offset
 * of retained.frame in the exact retained wal.log (offset + length fits WAL).
 * No caller-supplied identity overrides.
 * The caller owns out->retained.frame/key on success; failure zeroes out.
 * Target history, trusted recovery-root roster, QKP pins and nonce freshness
 * still require independent validation before any signing endpoint is safe.
 * Additive API: rebuild with `make lib`; stored data needs no migration. */
typedef struct {
    qihse_kv_ct_source_retained_frame_result_t retained;
    uint64_t frame_offset;
    uint64_t row_seq_high_water;
} qihse_kv_ct_source_quote_snapshot_t;
bool qihse_kv_ct_source_quote_snapshot_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_source_retained_frame_request_t* request,
    uint64_t expected_row_seq_high_water,
    qihse_kv_ct_source_quote_snapshot_t* out);
/* Ordinary ACK/reconcile are never CT1 custody-release operations. A source
 * custody hold fences BOTH entry points, including an exact pinned peer cursor,
 * matching digest, or an authenticated principal with the same UID. Releasing
 * retained originals requires a separate durable root-host decision bound to
 * the exact canonical B, original frame and source principal, consumed under
 * source ownership; an archive ID/path/digest or same-UID caller is not proof.
 * No such release interface is currently connected to these APIs. */
bool qihse_kv_ct_source_ack(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* peer_id, const char* generation, uint64_t durable_lsn);
/* Called only after pinned QKP peer STATUS. Re-arms a reopened or timed-out
 * source when successor cursor covers every locally durable group. */
bool qihse_kv_ct_source_reconcile(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* peer_id, const char* generation,
    const unsigned char receiver_baseline_digest[32],
    uint64_t peer_durable_position);

/* Runtime-only admission after authenticated, exact pinned QKP STATUS.
 * Local Operator control identity is not accepted from the wire. The separate
 * replication principal must match this store's configured service identity. */
bool qihse_kv_ct_source_reconcile_peer(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const char* peer_id, const char* generation,
    const unsigned char receiver_baseline_digest[32],
    uint64_t peer_durable_position);

/* Receiver writes row group and cursor in one recoverable WAL transaction.
 * An identical retry succeeds; gaps, conflicting duplicates, stale generation,
 * unauthorized labels or tenant mismatch fail without advancing the cursor. */
bool qihse_kv_ct_receiver_bind(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* source_id, const char* target_id, const char* generation,
    qihse_kv_ct_tenant_policy_t tenant_policy, uint32_t tenant_id,
    uint64_t baseline_lsn,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_receiver_install_baseline(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_user_t* data_principal,
    const char* source_id, const char* generation,
    const char* filepath, uint64_t baseline_row_seq,
    const unsigned char expected_digest[32],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_receiver_apply(qihse_kv_store_t* store, qihse_user_t* principal,
    const qihse_kv_ct_group_t* group, uint64_t* out_durable_cursor);
bool qihse_kv_ct_receiver_status(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_kv_ct_receiver_status_t* out);
/* Operator-only CT1 receiver admission denial for new binaries. Installs a
 * durable intent bound to the exact persisted generation, baseline and cursor.
 * The directory-inode lock serializes installation with receiver apply on
 * already-open upgraded handles. Quiesce old binaries before relying on it.
 * No ordinary RECONCILE releases it. The CT-state intent bit also denies
 * startup when the sidecar is missing or damaged. For a disposable scalar
 * fixture only, a separately authored exact QCT1SO02 suppressed-original
 * disposition may follow PREPARED at the pinned cursor: replay validates the
 * complete SOURCE frame and successor tombstone, then advances the receiver
 * cursor without applying the old SET. Both sidecar and CT-state denial remain
 * in force; WAL rotation, snapshots and compaction stay denied, including after
 * reopen. This does not admit generic CT apply or enable a runtime recovery
 * command. Rebuild with `make lib`; stored data needs no migration (legacy CT
 * metadata upgrades on first write). */
bool qihse_kv_ct_receiver_recovery_fence_install(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* generation, uint64_t baseline_row_seq,
    const unsigned char baseline_digest[32], uint64_t durable_cursor);
/* Operator-only SOURCE custody hold for an unacknowledged retained group.
 * Persistently denies ACK, RECONCILE and WAL retirement; it does not archive
 * the original or authorize compensation. No release path exists until a
 * separately authenticated root archive and target high-water are available.
 * The fixture-only source row-floor/QKV6 tombstone exercise is not callable
 * from production. A future source-side endpoint MUST receive a synchronous,
 * non-transferable decision from the live root-host QKP Operator session,
 * independently verify that the immutable root archive precedes retirement
 * and binds the exact canonical B, original 1644-byte SOURCE QKV6 digest,
 * both signed node quotes, configured generation/source/target IDs, target
 * high-water and target tombstone position/row sequence; neither a caller
 * path/digest nor a process UID or generic Operator principal is that fact.
 * ACK and reconcile continue to deny while the custody hold is installed.
 * Quiesce old binaries before relying on this denial. Rebuild with `make lib`;
 * stored data needs no migration. */
bool qihse_kv_ct_source_custody_hold_install(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* generation, uint64_t baseline_row_seq,
    const unsigned char baseline_digest[32], uint64_t durable_position);
/* Pin the sole unacknowledged dense source group (ACK + 1 == durable), its
 * exact physical QKV6 frame at the quoted WAL offset, and source row high-water
 * immediately before installing the same irreversible custody hold. Earlier
 * ACKed frames may remain in the WAL. The caller must supply an exact prior
 * source quote; this operation verifies local pins, NOT the live root QKP
 * session, archive, canonical B, or target history.
 * Only the root-host boundary may assert those independently before calling;
 * an archive path/ID/digest is never accepted as release authority. No release
 * endpoint exists. Rebuild with `make lib`; stored data needs no migration. */
bool qihse_kv_ct_source_custody_hold_install_pinned_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_source_retained_frame_request_t* request,
    uint64_t expected_row_seq_high_water, size_t expected_frame_length,
    const unsigned char expected_frame_sha256[32]);

/* Pin the receiver-side recovery epoch fence for a pending exceptional CT1
 * disposition. Installs the ordinary irreversible receiver recovery denial
 * (CT state 0x80 + base QCTRF001 marker) plus the versioned epoch binding:
 * CT state additionally persists 0x40 on mode 2, a QCTRX001 recovery
 * extension sidecar (epoch, cursor, high-water, tombstone frame facts,
 * manifest digest) and the QCTTF001 epoch marker. Reopen re-reads and
 * cross-validates all three under the directory lock and fails closed when
 * either epoch artifact is missing, damaged, downgraded or inconsistent.
 * The epoch is minted fresh (strictly monotone per store) and returned via
 * out_epoch; it never authorizes suppression, apply, ACK or release — no
 * release path exists. Legacy binaries reject 0x40 on mode 2 outright.
 * Requires the Operator control and exact replication service principals,
 * sealed receiver state, exact generation/baseline/cursor/high-water facts
 * and the pending position at cursor + 1. Disposable fixtures only until a
 * separately authenticated executor protocol exists. Rebuild with
 * `make lib`; stored data needs no migration. */
#define QIHSE_KV_CT_TARGET_EPOCH_FENCE_V1 1u
typedef struct {
    uint32_t version; /* QIHSE_KV_CT_TARGET_EPOCH_FENCE_V1 */
    uint32_t size;    /* sizeof(qihse_kv_ct_target_epoch_fence_request_t) */
    const char* key;  /* affected row key; bound, never read-authorized */
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];      /* == configured source id */
    char target_id[QIHSE_KV_CT_ID_MAX + 1u];      /* == configured target id */
    char generation[QIHSE_KV_CT_ID_MAX + 1u];     /* == configured generation */
    unsigned char baseline_digest[32];
    unsigned char manifest_sha256[32];            /* canonical recovery manifest */
    unsigned char frame_sha256[32];               /* exact pending source frame */
    uint64_t baseline_row_seq;
    uint64_t frame_length;       /* 4..65536; 1644 for the pinned production case */
    uint64_t pending_position;   /* == durable_cursor + 1 (11111 for B) */
    uint64_t durable_cursor;     /* == current receiver cursor (11110 for B) */
    uint64_t target_high_water;  /* == current receiver row high-water */
    uint64_t tombstone_row_seq;  /* retained same-key tombstone row sequence */
    uint64_t tombstone_position; /* retained tombstone CT position */
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
} qihse_kv_ct_target_epoch_fence_request_t;
bool qihse_kv_ct_target_epoch_fence_install_pinned_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_target_epoch_fence_request_t* request,
    uint64_t* out_epoch);

/* Protected disposition writer: commit the SUPPRESSED_ORIGINAL transaction
 * for the exact frame pinned by an installed target epoch fence. Writes and
 * fsyncs the QCTDA001 exact-frame archive under dispositions/<generation>/
 * <position>.frame BEFORE appending the authorized QCT1SO02 custody unit to
 * the receiver WAL; the WAL is the disposition authority and advances the
 * cursor to the pending position without applying the old SET. Requires the
 * Operator control and exact replication service principals, an installed
 * epoch fence whose sidecar binds the same manifest frame digest, pending
 * position, cursor, high-water and tombstone facts, and a canonical
 * manifest agreeing with the store and sidecar on every bound identity.
 * Crash between archive and WAL is roll-forward: reopen stays fenced at the
 * fence cursor and this call retries idempotently; after commit the archive
 * is mandatory at reopen and any loss, damage or substitution fails closed.
 * This is not a release, ACK or compensation authority, and confers no
 * generic apply capability. No recovery-peer RESP admission exists yet;
 * disposable fixtures only. Rebuild with `make lib`; no data migration. */
bool qihse_kv_ct_target_suppression_commit_pinned_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_ct1_recovery_manifest_t* manifest,
    const unsigned char* original_frame, size_t original_frame_length);

/* Durable source sequence floor for the exceptional CT1 recovery: the
 * pinned record that the compensating deletion must allocate above. The
 * floor is at least the maximum of the current source row high-water and a
 * fresh target high-water receipt, and is installed only while the V2
 * source custody hold denies ordinary allocation. Publishes the QCTSF001
 * sidecar (exactly 153 bytes: magic, generation, LE floor, LE bound target
 * recovery epoch, manifest digest, trailing SHA-256) and then persists
 * state magic QCTST006 (same struct layout, no migration) so that reopen
 * REQUIRES the sidecar: loss, damage, substitution or downgrade of either
 * fails closed. A torn install (sidecar durable, state magic not yet
 * flipped) also fails closed on reopen, matching the source hold. Requires
 * the Operator control and exact replication service principals, the
 * installed hold, an exact generation, a nonzero epoch and a manifest
 * digest; an identical retry of the exact tuple is idempotent. Rebuild
 * with `make lib`; stored data needs no migration. */
#define QIHSE_KV_CT_SOURCE_FLOOR_V1 1u
typedef struct {
    uint32_t version; /* QIHSE_KV_CT_SOURCE_FLOOR_V1 */
    uint32_t size;    /* sizeof(qihse_kv_ct_source_floor_request_t) */
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    const char* key;   /* affected row key; bound, never read-authorized */
    unsigned char manifest_sha256[32];
    uint64_t floor;          /* >= source high-water and target receipt */
    uint64_t target_epoch;   /* bound target recovery fence epoch */
    uint64_t target_high_water; /* fresh receipt; must be <= floor */
} qihse_kv_ct_source_floor_request_t;
bool qihse_kv_ct_source_floor_install_pinned_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_source_floor_request_t* request);

/* Pinned compensating deletion on the held, floored source: appends a NEW
 * same-key tombstone group after the pending one with a row sequence
 * allocated strictly above the installed floor, WAL-first with the state
 * publication in recoverable commit order, and applies the tombstone so
 * reads observe absence. The original group is never rewritten, skipped,
 * ACKed or garbage-collected; while the hold stands this is the only
 * allocation the source admits. A retry after a crash cut (group durable,
 * state not yet published) rolls forward through WAL replay and succeeds
 * idempotently once the row high-water exceeds the floor. Requires the
 * Operator control and exact replication service principals, the installed
 * floor with an exact match, and the bound generation. Rebuild with
 * `make lib`; stored data needs no migration. */
#define QIHSE_KV_CT_SOURCE_COMPENSATE_V1 1u
typedef struct {
    uint32_t version; /* QIHSE_KV_CT_SOURCE_COMPENSATE_V1 */
    uint32_t size;    /* sizeof(qihse_kv_ct_source_compensate_request_t) */
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    const char* key;  /* the held pending row key */
    uint64_t floor;   /* must equal the installed floor */
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
} qihse_kv_ct_source_compensate_request_t;
bool qihse_kv_ct_source_compensate_pinned_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_source_compensate_request_t* request,
    uint64_t* out_seq);

/* Read-only legacy (non-lane) receiver-history check. The caller must supply
 * an active principal; this result attests neither QKP peer identity nor any
 * source pending frame and confers no mutation/ACK capability. */
#define QIHSE_KV_CT_RECEIVER_HISTORY_V1 1u
typedef struct {
    uint32_t version; /* QIHSE_KV_CT_RECEIVER_HISTORY_V1 */
    uint32_t size;    /* sizeof(qihse_kv_ct_receiver_history_request_t) */
    const char* source_id;
    const char* target_id;
    const char* generation;
    uint64_t baseline_row_seq;
    unsigned char baseline_digest[32];
    uint64_t durable_cursor;
    const char* key;
    uint32_t resource_tenant_id;
    uint16_t classification;
    uint16_t sci_compartment;
} qihse_kv_ct_receiver_history_request_t;
typedef struct {
    uint32_t version;
    uint32_t size;
    uint64_t stream_position;
    uint64_t row_change_seq;
    uint64_t durable_cursor;
    uint64_t row_seq_high_water;
} qihse_kv_ct_receiver_history_result_t;
bool qihse_kv_ct_receiver_history_v1(qihse_kv_store_t* store,
    qihse_user_t* principal, const qihse_kv_ct_receiver_history_request_t* request,
    qihse_kv_ct_receiver_history_result_t* out);
/* Read-only local TARGET quote prerequisite, not a signer or peer attestation.
 * Requires an active local Operator and the exact configured active SYSTEM
 * non-Operator replication principal. Holds the exclusive store and stable
 * directory locks while checking persisted receiver state, WAL, and the exact
 * caller-expected row high-water; failure zeroes out. No stored-data migration;
 * rebuild with `make lib`. Signing still requires independent peer identity,
 * recovery-root authority, QKP pins and nonce freshness validation. */
bool qihse_kv_ct_target_quote_snapshot_v1(qihse_kv_store_t* store,
    qihse_user_t* local_operator, qihse_user_t* replication_principal,
    const qihse_kv_ct_receiver_history_request_t* request,
    uint64_t expected_row_seq_high_water,
    qihse_kv_ct_receiver_history_result_t* out);

/* Store-level durable fences and locally minted, opaque ownership evidence.
 * QKP peer pinning remains a transport responsibility. A proof is only valid
 * against the same live store and its current persisted generation/cursor. */
bool qihse_kv_ct_fence_range(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* transfer_id, uint16_t first_slot, uint16_t last_slot,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t* out_cut_position);
/* Read-only durable fence identity for journal recovery. An ABORTED journal
 * record may answer only after the matching source fence is absent/released.
 * A healthy unconfigured store succeeds with mode zero; absence of CT is not
 * an I/O or recovery failure and must not prevent first group initialization. */
typedef struct {
    uint32_t mode, fence_state, transfer_phase;
    uint16_t first_slot, last_slot;
    uint64_t cut_position;
    char transfer_id[QIHSE_KV_CT_ID_MAX + 1u];
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char target_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
} qihse_kv_ct_transfer_status_t;
bool qihse_kv_ct_transfer_status(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_kv_ct_transfer_status_t* out);
typedef struct {
    qihse_kv_ct_transfer_status_t base;
    char transfer_source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char transfer_source_generation[QIHSE_KV_CT_ID_MAX + 1u];
    uint64_t transfer_source_cut;
} qihse_kv_ct_transfer_status_detail_t;
bool qihse_kv_ct_transfer_status_detail(qihse_kv_store_t* store,
    qihse_user_t* control_principal,
    qihse_kv_ct_transfer_status_detail_t* out);
bool qihse_kv_ct_fence_finish(qihse_kv_store_t* store, qihse_user_t* principal,
    const char* transfer_id, bool transferred,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
typedef struct {
    char transfer_id[QIHSE_KV_CT_ID_MAX + 1u];
    char source_id[QIHSE_KV_CT_ID_MAX + 1u];
    char target_id[QIHSE_KV_CT_ID_MAX + 1u];
    char generation[QIHSE_KV_CT_ID_MAX + 1u];
    uint16_t first_slot, last_slot;
    uint64_t source_cut, target_durable_cursor;
    unsigned char range_checksum[32];
} qihse_kv_ct_target_receipt_claim_t;
/* Callback must verify the claim against the pinned authenticated QKP peer's
 * signed durable target receipt; it is called outside the KV lock. */
typedef bool (*qihse_kv_ct_receipt_verify_fn)(
    const qihse_kv_ct_target_receipt_claim_t* claim, void* context);
/* Prepare an incoming transfer on an existing CT1 primary, including a
 * range it previously moved away. The callback verifies a distinct pinned
 * source PREPARED receipt before this store persists the target fence. */
bool qihse_kv_ct_target_prepare(qihse_kv_store_t* store,
    qihse_user_t* principal,
    const qihse_kv_ct_target_receipt_claim_t* source_prepared_claim,
    qihse_kv_ct_receipt_verify_fn verify_source_prepared,
    void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t* out_local_cut);
/* Abort a target PREPARED fence only with an authenticated, exact source
 * ABORTED receipt. Once an import group has started, abort stays unresolved
 * and the range remains frozen for recovery. */
bool qihse_kv_ct_target_abort(qihse_kv_store_t* store,
    qihse_user_t* principal,
    const qihse_kv_ct_target_receipt_claim_t* source_aborted_claim,
    qihse_kv_ct_receipt_verify_fn verify_source_aborted,
    void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_source_fence_commit(qihse_kv_store_t* store,
    qihse_user_t* principal, const qihse_kv_ct_proof_t* source_proof,
    const qihse_kv_ct_target_receipt_claim_t* target_claim,
    qihse_kv_ct_receipt_verify_fn verify_receipt, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* Activate an imported target range only after an authenticated source commit
 * receipt. The callback verifies a distinct source COMMITTED phase, never a
 * target SEALED receipt. Exact retries are idempotent after durable activation. */
bool qihse_kv_ct_target_activate(qihse_kv_store_t* store,
    qihse_user_t* principal, const qihse_kv_ct_proof_t* target_seal,
    const qihse_kv_ct_target_receipt_claim_t* source_commit_claim,
    qihse_kv_ct_receipt_verify_fn verify_source_commit, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* CT2 range snapshot is file-backed and not capped by the per-frame group
 * limits. Its practical bounds are addressable file size and available disk.
 * The source must already hold the matching durable range fence. */
int qihse_kv_ct_range_export(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const char* transfer_id, const char* target_id, const char* generation,
    uint16_t first_slot, uint16_t last_slot,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    qihse_kv_ct_range_snapshot_t** out_snapshot, uint64_t* out_source_cut,
    unsigned char out_sha256[32]);
bool qihse_kv_ct_range_snapshot_size(qihse_kv_ct_range_snapshot_t* snapshot,
    qihse_user_t* principal, uint64_t* out_size);
bool qihse_kv_ct_range_snapshot_read(qihse_kv_ct_range_snapshot_t* snapshot,
    qihse_user_t* principal, uint64_t offset, void* buffer, size_t capacity,
    size_t* out_read);
void qihse_kv_ct_range_snapshot_destroy(qihse_kv_ct_range_snapshot_t* snapshot);
/* Target remains a CT1 source for its own successor. Import merges the
 * source range into bounded, ordered QKV6 groups, including tombstones for
 * target-only keys. The durable transfer phase hides ownership until every
 * group is applied and the final receipt is published.
 * Source change_seq in the image is transfer provenance; imported mutations
 * receive target-local change_seq and ACTOR_REPLICA with the authenticated
 * transfer principal. Original historical actor identity is unavailable in
 * QFS and is not inferred.
 * The caller waits for target successor ACK before requesting a target seal. */
bool qihse_kv_ct_range_import(qihse_kv_store_t* store, qihse_user_t* principal,
    qihse_user_t* data_principal, const char* transfer_id, const char* source_id,
    const char* source_generation, uint16_t first_slot, uint16_t last_slot,
    uint64_t source_cut, const char* snapshot_filepath,
    const unsigned char expected_sha256[32],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t* out_target_position);
qihse_kv_ct_proof_t* qihse_kv_ct_promotion_proof_create(
    qihse_kv_store_t* store, qihse_user_t* principal, const char* source_id,
    const char* target_id, const char* generation, uint64_t handoff_lsn);
/* Persistently seal receiver generation and promote it to source. The old
 * source generation must never be rebound after this transition. */
bool qihse_kv_ct_receiver_promote(qihse_kv_store_t* store,
    qihse_user_t* principal, const qihse_kv_ct_proof_t* proof,
    const char* new_generation, const char* new_successor_id,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
qihse_kv_ct_proof_t* qihse_kv_ct_target_seal_create(
    qihse_kv_store_t* store, qihse_user_t* principal,
    qihse_user_t* data_principal, const char* transfer_id,
    const char* source_id, const char* target_id, const char* generation,
    uint16_t first_slot, uint16_t last_slot, uint64_t source_lsn);
qihse_kv_ct_proof_t* qihse_kv_ct_source_transfer_proof_create(
    qihse_kv_store_t* store, qihse_user_t* principal,
    qihse_user_t* data_principal, const char* transfer_id,
    const char* source_id, const char* target_id, const char* generation,
    uint16_t first_slot, uint16_t last_slot, uint64_t source_lsn);
bool qihse_kv_ct_proof_fields(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_user_t* data_principal,
    const qihse_kv_ct_proof_t* proof,
    const char** out_transfer_id, const char** out_source_id,
    const char** out_target_id, const char** out_generation,
    uint16_t* out_first_slot, uint16_t* out_last_slot,
    uint64_t* out_source_lsn, uint64_t* out_target_lsn,
    unsigned char out_checksum[32]);
bool qihse_kv_ct_proof_validate(qihse_kv_store_t* store,
    qihse_user_t* principal, qihse_user_t* data_principal,
    const qihse_kv_ct_proof_t* proof);
qihse_kv_ct_proof_t* qihse_kv_ct_lane_authority_proof_create(
    qihse_kv_store_t* store, qihse_user_t* control_principal,
    qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context);
bool qihse_kv_ct_lane_authority_proof_fields(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_proof_t* proof,
    qihse_kv_ct_lane_authority_claim_t* out_claim);
bool qihse_kv_ct_lane_authority_proof_validate(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_proof_t* proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    bool require_final_decision);
bool qihse_kv_ct_lane_promotion_ready(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context);
bool qihse_kv_ct_lane_transfer_source_fence(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reservation_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    uint64_t* out_source_cut);
int qihse_kv_ct_lane_transfer_source_export(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    qihse_kv_replica_snapshot_t** out_snapshot,
    unsigned char out_range_digest[32], unsigned char out_image_digest[32]);
bool qihse_kv_ct_lane_transfer_target_import_begin(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* Reports authenticated persisted transfer intent only. Phase 3 is not an
 * ownership grant; callers must revalidate the common final decision before
 * calling membership_finalize after restart. */
bool qihse_kv_ct_lane_transfer_status(qihse_kv_store_t* store,
    qihse_user_t* control_principal,
    qihse_kv_ct_lane_transfer_status_t* out_status);
/* An identical live receiver image is reused without row replacement. A
 * differing occupied image is refused: common ABORT has no durable undo image. */
bool qihse_kv_ct_lane_transfer_target_import_apply(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* replication_principal,
    qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    qihse_kv_replica_snapshot_t* snapshot,
    const unsigned char expected_image_digest[32],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* File-backed form for authenticated RESP transfer staging. The file must be
 * a private regular file owned by the service inside QIHSE_DATA_DIR. */
bool qihse_kv_ct_lane_transfer_target_import_apply_file(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* replication_principal,
    qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const char* snapshot_filepath,
    const unsigned char expected_image_digest[32],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_transfer_target_seal(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    unsigned char out_seal_digest[32]);
bool qihse_kv_ct_lane_transfer_membership_finalize(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* final_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const unsigned char source_owner_token[QIHSE_KV_CT_TOKEN_BYTES],
    const unsigned char target_owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_transfer_write_allowed(qihse_kv_store_t* store,
    qihse_user_t* principal, const char* key);
bool qihse_kv_ct_lane_promotion_retire(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* final_claim,
    const qihse_kv_ct_proof_t* final_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context);
/* Prepare a reserved promotion receiver, or create/reuse an empty completed
 * transfer staging receiver. Transfer preparation cannot reset a SOURCE or
 * nonempty replica; exact retries preserve their baseline and cursors. */
bool qihse_kv_ct_lane_receiver_prepare(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* reserved_claim,
    const qihse_kv_ct_proof_t* reserved_proof,
    qihse_kv_ct_lane_authority_verify_fn verify_reserved, void* verify_context,
    unsigned char out_owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* Operator-only hints, not cleanup authority. Start cursor at zero; returns
 * 1 for a marked, non-admitted, non-promoting receiver, 0 at end, -1 on error.
 * Unknown cuts must not be inferred. Output is cleared at end/on error; errors
 * leave cursor unchanged. Revalidate the full common ABORT before cleanup.
 * This is not a snapshot; native mutation rechecks current provenance/token. */
int qihse_kv_ct_lane_staging_next_user(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, size_t* cursor,
    qihse_kv_ct_lane_staging_candidate_t* out_candidate);
/* Metadata-only reduction of a non-owner replica's assigned slots. This
 * cannot add slots, turn a receiver into a source, or admit ordinary reads. */
bool qihse_kv_ct_lane_receiver_prune(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id, const char* generation,
    const uint8_t subset_bitmap[QIHSE_KV_CT_SLOT_BITMAP_BYTES],
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* Subtractive control operation: permanently disarm this exact source
 * context. It grants no slots or data admission and leaves other lanes alone. */
bool qihse_kv_ct_lane_source_disable(qihse_kv_store_t* store,
    qihse_user_t* operator_principal, const char* lane_id, const char* generation,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
/* Release a pre-activation intent only against the separate verifier for an
 * actual committed ABORT. A normal reservation/final proof is insufficient. */
bool qihse_kv_ct_lane_transfer_abort(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* aborted_proof,
    qihse_kv_ct_lane_authority_verify_fn verify_aborted, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_receiver_promote(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* claim,
    const qihse_kv_ct_proof_t* reservation_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context,
    const unsigned char owner_token[QIHSE_KV_CT_TOKEN_BYTES]);
bool qihse_kv_ct_lane_promotion_finalize(qihse_kv_store_t* store,
    qihse_user_t* control_principal, qihse_user_t* data_principal,
    const qihse_kv_ct_lane_authority_claim_t* final_claim,
    const qihse_kv_ct_proof_t* final_proof,
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context);
qihse_kv_ct_proof_t* qihse_kv_ct_lane_promoted_proof_get(
    qihse_kv_store_t* store, qihse_user_t* control_principal,
    qihse_user_t* data_principal, const char* lane_id,
    const unsigned char promotion_event_digest[32],
    qihse_kv_ct_lane_authority_verify_fn verify, void* verify_context);
bool qihse_kv_ct_lane_transfer_checksum(
    const qihse_kv_ct_lane_authority_claim_t* claim,
    unsigned char out_checksum[32]);
void qihse_kv_ct_proof_destroy(qihse_kv_ct_proof_t* proof);

/* Context-free open refuses an unfinished full-image publication. Recovery
 * requires an active principal authorized for every record in the intent's
 * image; no replacement data is published on an authorization refusal. */
/* Authenticated whole-store open: requires a non-NULL active principal able
 * to read every persisted SST/WAL record, including tombstones/expired rows.
 * Authorization failure rejects the open, never filters data or repairs WAL.
 * Pending-image recovery additionally requires this explicit principal. */
qihse_kv_store_t* qihse_kv_store_create_user(qihse_user_t* user);
/* Open a bounded immutable in-memory snapshot from the current FILE position.
 * Does not close stream or read/write the configured data directory. Every
 * encoded label (including expired/tombstoned records) is authorized before
 * its payload is read. NULL/inactive principal, malformed/duplicate records
 * and I/O failure return NULL without publishing a partial store. Metadata,
 * expiry, flags and sequence numbers are retained. Ordinary writes, restore,
 * sync and replica mutations are rejected on the returned handle. Reads and
 * explicit authorized exports remain supported. max_bytes counts encoded
 * bytes; max_records bounds trie/node overhead. Limits must both be nonzero.
 * errno: EACCES authorization, EFBIG bytes, E2BIG records, EINVAL format.
 * Call qihse_kv_store_destroy() to release the detached handle. */
qihse_kv_store_t* qihse_kv_open_snapshot_user(FILE* stream, qihse_user_t* user,
                                             size_t max_bytes, size_t max_records);
/* Legacy internal bootstrap mode, deliberately separate from authenticated
 * open. Does not authorize pending-image recovery; not a user-facing adapter. */
qihse_kv_store_t* qihse_kv_store_create(void);
void qihse_kv_store_destroy(qihse_kv_store_t* store);

/* Authenticated internal components may place derived projections beneath
 * the configured private store directory. The returned path is borrowed and
 * remains valid for process lifetime; callers must still use private,
 * no-follow, atomic file operations. */
const char* qihse_kv_store_data_directory(qihse_kv_store_t* store);

/*
 * Context-free writes are intentionally restricted to unclassified data.
 * Classified/SCI writes MUST use qihse_kv_set_user().
 */
bool qihse_kv_set(qihse_kv_store_t* store, const char* key, const char* value,
                  uint16_t classification, uint16_t sci_compartment);
bool qihse_kv_set_user(qihse_kv_store_t* store, const char* key, const char* value,
                       uint16_t classification, uint16_t sci_compartment,
                       qihse_user_t* user);

#define QIHSE_KV_DURABLE_BATCH_MAX_RECORDS 4096u
#define QIHSE_KV_DURABLE_BATCH_MAX_BYTES (64u * 1024u * 1024u)

typedef struct {
    const char* key;
    const char* value;
    uint64_t expire_time_ms; /* absolute Unix milliseconds; zero means no expiry */
    uint16_t classification;
    uint16_t sci_compartment;
} qihse_kv_batch_set_record_t;

/* WAL-preserving durable SETs under one store write lock. Requires an active
 * authenticated user authorized for every incoming AND existing label. Rejects
 * empty batches, duplicate keys, bulk-load/replica-read-only/recovery states,
 * and batches exceeding either bound above (bytes include 40 WAL header bytes
 * per record plus key/value bytes, excluding C terminators). Caller-owned
 * strings/records must remain unchanged until return.
 * True means every record reached the WAL, fflush and exactly one fdatasync
 * succeeded; no memtable rotation occurs. This is NOT an atomic transaction:
 * false after mutation starts may leave a recoverable prefix, and fences all
 * data operations until reopen. Preflight refusal changes no store state. */
bool qihse_kv_set_batch_durable_user(qihse_kv_store_t* store,
                                     const qihse_kv_batch_set_record_t* records,
                                     size_t count, qihse_user_t* user);

/* Apply one ordered record received from the configured single primary.
 * The caller must serialize this with all other store writes (normally by
 * holding the engine's kv_lock write-side).  Source sequence is preserved in
 * the record and replica WAL; equal-sequence retries are idempotent only when
 * every field and value matches.  A non-NULL active Operator principal
 * authorized for both incoming metadata and any existing key is mandatory.
 * Tombstones must have a NULL value and zero expiry. */
typedef struct {
    const char* key;
    const char* value; /* NULL iff tombstone */
    uint64_t change_seq; /* nonzero primary sequence */
    uint16_t classification;
    uint16_t sci_compartment;
    uint64_t expire_time_ms;
    bool tombstone;
} qihse_kv_replica_record_t;

bool qihse_kv_apply_replica_record(qihse_kv_store_t* store,
                                   const qihse_kv_replica_record_t* record,
                                   qihse_user_t* principal);

/* Permanently fence ordinary mutations for this process lifetime. Replica
 * records may still be applied through qihse_kv_apply_replica_record(). */
bool qihse_kv_store_enable_replica_read_only(qihse_kv_store_t* store);
void qihse_kv_store_set_replication_principal_id(qihse_kv_store_t* store,
                                                 uint32_t principal_id);

/* Immutable, private snapshot artifact for a consistent replica bootstrap or
 * operator inventory. The artifact is unlinked as soon as it is opened and is
 * readable only through this handle. Its change-sequence watermark is
 * captured under the same store lock as the bytes. Full-export authorization
 * semantics apply: a principal unable to read any live row is refused rather
 * than receiving a partial snapshot. */
int qihse_kv_replica_snapshot_create(qihse_kv_store_t* store, qihse_user_t* user,
                                     const char* namespace_glob,
                                     qihse_kv_replica_snapshot_t** out_snapshot);
/* Authenticated, CT1-owner-only data backup. Unlike the replication baseline
 * snapshot, this captures tombstones and expired rows as well as live rows,
 * and it does not advance or persist a replication cursor. The snapshot is
 * data-only: it is not a continuation point for the CT journal. */
int qihse_kv_ct_owner_data_snapshot_create(qihse_kv_store_t* store,
    qihse_user_t* operator_principal,
    qihse_kv_replica_snapshot_t** out_snapshot);
bool qihse_kv_replica_snapshot_size(const qihse_kv_replica_snapshot_t* snapshot,
    qihse_user_t* principal, uint64_t* out_size);
/* Change-sequence watermark captured while the immutable snapshot bytes were
 * written under the store lock. It is principal-bound like size/read. */
bool qihse_kv_replica_snapshot_change_seq(
    const qihse_kv_replica_snapshot_t* snapshot, qihse_user_t* principal,
    uint64_t* out_change_seq);
bool qihse_kv_replica_snapshot_read(qihse_kv_replica_snapshot_t* snapshot,
                                    qihse_user_t* principal, uint64_t offset, void* out, size_t capacity,
                                    size_t* out_read);
void qihse_kv_replica_snapshot_destroy(qihse_kv_replica_snapshot_t* snapshot);
bool qihse_kv_replica_snapshot_installed(qihse_kv_store_t* store,
                                         const char* peer_id,
                                         const char* namespace_glob,
                                         qihse_user_t* principal,
                                         bool* out_installed);
bool qihse_kv_replica_snapshot_install(qihse_kv_store_t* store,
                                       const char* filepath,
                                       qihse_user_t* principal,
                                       const char* peer_id,
                                       const char* namespace_glob,
                                       uint64_t source_highwater);

/* Durable receiver progress, scoped to this store's data directory and keyed
 * by authenticated peer plus namespace. Caller must serialize with store
 * writes (normally engine kv_lock write-side). Only active Operators may
 * inspect/update cursors. Advance is monotonic; success means the replacement
 * cursor file and its directory entry were fsynced before return/ACK. */
bool qihse_kv_replica_cursor_get(qihse_kv_store_t* store, const char* peer_id,
                                const char* namespace_id, qihse_user_t* principal,
                                uint64_t* out_seq);
bool qihse_kv_replica_cursor_advance(qihse_kv_store_t* store, const char* peer_id,
                                    const char* namespace_id, uint64_t seq,
                                    qihse_user_t* principal);

char* qihse_kv_get_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user);

/* Authenticated bounded value read. Checks the authoritative record's ACL and
 * key before its value size; no value payload is read/copied when oversized.
 * NULL may read public data only. MISS includes denied, expired and absent.
 * On OK, *out_value is caller-owned; on every other result it remains NULL.
 * ERROR includes storage/index failure and invalid arguments, never a partial value. */
typedef enum {
    QIHSE_KV_BOUNDED_ERROR = -1,
    QIHSE_KV_BOUNDED_MISS = 0,
    QIHSE_KV_BOUNDED_OK = 1,
    QIHSE_KV_BOUNDED_OVERSIZE = 2
} qihse_kv_bounded_result_t;
qihse_kv_bounded_result_t qihse_kv_get_bounded_user(
    qihse_kv_store_t* store, const char* key, qihse_user_t* user,
    size_t max_value_len, char** out_value);

/* Authorization-aware single-key compare-and-set. expected_value == NULL
 * means the key must be absent. The comparison and replacement occur under
 * one store write lock; inaccessible existing records return FAILED rather
 * than revealing whether they exist. */
typedef enum {
    QIHSE_KV_CAS_FAILED = 0,
    QIHSE_KV_CAS_UPDATED = 1,
    QIHSE_KV_CAS_MISMATCH = 2
} qihse_kv_cas_result_t;
qihse_kv_cas_result_t qihse_kv_compare_set_user(
    qihse_kv_store_t* store, const char* key, const char* expected_value,
    const char* new_value, uint16_t classification, uint16_t sci_compartment,
    qihse_user_t* user);

/* Metadata-only lookup (W7 introspection): reports a live record's
 * classification, SCI compartment, expiry and WAL flags WITHOUT ever
 * returning the value.  The authorization gate is IDENTICAL to
 * qihse_kv_get_user — a principal that could not read the record cannot
 * read its metadata either (a record's classification is itself
 * classified-adjacent information).  Returns false for miss, expired, or
 * not-cleared, which are deliberately indistinguishable. */
typedef struct {
    uint16_t classification;
    uint16_t sci_compartment;
    uint64_t expire_time_ms;   /* 0 = no expiry */
    uint64_t change_seq;       /* immutable local mutation LSN */
    uint8_t  flags;            /* WAL record flags (tombstone bit etc.) */
} qihse_kv_record_meta_t;

typedef bool (*qihse_kv_snapshot_record_cb)(const char* key, const char* value,
    const qihse_kv_record_meta_t* metadata, void* user_data);
/* These helpers are restricted to detached snapshots opened by
 * qihse_kv_open_snapshot_user(). They enumerate/read retained dead records
 * too, with full per-record authorization. Callback strings are borrowed for
 * the callback duration; a callback false stops enumeration. */
bool qihse_kv_snapshot_foreach_record_user(qihse_kv_store_t* snapshot,
    qihse_user_t* user, qihse_kv_snapshot_record_cb callback, void* user_data);
bool qihse_kv_snapshot_get_record_user(qihse_kv_store_t* snapshot,
    const char* key, qihse_user_t* user, char** out_value,
    qihse_kv_record_meta_t* out_metadata);
/* Serialize every row of a detached snapshot, including tombstones and
 * expired values, to a private atomic QFS image. */
int qihse_kv_snapshot_save_user(qihse_kv_store_t* snapshot,
    const char* filepath, qihse_user_t* user);

bool qihse_kv_meta_user(qihse_kv_store_t* store, const char* key,
                        qihse_user_t* user, qihse_kv_record_meta_t* out);

/* Authenticated mutations with the exact local WAL LSN assigned to the
 * resulting live record/tombstone. The LSN is stable across QKV4 recovery. */
bool qihse_kv_set_user_with_seq(qihse_kv_store_t* store, const char* key,
                                const char* value, uint16_t classification,
                                uint16_t sci_compartment, qihse_user_t* user,
                                uint64_t* out_change_seq);
bool qihse_kv_del_user_with_seq(qihse_kv_store_t* store, const char* key,
                                qihse_user_t* user, uint64_t* out_change_seq);

/* Atomically publish a tombstone and a completed receipt as one durable WAL
 * frame. The source must be live at expected_source_seq and receipt_key must
 * contain exactly expected_prepared_value. Both rows and the new receipt
 * labels must be accessible to the active principal. build_receipt is called
 * once under the store write lock, before any WAL write, with the reserved
 * deletion sequence; it must only fill out_value and return success. The
 * receipt row receives delete_seq + 1. A false result after a WAL write fences
 * the store until authenticated reopen; replay either applies the entire
 * validated pair or neither row. Completed receipts are ordinary persistent
 * SET rows and survive tombstone compaction. */
#define QIHSE_KV_DELETE_RECEIPT_MAX_VALUE 4096u
typedef bool (*qihse_kv_receipt_builder_t)(uint64_t delete_seq, char* out_value,
                                            size_t capacity, void* context);
bool qihse_kv_del_with_receipt_user(qihse_kv_store_t* store,
    const char* source_key, uint64_t expected_source_seq,
    const char* receipt_key, const char* expected_prepared_value,
    uint16_t receipt_classification, uint16_t receipt_sci,
    qihse_kv_receipt_builder_t build_receipt, void* context,
    qihse_user_t* user, uint64_t* out_delete_seq);

/* DIRECTEYE canonical mutation + outbox. The record row and event row are
 * written in one independently checksummed WAL frame. `record_value == NULL`
 * emits a source tombstone; otherwise it is an upsert. The keys must be in the
 * caller's `directeye:canonical:v1:<tenant>:` and
 * `directeye:outbox:v1:<tenant>:` namespaces. `expected_source_seq == 0`
 * requires an absent source row; otherwise it is an exact CAS against the
 * live row's current sequence. The event builder is called under the write
 * lock with the reserved source generation, outbox cursor and durable source
 * timestamp in milliseconds. Exact retries
 * with the same event key and event bytes return the original cursor; reuse
 * with different bytes is rejected. A failure after writing any WAL bytes
 * fences the store until authenticated reopen. CT-mode stores are rejected.
 */
#define QIHSE_KV_DIRECTEYE_MAX_EVENT (256u * 1024u)
typedef bool (*qihse_kv_directeye_event_builder_t)(uint64_t generation,
    uint64_t cursor, uint64_t committed_at_ms, char* out_value,
    size_t capacity, void* context);
bool qihse_kv_directeye_mutate_user(qihse_kv_store_t* store,
    const char* record_key, const char* record_value,
    uint64_t expected_source_seq, const char* event_key,
    uint16_t classification, uint16_t sci_compartment,
    qihse_kv_directeye_event_builder_t build_event, void* context,
    qihse_user_t* user, uint64_t* out_generation, uint64_t* out_cursor);
#define QIHSE_KV_DIRECTEYE_FEED_MAX_PAGE 128u
typedef struct {
    uint64_t cursor;
    char* json;
} qihse_kv_directeye_event_t;
bool qihse_kv_directeye_feed_read_user(qihse_kv_store_t* store,
    qihse_user_t* reader, uint64_t after_cursor, size_t limit,
    qihse_kv_directeye_event_t** out_events, size_t* out_count,
    uint64_t* out_next_cursor);
void qihse_kv_directeye_feed_events_free(qihse_kv_directeye_event_t* events,
                                          size_t count);
/* Persist a monotonic ACK for this provisioned index identity. The watermark
 * is atomically replaced and fsynced before success; outbox rows are retained. */
bool qihse_kv_directeye_feed_ack_user(qihse_kv_store_t* store,
    qihse_user_t* reader, uint64_t cursor, uint64_t* out_ack_cursor);
/* Read state only for an authorized live record or retained tombstone.
 * Success with sequence 0 means LEGACY_UNVERSIONED, not ordered mutation,
 * version, or cursor evidence. Callers requiring such evidence must reject 0.
 * Misses, expired live rows, denied rows and recovery-pending stores return
 * false with any supplied outputs cleared. */
bool qihse_kv_change_seq_user(qihse_kv_store_t* store, const char* key,
                              qihse_user_t* user, uint64_t* out_change_seq,
                              bool* out_tombstone);

/* Authenticated metadata for an existing live row or a retained tombstone.
 * A miss, expired row, denied principal, or recovery-pending store returns
 * false and zeroes out. A tombstone can disappear after compaction, so this
 * is evidence only while retained; callers must not use absence as proof of
 * deletion. Sequence 0 denotes a legacy unversioned record. */
typedef struct {
    uint64_t change_seq;
    uint16_t classification;
    uint16_t sci_compartment;
    bool tombstone;
} qihse_kv_change_meta_t;

bool qihse_kv_change_meta_user(qihse_kv_store_t* store, const char* key,
                               qihse_user_t* user, qihse_kv_change_meta_t* out);
static inline char* qihse_kv_get(qihse_kv_store_t* store, const char* key) {
    return qihse_kv_get_user(store, key, NULL);
}

bool qihse_kv_del_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user);
static inline bool qihse_kv_del(qihse_kv_store_t* store, const char* key) {
    return qihse_kv_del_user(store, key, NULL);
}

bool qihse_kv_exists_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user);
static inline bool qihse_kv_exists(qihse_kv_store_t* store, const char* key) {
    return qihse_kv_exists_user(store, key, NULL);
}

bool qihse_kv_expire(qihse_kv_store_t* store, const char* key, uint64_t ttl_ms,
                     qihse_user_t* user);
int64_t qihse_kv_ttl_ms_user(qihse_kv_store_t* store, const char* key, qihse_user_t* user);
void qihse_kv_sweep_expired(qihse_kv_store_t* store);

bool qihse_kv_store_is_under_attack(qihse_kv_store_t* store);

/*
 * Persistence is authorization-aware. *_user variants deny the whole export/import
 * if any live record is outside the caller's clearance/SCI. Legacy variants run
 * as NULL/unclassified and therefore cannot export/import classified records.
 */
int qihse_kv_save_user(qihse_kv_store_t* store, const char* filepath, qihse_user_t* user);
int qihse_kv_load_user(qihse_kv_store_t* store, const char* filepath, qihse_user_t* user);
int qihse_kv_save(qihse_kv_store_t* store, const char* filepath);
int qihse_kv_load(qihse_kv_store_t* store, const char* filepath);

/* Bulk-load mode disables WAL buffering/automatic flush only; authorization rules remain. */
void qihse_kv_bulk_load_begin(qihse_kv_store_t* store);
void qihse_kv_bulk_load_end(qihse_kv_store_t* store);

typedef bool (*qihse_kv_iter_cb)(const char* key, const char* value, void* user_data);
typedef bool (*qihse_kv_key_iter_cb)(const char* key, void* user_data);

/* Authorization-aware enumeration. Returns false on compaction/storage failure. */
bool qihse_kv_foreach_user(qihse_kv_store_t* store, qihse_user_t* user,
                           qihse_kv_iter_cb cb, void* user_data);
/* Filter keys before authorization and callback.  A NULL principal may see
 * only unclassified rows under the same access gate as foreach_user.  This
 * uses the SST metadata index for matching records' disk offsets, avoiding
 * unrelated SST value reads. It still scans in-memory keys/index metadata. */
/* Storage health for INFO/monitoring: how many SST files a read has to
 * consult, and whether the metadata index that normally short-circuits that
 * is degraded. A degraded index means every read scans the files. */
typedef struct {
    size_t live_sstable_files;
    size_t sstable_counter;
    bool index_degraded;
} qihse_kv_sstable_stats_t;

bool qihse_kv_sstable_stats(qihse_kv_store_t* store, qihse_kv_sstable_stats_t* out);

bool qihse_kv_foreach_prefix_user(qihse_kv_store_t* store, const char* prefix,
                                  qihse_user_t* user, qihse_kv_iter_cb cb,
                                  void* user_data);

/* Tenant-bound DIRECTEYE canonical JSON substring search using the SST key
 * metadata index and the authorized prefix enumerator. Returns sorted record
 * IDs strictly after after_id (empty string starts at the beginning). No
 * snapshot guarantee across pages. Only live, authorized canonical rows match.
 * Returns false, with no IDs, if the store or scan exceeds the documented
 * DIRECTEYE search work ceiling; never returns a partial page as complete.
 * Requires an active record principal, not a provisioned feed index identity;
 * keyword must be a nonempty, at-most-128-byte literal string. The caller
 * frees each ID and the array via qihse_kv_directeye_search_free. */
#define QIHSE_KV_DIRECTEYE_SEARCH_MAX_PAGE 32u
bool qihse_kv_directeye_search_user(qihse_kv_store_t* store, qihse_user_t* user,
    const char* keyword, const char* after_id, size_t limit,
    char*** out_ids, size_t* out_count);
void qihse_kv_directeye_search_free(char** ids, size_t count);
/* Authorization-aware key-only iteration. Does not read SSTable values. The
 * callback runs under the store read lock and must not mutate this store. */
bool qihse_kv_foreach_key_user(qihse_kv_store_t* store, qihse_user_t* user,
                               qihse_kv_key_iter_cb cb, void* user_data);
/* Same authorized key-only iterator; reports the earliest live authorized TTL
 * in Unix milliseconds (zero when no TTL). A caller can invalidate a cursor
 * at that deadline rather than silently skipping an expired key next page. */
bool qihse_kv_foreach_key_expiry_user(qihse_kv_store_t* store, qihse_user_t* user,
    qihse_kv_key_iter_cb cb, void* user_data, uint64_t* earliest_expiry_ms);
void qihse_kv_foreach(qihse_kv_store_t* store, qihse_kv_iter_cb cb, void* user_data);

/* Metadata-carrying enumeration.  The classification and SCI are read from
 * the SAME record read that produced value, so a projection that copies them
 * onto derived state (an inverted index, a cache) cannot pick up a newer ACL
 * than the bytes it copied.  A per-key qihse_kv_meta_user() lookup would open
 * exactly that race.  Same authorization gate as qihse_kv_foreach_user. */
typedef bool (*qihse_kv_iter_meta_cb)(const char* key, const char* value,
                                      uint16_t classification,
                                      uint16_t sci_compartment,
                                      void* user_data);
bool qihse_kv_foreach_meta_user(qihse_kv_store_t* store, qihse_user_t* user,
                                qihse_kv_iter_meta_cb cb, void* user_data);

/* Enumerate only records both visible to a live actor and within an explicit
 * delegated label. The label filter runs before any callback sees a value. */
bool qihse_kv_foreach_meta_bounded_user(qihse_kv_store_t* store,
    qihse_user_t* actor, uint16_t max_classification, uint16_t allowed_sci,
    qihse_kv_iter_meta_cb cb, void* user_data);

size_t qihse_kv_clear_user(qihse_kv_store_t* store, qihse_user_t* user);
size_t qihse_kv_clear(qihse_kv_store_t* store);

size_t qihse_kv_count_user(qihse_kv_store_t* store, qihse_user_t* user);
size_t qihse_kv_count(qihse_kv_store_t* store);

/* Operator-triggered durability (RESP SAVE / BGSAVE):
 *   1. fsync the WAL (stdio buffer out, then the fd itself),
 *   2. flush the memtable into a new SSTable (atomic rename, file fsynced)
 *      and rotate the WAL empty -- skipped when the memtable is empty,
 *   3. fsync the data directory so the renames survive power loss.
 * Returns true on full success. NOT internally serialized: the caller must
 * hold the engine kv_lock write-side across the call (the RESP surface
 * does), so concurrent readers/writers are excluded for its duration. */
bool qihse_kv_sync_store(qihse_kv_store_t* store);

/* ── Change sequence and incremental (delta) export ──────────────────────
 *
 * Every authorized mutation (set with classification/SCI, delete, expiry
 * update, sweep tombstone) advances ONE store-global 64-bit monotonic
 * counter and is stamped with the sequence it received, on the record's
 * metadata, persisted with the record format: the text record header line
 * is versioned by FIELD COUNT ("key_len val_len expire classif sci [flags
 * [seq]]"), so a record written before sequences existed decodes with the
 * defined value 0 and every older snapshot, SSTable and fixture stays
 * readable.  Reads never advance the sequence; failed or unauthorized
 * mutations never advance it and never receive one; compaction preserves
 * stamped sequences; a load/restore preserves them and only ever RAISES the
 * high-water to the loaded file's maximum (it never re-stamps and never
 * regresses).  Crash recovery replays the WAL (whose binary format is
 * unchanged for compatibility) and re-stamps each replayed mutation with a
 * fresh sequence — order-preserving and monotonic.
 *
 * Records with sequence 0 (they predate the sequence, from pre-sequence
 * files) are never part of a delta: "seq > since" with since >= 0 excludes
 * them.  Bootstrap with a full export (which carries them), then track
 * deltas. */

/* The store's high-water sequence: the last sequence issued to an
 * authorized mutation (0 for a fresh store or NULL store).
 *
 * This is a store progress metric, not a classified read: it discloses no
 * key, value or classification.  But it DOES move when hidden mutations
 * occur, which is exactly why it is NOT what a restricted principal's delta
 * resumes from — use the delta export's resume point below, which only
 * advances on what the principal was allowed to see. */
uint64_t qihse_kv_change_seq(qihse_kv_store_t* store);

/* Store-local invalidation marker for derived projections. Starts at 1 on
 * creation and advances after a successful restore or SSTable compaction.
 * A changed marker requires a full authorized reconciliation: delta export
 * may no longer contain removed keys. This is NOT persistent across store
 * instances; always rebaseline on startup regardless of its value. Sample
 * before and after a reconciliation/delta pass and discard work if changed.
 * Like change_seq, this is a store progress metric, not a data read. */
uint64_t qihse_kv_projection_epoch(qihse_kv_store_t* store);
/* Random instance identity; never persisted or reused to authorize old projections. */
uint64_t qihse_kv_instance_id(qihse_kv_store_t* store);

/* Read both projection source markers under the store read lock. Unlike two
 * independent atomic loads, this cannot observe a sequence issued by an
 * in-flight writer before its trie mutation completes. Capture before and
 * after an authorized full snapshot/delta pass; publish only if both pairs
 * match. A caller still MUST rebaseline after restart (epoch is process-local)
 * and recheck authorization and canonical content when serving candidates. */
bool qihse_kv_projection_marker(qihse_kv_store_t* store,
                                uint64_t* out_seq, uint64_t* out_epoch);

/* One delta record: the principal-visible state of one key whose last
 * mutation carries a sequence above the caller's cursor.  A tombstone
 * carries the deletion (value is NULL, tombstone true) at the deleted
 * record's classification/SCI — the deletion is as protected as the record
 * it removed. */
typedef struct {
    char* key;
    char* value;              /* NULL iff tombstone */
    uint64_t change_seq;
    uint16_t classification;
    uint16_t sci_compartment;
    uint64_t expire_time_ms;
    bool tombstone;
} qihse_kv_delta_record_t;

/* Authenticated same-handle checkpoint for a local CT-disabled durable source.
 * Only the active bootstrap Operator (id0, tenant0) may observe this whole-store
 * fence. Refuses busy/bulk/batch, recovery-pending, replica, inherited and view
 * handles; output is unchanged on failure. Restore/GC may advance the epoch
 * without changing sequence; retain the instance and compare ALL three fields.
 * This alone is not a shared cross-store backup or a logical-TTL freeze. */
typedef struct {
    uint64_t instance_id;
    uint64_t change_seq;
    uint64_t projection_epoch;
} qihse_kv_snapshot_checkpoint_t;
bool qihse_kv_snapshot_checkpoint_user(qihse_kv_store_t* store,
    const qihse_user_t* user, qihse_kv_snapshot_checkpoint_t* checkpoint);

void qihse_kv_delta_records_free(qihse_kv_delta_record_t* records, size_t count);

/* Export the delta since `since_seq`: every record whose stamped sequence
 * is STRICTLY greater than `since_seq`, in ascending sequence order,
 * with expired replacements represented as label-preserving tombstones at
 * their original sequence so a lagging consumer removes its older value,
 * enumerated through the same authorization-aware iteration as the full
 * export (each record checked with qihse_auth_can_access at THIS, the
 * lowest data-retrieval layer — AGENTS.md invariant 1).  A NULL user keeps
 * this layer's family convention: the deliberately unclassified-only view
 * (never a bypass); higher layers that must refuse NULL add their own gate.
 *
 * *out_resume_seq is the continuation point for the next call.
 *
 * METADATA-DISCLOSURE DECISION (default and ONLY form — there is no
 * opt-in alternative): the resume point is the highest sequence among the
 * records THIS principal was ALLOWED to see, never the store-global
 * high-water.  Mutations the principal may not see are filtered out before
 * the resume point is computed, so they are never enumerated, and comparing
 * successive resume points cannot reveal how many hidden mutations
 * occurred: the resume point simply does not move until the principal is
 * allowed to see something newer.  The cost is that records between the
 * resume point and the global high-water are re-scanned (a sequence compare
 * during iteration) and skipped on every export.  A "global high-water with
 * gaps visible" form would disclose the count of hidden mutations and is
 * therefore not provided.
 *
 * If the caller's view produced no records, the resume point equals
 * `since_seq` unchanged.  A delta holds each key's LATEST state (an
 * intermediate overwrite is superseded, last-writer-wins).
 *
 * Known boundary: a tombstone can be physically dropped by compaction
 * (qihse_kv_sweep_expired / clear) after the delta that carried it was
 * consumed; a deletion whose tombstone is compacted away before any export
 * saw it is not re-deliverable — consumers that must not miss deletes
 * should take deltas before compaction GC or re-baseline with a full
 * export.  Similarly, a caller holding a cursor from BEFORE a
 * qihse_kv_load_user() restore should re-baseline: the restore is not a
 * mutation and does not re-stamp the restored records.
 *
 * Returns 0 on success; -1 on iteration/allocation failure (outputs zeroed,
 * nothing partially returned); this form filters rather than refusing
 * whole — a partial-by-clearance delta IS the delta contract. */
int qihse_kv_export_incremental_user(qihse_kv_store_t* store, qihse_user_t* user,
                                     uint64_t since_seq,
                                     qihse_kv_delta_record_t** out_records,
                                     size_t* out_count, uint64_t* out_resume_seq);
/* Bounded namespace form used by the replication wire handler. Retains only
 * the earliest records that fit both limits; temporary record storage is
 * bounded by max_bytes plus one candidate record. Returns -1 and zeroed
 * outputs if any authorized matching record exceeds max_bytes (the caller
 * must increase the bound or rebaseline, never advance past that record). */
int qihse_kv_export_incremental_user_bounded(qihse_kv_store_t* store,
                                     qihse_user_t* user, const char* namespace_glob,
                                     uint64_t since_seq, size_t max_records,
                                     size_t max_bytes,
                                     qihse_kv_delta_record_t** out_records,
                                     size_t* out_count, uint64_t* out_resume_seq);
/* Identical bounded export with a completeness signal for projection workers.
 * out_complete is false on failure or if ANY authorized matching row did not
 * fit either bound. A false value on success requires continuation with the
 * returned principal-visible resume cursor; do not publish this as a fully
 * reconciled source boundary. It is true even for a successful empty delta. */
int qihse_kv_export_incremental_user_bounded_complete(qihse_kv_store_t* store,
    qihse_user_t* user, const char* namespace_glob, uint64_t since_seq,
    size_t max_records, size_t max_bytes,
    qihse_kv_delta_record_t** out_records, size_t* out_count,
    uint64_t* out_resume_seq, bool* out_complete);

/* File form of the same delta: the store's text record stream (v4 headers,
 * sequences and tombstones included), written atomically like
 * qihse_kv_save_user.  Same authorization-filtering semantics and resume
 * point as qihse_kv_export_incremental_user; same return convention as
 * qihse_kv_save_user (0, -1 error). */
int qihse_kv_save_delta_user(qihse_kv_store_t* store, const char* filepath,
                             qihse_user_t* user, uint64_t since_seq,
                             uint64_t* out_resume_seq);

#ifdef __cplusplus
}
#endif

#endif /* QIHSE_KV_STORE_H */

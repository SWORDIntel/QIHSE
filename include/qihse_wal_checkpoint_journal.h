#ifndef QIHSE_WAL_CHECKPOINT_JOURNAL_H
#define QIHSE_WAL_CHECKPOINT_JOURNAL_H

#include "qihse_auth.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QIHSE_WAL_HEAD_MAX 544u
#define QIHSE_WAL_DESCRIPTOR_LEN 81u
#define QIHSE_WAL_ENTRIES_MAX 64u

typedef struct qihse_wal_journal qihse_wal_journal_t;
typedef struct qihse_wal_authority qihse_wal_authority_t;
typedef enum {
    QIHSE_WAL_OK = 0, QIHSE_WAL_UNKNOWN, QIHSE_WAL_DENIED,
    QIHSE_WAL_INVALID, QIHSE_WAL_CONFLICT, QIHSE_WAL_REUSED,
    QIHSE_WAL_FENCED, QIHSE_WAL_IO, QIHSE_WAL_CORRUPT,
    QIHSE_WAL_REPLAY, QIHSE_WAL_UNAVAILABLE
} qihse_wal_result_t;

/* No WAL plaintext, DEK, or filename derived from untrusted identity is stored.
 * A private 0700 directory dedicated to this journal is required. An instance
 * becomes unavailable after an uncertain write/sync; reopen to reconcile. */
qihse_wal_journal_t *qihse_wal_journal_open(const char *private_dir);
void qihse_wal_journal_close(qihse_wal_journal_t *journal);

/* Multi-WAL authority: existing owner-private 0700 root, one SHA-384-derived
 * private child per canonical identity. Only enroll creates a child/journal;
 * all other operations return UNKNOWN for an absent identity. One child is
 * opened per request, under a root flock shared with other authority handles. */
qihse_wal_authority_t *qihse_wal_authority_open(const char *private_root);
void qihse_wal_authority_close(qihse_wal_authority_t *authority);
qihse_wal_result_t qihse_wal_authority_enroll(qihse_wal_authority_t *,
    const qihse_user_t *, const uint8_t *genesis, size_t genesis_len);
qihse_wal_result_t qihse_wal_authority_load(qihse_wal_authority_t *,
    const qihse_user_t *, const uint8_t *identity, size_t identity_len,
    uint8_t head[QIHSE_WAL_HEAD_MAX], size_t *head_len, uint64_t *fence_epoch);
qihse_wal_result_t qihse_wal_authority_fence(qihse_wal_authority_t *,
    const qihse_user_t *, const uint8_t *identity, size_t identity_len,
    uint64_t higher_epoch);
qihse_wal_result_t qihse_wal_authority_advance(qihse_wal_authority_t *,
    const qihse_user_t *, const uint8_t *expected, size_t expected_len,
    const uint8_t *next, size_t next_len, const uint8_t *descriptors, size_t count);

/* Enrollment/fencing require a live system-domain Operator. Reads and writes
 * use that same gate; NULL and non-Operator users are always denied. Caller
 * supplies canonical SHRINK CheckpointHead bytes, including the identity. */
qihse_wal_result_t qihse_wal_journal_enroll(qihse_wal_journal_t *,
    const qihse_user_t *, const uint8_t *genesis, size_t genesis_len);
qihse_wal_result_t qihse_wal_journal_load(qihse_wal_journal_t *,
    const qihse_user_t *, const uint8_t *identity, size_t identity_len,
    uint8_t head[QIHSE_WAL_HEAD_MAX], size_t *head_len, uint64_t *fence_epoch);
qihse_wal_result_t qihse_wal_journal_fence(qihse_wal_journal_t *,
    const qihse_user_t *, const uint8_t *identity, size_t identity_len,
    uint64_t higher_epoch);
qihse_wal_result_t qihse_wal_journal_advance(qihse_wal_journal_t *,
    const qihse_user_t *, const uint8_t *expected, size_t expected_len,
    const uint8_t *next, size_t next_len,
    const uint8_t *descriptors, size_t count);

/* Test-only fault hook: stage 1 before append, 2 before journal fsync,
 * 3 before directory fsync. Returning nonzero fences this instance. */
void qihse_wal_journal_set_fault(qihse_wal_journal_t *,
    int (*hook)(int stage, void *arg), void *arg);
#ifdef __cplusplus
}
#endif
#endif

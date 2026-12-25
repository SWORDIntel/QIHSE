/*
 * QIHSE single-file container format (.qdb).
 *
 * Layout:
 *   [File header  – QIHSE_CTR_HEADER_SIZE bytes]
 *   [Section table – QIHSE_CTR_MAX_SECTIONS * QIHSE_CTR_SECTION_ENTRY_SIZE bytes]
 *   [Section payloads at declared offsets]
 *
 * All multi-byte values are little-endian.
 * V1 stores WAL length in the section table. V2 makes WAL the final file
 * extent and derives its length from EOF, so WAL appends do not rewrite
 * section metadata. V1 remains readable and upgrades atomically on its first
 * WAL mutation. V1-only binaries reject V2 files; upgrade all readers/writers
 * before moving V2 containers back to an older deployment.
 * Atomic flush: mkstemp on private <path>.tmp.XXXXXX, fsync, rename over destination.
 * The writer lock uses fcntl(F_OFD_SETLK), tied to the open description.
 * Platforms without OFD locks fail closed; there is no F_SETLK fallback.
 */

#ifndef QIHSE_CONTAINER_H
#define QIHSE_CONTAINER_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "qihse_pqc_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Section IDs ──────────────────────────────────────────────────── */
#define QIHSE_CTR_SEC_MANIFEST  0x0001u
#define QIHSE_CTR_SEC_WAL       0x0002u
#define QIHSE_CTR_SEC_INDEX     0x0003u
#define QIHSE_CTR_SEC_IDMAP     0x0004u
#define QIHSE_CTR_SEC_VECTORS   0x0005u
#define QIHSE_CTR_SEC_METADATA  0x0006u
#define QIHSE_CTR_SEC_TRINARY   0x0007u
#define QIHSE_CTR_SEC_MAGNITUDE 0x0008u
#define QIHSE_CTR_SEC_GRAPH     0x0009u
#define QIHSE_CTR_SEC_INT8      0x000Au
#define QIHSE_CTR_SEC_TIER      0x000Bu
#define QIHSE_CTR_SEC_EDGES     0x000Cu
#define QIHSE_CTR_SEC_KEY       0x1000u
#define QIHSE_CTR_SEC_SIGNATURE 0x1001u

#define QIHSE_CTR_NUM_SECTIONS  14u

/* ── Layout constants ─────────────────────────────────────────────── */
#define QIHSE_CTR_MAGIC         "QIHSEQDB"
#define QIHSE_CTR_VERSION_V1    1u
#define QIHSE_CTR_VERSION       2u
#define QIHSE_CTR_HEADER_SIZE   80u
#define QIHSE_CTR_SECTION_ENTRY_SIZE 80u
#define QIHSE_CTR_MAX_SECTIONS  QIHSE_CTR_NUM_SECTIONS
/* Table offset immediately follows the file header */
#define QIHSE_CTR_TABLE_OFFSET  QIHSE_CTR_HEADER_SIZE
#define QIHSE_CTR_TABLE_SIZE    (QIHSE_CTR_MAX_SECTIONS * QIHSE_CTR_SECTION_ENTRY_SIZE)
/* First payload byte starts after header + table */
#define QIHSE_CTR_PAYLOAD_BASE  (QIHSE_CTR_HEADER_SIZE + QIHSE_CTR_TABLE_SIZE)

/* ── Structs ──────────────────────────────────────────────────────── */

typedef struct qihse_ctr_section_s {
    uint16_t section_id;   /* QIHSE_CTR_SEC_* */
    uint16_t flags;
    uint32_t reserved;
    uint64_t offset;       /* Byte offset from start of file */
    uint64_t length;       /* Payload byte count */
    uint8_t  hmac_sha384[48]; /* HMAC-SHA-384 of payload */
} qihse_ctr_section_t;

/*
 * In-memory view of a container opened for reading/writing.
 * Callers must not modify fields directly; use the API functions.
 */
typedef struct qihse_container_s {
    int fd;
    char* path;            /* Owned copy of the file path */
    bool locked;
    bool read_only;        /* True when opened via qihse_ctr_open_read */
    bool write_uncertain;  /* Failed WAL append could not be rolled back */
    uint32_t format_version;
    bool skip_integrity;   /* Only in explicit QIHSE_ALLOW_INSECURE_CONTAINER=1 test mode */
    bool parallel_crc;     /* Use parallel fingerprint for CRC (production fast path) */
    bool use_crc32c;       /* Use CRC32C (SSE4.2) instead of FNV-1a for verification */
    int  crc_threads;      /* Thread count for parallel CRC (0 = auto) */
    qihse_ctr_section_t sections[QIHSE_CTR_MAX_SECTIONS];
    uint32_t section_count;
    qihse_pqc_ctx_t pqc_ctx;
} qihse_container_t;

/* ── Lifecycle ────────────────────────────────────────────────────── */

/*
 * Open an existing .qdb file for reading.
 * Returns true and populates *ctr on success.
 */
bool qihse_ctr_open_read(const char* path, qihse_container_t* ctr);

/*
 * Open or create a .qdb file for read/write access.
 * Acquires an OFD write lock; fails if any independent writer holds the lock.
 * On create, initialises an empty section table and syncs both the new inode
 * and its parent directory before reporting success. A sync failure returns
 * false; the path may still exist, so callers must treat creation as failed
 * and its durability as uncertain.
 */
bool qihse_ctr_open_write(const char* path, bool create, qihse_container_t* ctr);

/*
 * Close the container fd and release the lock.  Always call this even
 * after a failed open to avoid resource leaks.
 */
void qihse_ctr_close(qihse_container_t* ctr);

/* ── Section access ───────────────────────────────────────────────── */

/*
 * Find a section entry by ID.  Returns NULL if not present or length==0.
 */
const qihse_ctr_section_t* qihse_ctr_find_section(const qihse_container_t* ctr,
                                                   uint16_t section_id);

/*
 * Allocate a buffer and read the full payload for section_id.
 * Sets *out and *out_size.  Caller must free(*out).
 * Returns false if the section is missing, empty, or MAC computation fails.
 * Non-WAL payloads are HMAC-verified unless explicit insecure mode is enabled.
 * WARNING: v1 does not authenticate section identities/metadata or WAL payloads.
 */
bool qihse_ctr_read_section_alloc(const qihse_container_t* ctr,
                                  uint16_t section_id,
                                  uint8_t** out,
                                  size_t* out_size);

/*
 * Read exactly `size` bytes of section_id at byte offset `sec_offset`
 * within the section payload into caller-supplied `buf`.
 * Streams verification of the full section before copying the requested slice.
 * Costs O(section length) I/O and O(size + 64 KiB) temporary memory: v1 has
 * no independently authenticated chunks. Zero-size reads do not access buf.
 * v1 WAL remains subject to the documented legacy integrity limitation.
 */
bool qihse_ctr_read_section_at(const qihse_container_t* ctr,
                                uint16_t section_id,
                                void* buf,
                                size_t size,
                                uint64_t sec_offset);

/*
 * Return the current length of a section (0 if absent).
 */
uint64_t qihse_ctr_section_length(const qihse_container_t* ctr, uint16_t section_id);

/* ── Atomic flush (snapshot sections) ────────────────────────────── */

typedef struct qihse_ctr_section_buf_s {
    uint16_t section_id;
    const void* data;
    size_t size;
} qihse_ctr_section_buf_t;

/*
 * Write a new container to <path>.tmp with the provided section payloads,
 * fsync, then rename over <path>. The replacement inode is locked before
 * rename, becomes ctr->fd, and the parent directory is fsynced. A failed
 * directory fsync means durability is uncertain even though rename succeeded.
 * Sections not listed in bufs[] are preserved from the existing ctr if
 * present; pass NULL data or size==0 to omit a section.
 */
bool qihse_ctr_flush(qihse_container_t* ctr,
                     const qihse_ctr_section_buf_t* bufs,
                     size_t buf_count);

/* ── WAL append helpers ───────────────────────────────────────────── */

/*
 * Append `size` bytes at the end of the WAL section, extending the
 * section. V1 containers are atomically upgraded to V2 on their first WAL
 * mutation. V2 derives WAL length from EOF, so append does not rewrite section
 * metadata. This helper does not authenticate WAL; vector WAL v2 callers
 * must independently MAC each record with qihse_ctr_wal_record_mac.
 * Does NOT fsync; caller is responsible.
 */
bool qihse_ctr_wal_append(qihse_container_t* ctr, const void* data, size_t size);

/* Domain-separated WAL v2 record MAC, keyed by the same verified container key.
 * The zero test key is available only under explicit insecure-container opt-in. */
bool qihse_ctr_wal_record_mac(const void* record, size_t size, uint8_t out[48]);
/* Verify a record against the container key using bounded streaming I/O. */
bool qihse_ctr_wal_record_verify_at(const qihse_container_t* ctr, uint64_t offset,
                                    uint64_t size, const uint8_t expected[48]);

/*
 * Truncate the WAL section to `new_length` bytes. V2 truncates the file because
 * WAL is its final extent; V1 is atomically upgraded before truncation.
 */
bool qihse_ctr_wal_truncate(qihse_container_t* ctr, uint64_t new_length);

/* Sync the inode and its parent entry, including a replacement published by a
 * prior uncertain flush. Append itself remains unsynced. */
bool qihse_ctr_fsync(qihse_container_t* ctr);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* QIHSE_CONTAINER_H */

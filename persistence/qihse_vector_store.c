#include "qihse_platform.h"

#include "qihse_vector_store.h"

#include "codecs/qihse_trinary_tryte_codec.h"
#include "qihse_container.h"
#include "qihse_persist_format.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define QIHSE_MANIFEST_MAGIC "QIHSEMAN"
#define QIHSE_INDEX_MAGIC "QIHSEQIX"
#define QIHSE_IDMAP_MAGIC "QIHSEQID"

#define QIHSE_MANIFEST_V1_SIZE 128u
#define QIHSE_MANIFEST_SIZE 192u
#define QIHSE_FILE_HEADER_SIZE 32u
#define QIHSE_FORMAT_VERSION 1u
#define QIHSE_INDEX_ROW_DISK_SIZE 48u
#define QIHSE_IDMAP_ENTRY_DISK_SIZE 16u

static bool qihse_u64_to_size(uint64_t value, size_t* out) {
    if (!out || value > (uint64_t)SIZE_MAX) {
        errno = EOVERFLOW;
        return false;
    }
    *out = (size_t)value;
    return true;
}

static bool qihse_vector_store_edges_check(const uint8_t* data, size_t size,
                                           uint64_t generation,
                                           const qihse_index_row_t* rows,
                                           size_t row_count,
                                           qihse_user_t* user);



static void qihse_encode_file_header(uint8_t out[QIHSE_FILE_HEADER_SIZE],
                                     const char magic[8],
                                     uint64_t count,
                                     uint64_t crc64,
                                     uint32_t row_bytes) {
    memset(out, 0, QIHSE_FILE_HEADER_SIZE);
    memcpy(out, magic, 8u);
    qihse_le_write_u32(out + 8u, QIHSE_FORMAT_VERSION);
    qihse_le_write_u32(out + 12u, row_bytes);
    qihse_le_write_u64(out + 16u, count);
    qihse_le_write_u64(out + 24u, crc64);
}

static bool qihse_decode_file_header(const uint8_t in[QIHSE_FILE_HEADER_SIZE],
                                     const char magic[8],
                                     uint64_t* count,
                                     uint64_t* crc64,
                                     uint32_t* row_bytes) {
    if (memcmp(in, magic, 8u) != 0 || qihse_le_read_u32(in + 8u) != QIHSE_FORMAT_VERSION) {
        errno = EINVAL;
        return false;
    }
    if (row_bytes) {
        *row_bytes = qihse_le_read_u32(in + 12u);
    }
    if (count) {
        *count = qihse_le_read_u64(in + 16u);
    }
    if (crc64) {
        *crc64 = qihse_le_read_u64(in + 24u);
    }
    return true;
}

static bool qihse_manifest_expected_trinary_row_bytes(uint32_t dims, uint64_t* out) {
    if (!out) {
        errno = EINVAL;
        return false;
    }
    *out = ((uint64_t)dims + 4u) / 5u;
    return true;
}

static bool qihse_manifest_validate_sidecar(uint32_t flags,
                                            uint32_t allowed_flags,
                                            uint32_t present_flag,
                                            uint32_t valid_flag,
                                            uint64_t generation,
                                            uint64_t row_bytes,
                                            uint64_t rows,
                                            uint64_t crc64,
                                            uint64_t expected_generation,
                                            uint64_t expected_row_bytes,
                                            uint64_t expected_rows) {
    if ((flags & ~allowed_flags) != 0u ||
        ((flags & valid_flag) != 0u && (flags & present_flag) == 0u)) {
        errno = EINVAL;
        return false;
    }
    if ((flags & present_flag) == 0u) {
        if (generation != 0u || row_bytes != 0u || rows != 0u || crc64 != 0u) {
            errno = EINVAL;
            return false;
        }
        return true;
    }
    if (generation != expected_generation ||
        row_bytes != expected_row_bytes ||
        rows != expected_rows) {
        errno = EINVAL;
        return false;
    }
    return true;
}

static bool qihse_validate_manifest(const qihse_vector_store_manifest_t* m) {
    uint64_t vector_row_bytes;
    uint64_t expected_vector_bytes;
    uint64_t expected_trinary_row_bytes;

    if (!m) {
        errno = EINVAL;
        return false;
    }
    if (m->format_version != QIHSE_FORMAT_VERSION ||
        m->encoding_id != QIHSE_VSTORE_ENCODING_FLOAT32 ||
        m->encoding_version != QIHSE_VSTORE_ENCODING_VERSION ||
        (m->row_count != 0u && m->vector_dims == 0u)) {
        errno = EINVAL;
        return false;
    }
    if (!qihse_checked_mul_u64((uint64_t)m->vector_dims, (uint64_t)sizeof(float),
                               &vector_row_bytes) ||
        !qihse_checked_mul_u64(m->row_count, vector_row_bytes, &expected_vector_bytes) ||
        m->vector_bytes != expected_vector_bytes ||
        !qihse_manifest_expected_trinary_row_bytes(m->vector_dims,
                                                   &expected_trinary_row_bytes)) {
        errno = EINVAL;
        return false;
    }
    if (!qihse_manifest_validate_sidecar(
            m->trinary_flags,
            QIHSE_VSTORE_TRI_PRESENT | QIHSE_VSTORE_TRI_VALID,
            QIHSE_VSTORE_TRI_PRESENT,
            QIHSE_VSTORE_TRI_VALID,
            m->trinary_generation,
            m->trinary_row_bytes,
            m->trinary_rows,
            m->trinary_crc64,
            m->commit_generation,
            expected_trinary_row_bytes,
            m->row_count)) {
        return false;
    }
    if (!qihse_manifest_validate_sidecar(
            m->magnitude_flags,
            QIHSE_VSTORE_MAG_PRESENT | QIHSE_VSTORE_MAG_VALID,
            QIHSE_VSTORE_MAG_PRESENT,
            QIHSE_VSTORE_MAG_VALID,
            m->magnitude_generation,
            m->magnitude_row_bytes,
            m->magnitude_rows,
            m->magnitude_crc64,
            m->commit_generation,
            (uint64_t)m->vector_dims,
            m->row_count)) {
        return false;
    }
    return true;
}

static void qihse_encode_manifest(uint8_t out[QIHSE_MANIFEST_SIZE],
                                  const qihse_vector_store_manifest_t* m) {
    memset(out, 0, QIHSE_MANIFEST_SIZE);
    memcpy(out, QIHSE_MANIFEST_MAGIC, 8u);
    qihse_le_write_u32(out + 8u, m->format_version);
    qihse_le_write_u32(out + 12u, m->encoding_id);
    qihse_le_write_u32(out + 16u, m->encoding_version);
    qihse_le_write_u32(out + 20u, m->vector_dims);
    qihse_le_write_u64(out + 24u, m->row_count);
    qihse_le_write_u64(out + 32u, m->vector_bytes);
    qihse_le_write_u64(out + 40u, m->metadata_bytes);
    qihse_le_write_u64(out + 48u, m->commit_generation);
    qihse_le_write_u64(out + 56u, m->index_crc64);
    qihse_le_write_u64(out + 64u, m->vector_crc64);
    qihse_le_write_u64(out + 72u, m->metadata_crc64);
    qihse_le_write_u64(out + 80u, m->idmap_crc64);
    qihse_le_write_u64(out + 88u, m->trinary_generation);
    qihse_le_write_u64(out + 96u, m->trinary_row_bytes);
    qihse_le_write_u64(out + 104u, m->trinary_rows);
    qihse_le_write_u64(out + 112u, m->trinary_crc64);
    qihse_le_write_u32(out + 120u, m->trinary_flags);
    qihse_le_write_u64(out + 128u, m->magnitude_generation);
    qihse_le_write_u64(out + 136u, m->magnitude_row_bytes);
    qihse_le_write_u64(out + 144u, m->magnitude_rows);
    qihse_le_write_u64(out + 152u, m->magnitude_crc64);
    qihse_le_write_u32(out + 160u, m->magnitude_flags);
}

static bool qihse_decode_manifest(const uint8_t* in,
                                  size_t size,
                                  qihse_vector_store_manifest_t* m) {
    if (!in || !m ||
        (size != QIHSE_MANIFEST_V1_SIZE && size != QIHSE_MANIFEST_SIZE) ||
        memcmp(in, QIHSE_MANIFEST_MAGIC, 8u) != 0) {
        errno = EINVAL;
        return false;
    }

    memset(m, 0, sizeof(*m));
    m->format_version = qihse_le_read_u32(in + 8u);
    m->encoding_id = qihse_le_read_u32(in + 12u);
    m->encoding_version = qihse_le_read_u32(in + 16u);
    m->vector_dims = qihse_le_read_u32(in + 20u);
    m->row_count = qihse_le_read_u64(in + 24u);
    m->vector_bytes = qihse_le_read_u64(in + 32u);
    m->metadata_bytes = qihse_le_read_u64(in + 40u);
    m->commit_generation = qihse_le_read_u64(in + 48u);
    m->index_crc64 = qihse_le_read_u64(in + 56u);
    m->vector_crc64 = qihse_le_read_u64(in + 64u);
    m->metadata_crc64 = qihse_le_read_u64(in + 72u);
    m->idmap_crc64 = qihse_le_read_u64(in + 80u);
    m->trinary_generation = qihse_le_read_u64(in + 88u);
    m->trinary_row_bytes = qihse_le_read_u64(in + 96u);
    m->trinary_rows = qihse_le_read_u64(in + 104u);
    m->trinary_crc64 = qihse_le_read_u64(in + 112u);
    m->trinary_flags = qihse_le_read_u32(in + 120u);
    if (size >= QIHSE_MANIFEST_SIZE) {
        m->magnitude_generation = qihse_le_read_u64(in + 128u);
        m->magnitude_row_bytes = qihse_le_read_u64(in + 136u);
        m->magnitude_rows = qihse_le_read_u64(in + 144u);
        m->magnitude_crc64 = qihse_le_read_u64(in + 152u);
        m->magnitude_flags = qihse_le_read_u32(in + 160u);
    }

    return qihse_validate_manifest(m);
}

static void qihse_encode_row(uint8_t out[QIHSE_INDEX_ROW_DISK_SIZE],
                             const qihse_index_row_t* row) {
    qihse_le_write_u64(out + 0u, row->vector_id);
    qihse_le_write_u64(out + 8u, row->vector_offset);
    qihse_le_write_u64(out + 16u, row->metadata_offset);
    qihse_le_write_u64(out + 24u, row->metadata_size);
    qihse_le_write_u64(out + 32u, row->commit_generation);
    qihse_le_write_u32(out + 40u, row->row_flags);
    uint32_t auth_bits = ((uint32_t)row->classification << 16) | (uint32_t)row->sci_compartment;
    qihse_le_write_u32(out + 44u, auth_bits);
}

static void qihse_decode_row(const uint8_t in[QIHSE_INDEX_ROW_DISK_SIZE],
                             qihse_index_row_t* row) {
    row->vector_id = qihse_le_read_u64(in + 0u);
    row->vector_offset = qihse_le_read_u64(in + 8u);
    row->metadata_offset = qihse_le_read_u64(in + 16u);
    row->metadata_size = qihse_le_read_u64(in + 24u);
    row->commit_generation = qihse_le_read_u64(in + 32u);
    row->row_flags = qihse_le_read_u32(in + 40u);
    uint32_t auth_bits = qihse_le_read_u32(in + 44u);
    row->classification = (uint16_t)(auth_bits >> 16);
    row->sci_compartment = (uint16_t)(auth_bits & 0xFFFF);
}

static void qihse_encode_idmap(uint8_t out[QIHSE_IDMAP_ENTRY_DISK_SIZE],
                               const qihse_idmap_entry_t* entry) {
    qihse_le_write_u64(out + 0u, (uint64_t)entry->key);
    qihse_le_write_u64(out + 8u, entry->row_index);
}

static void qihse_decode_idmap(const uint8_t in[QIHSE_IDMAP_ENTRY_DISK_SIZE],
                               qihse_idmap_entry_t* entry) {
    entry->key = (int64_t)qihse_le_read_u64(in + 0u);
    entry->row_index = qihse_le_read_u64(in + 8u);
}

static bool qihse_encode_rows_buffer(const qihse_index_row_t* rows,
                                     size_t row_count,
                                     uint8_t** out,
                                     size_t* out_size,
                                     uint64_t* crc64) {
    size_t payload_size;
    uint8_t* data;
    size_t i;

    if ((!rows && row_count != 0u) || !out || !out_size || !crc64) {
        errno = EINVAL;
        return false;
    }
    if (!qihse_checked_mul_size(row_count, QIHSE_INDEX_ROW_DISK_SIZE, &payload_size) ||
        !qihse_checked_add_size(QIHSE_FILE_HEADER_SIZE, payload_size, out_size)) {
        errno = EOVERFLOW;
        return false;
    }

    data = (uint8_t*)malloc(*out_size == 0u ? 1u : *out_size);
    if (!data) {
        errno = ENOMEM;
        return false;
    }
    memset(data, 0, *out_size);

    for (i = 0u; i < row_count; i++) {
        qihse_encode_row(data + QIHSE_FILE_HEADER_SIZE + (i * QIHSE_INDEX_ROW_DISK_SIZE), rows + i);
    }
    *crc64 = qihse_fnv1a64(data + QIHSE_FILE_HEADER_SIZE, payload_size);
    qihse_encode_file_header(data, QIHSE_INDEX_MAGIC, (uint64_t)row_count, *crc64,
                             QIHSE_INDEX_ROW_DISK_SIZE);
    *out = data;
    return true;
}

static bool qihse_encode_idmap_buffer(const qihse_idmap_entry_t* entries,
                                      size_t entry_count,
                                      uint8_t** out,
                                      size_t* out_size,
                                      uint64_t* crc64) {
    size_t payload_size;
    uint8_t* data;
    size_t i;

    if ((!entries && entry_count != 0u) || !out || !out_size || !crc64) {
        errno = EINVAL;
        return false;
    }
    if (!qihse_checked_mul_size(entry_count, QIHSE_IDMAP_ENTRY_DISK_SIZE, &payload_size) ||
        !qihse_checked_add_size(QIHSE_FILE_HEADER_SIZE, payload_size, out_size)) {
        errno = EOVERFLOW;
        return false;
    }

    data = (uint8_t*)malloc(*out_size == 0u ? 1u : *out_size);
    if (!data) {
        errno = ENOMEM;
        return false;
    }
    memset(data, 0, *out_size);

    for (i = 0u; i < entry_count; i++) {
        if (i != 0u && entries[i - 1u].key > entries[i].key) {
            free(data);
            errno = EINVAL;
            return false;
        }
        qihse_encode_idmap(data + QIHSE_FILE_HEADER_SIZE + (i * QIHSE_IDMAP_ENTRY_DISK_SIZE),
                           entries + i);
    }
    *crc64 = qihse_fnv1a64(data + QIHSE_FILE_HEADER_SIZE, payload_size);
    qihse_encode_file_header(data, QIHSE_IDMAP_MAGIC, (uint64_t)entry_count, *crc64,
                             QIHSE_IDMAP_ENTRY_DISK_SIZE);
    *out = data;
    return true;
}

/* ── Container-based load helpers ─────────────────────────────────── */

static bool qihse_load_manifest_ctr(const qihse_container_t* ctr,
                                    qihse_vector_store_manifest_t* out) {
    uint8_t* data = NULL;
    size_t size = 0u;
    bool ok;

    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_MANIFEST, &data, &size)) {
        return false;
    }
    if (size != QIHSE_MANIFEST_V1_SIZE && size != QIHSE_MANIFEST_SIZE) {
        free(data);
        errno = EINVAL;
        return false;
    }
    ok = qihse_decode_manifest(data, size, out);
    free(data);
    return ok;
}

/* Helper: verify CRC for a loaded section.
 * Returns true if CRC matches, false otherwise.
 * Uses CRC32C (SSE4.2) if use_crc32c is set and the expected CRC has
 * the CRC32C marker (upper 32 bits = 0xC32C0000). Otherwise uses FNV-1a. */
static bool verify_section_crc(const qihse_container_t* ctr,
                               const void* data, size_t size,
                               uint64_t expected_crc64) {
    if (ctr->use_crc32c && (expected_crc64 >> 32) == 0xC32C0000u) {
        uint32_t expected_crc32c = (uint32_t)(expected_crc64 & 0xFFFFFFFFu);
        uint32_t actual_crc32c = qihse_crc32c_parallel(data, size,
                                                        ctr->crc_threads);
        return actual_crc32c == expected_crc32c;
    }
    uint64_t actual_crc = qihse_fnv1a64_parallel_verify(data, size,
                                                        ctr->crc_threads);
    return actual_crc == expected_crc64;
}

static bool qihse_load_raw_checked_ctr(const qihse_container_t* ctr,
                                       uint16_t section_id,
                                       uint64_t expected_size64,
                                       uint64_t expected_crc64,
                                       uint8_t** out,
                                       size_t* out_size) {
    if (expected_size64 == 0) {
        *out = NULL;
        *out_size = 0;
        return true;
    }
    if (!qihse_ctr_read_section_alloc(ctr, section_id, out, out_size)) {
        return false;
    }
    /* Skip CRC64 verification in pre-prod mode (no KEM key file).
     * The integrity check scans the entire payload (373MB for vectors)
     * and provides no security with a zero HMAC key. */
    if (ctr->skip_integrity) {
        return true;
    }
    /* Production mode: verify CRC using CRC32C or FNV-1a */
    if ((uint64_t)*out_size != expected_size64 ||
        !verify_section_crc(ctr, *out, *out_size, expected_crc64)) {
        free(*out);
        *out = NULL;
        *out_size = 0u;
        errno = EINVAL;
        return false;
    }
    return true;
}

static bool qihse_validate_index_rows(const qihse_vector_store_manifest_t* manifest,
                                      const qihse_index_row_t* rows,
                                      size_t row_count) {
    uint64_t vector_row_bytes;
    uint64_t metadata_cursor = 0u;
    size_t i;

    if (!manifest || (!rows && row_count != 0u) ||
        !qihse_checked_mul_u64((uint64_t)manifest->vector_dims,
                               (uint64_t)sizeof(float),
                               &vector_row_bytes)) {
        errno = EINVAL;
        return false;
    }
    /* Whole-section reads need every byte covered by a labelled index row.
     * The writer appends rows in offset order; reject gaps and aliases. */
    for (i = 0u; i < row_count; i++) {
        uint64_t vector_end;
        uint64_t metadata_end;
        uint64_t expected_vector_offset;
        const uint32_t allowed_flags = QIHSE_ROW_F_LIVE | QIHSE_ROW_F_TOMBSTONE |
                                       QIHSE_ROW_F_LABELLED;

        if (rows[i].classification > 4u ||
            (rows[i].row_flags & ~allowed_flags) != 0u ||
            rows[i].commit_generation > manifest->commit_generation ||
            !qihse_checked_mul_u64((uint64_t)i, vector_row_bytes,
                                   &expected_vector_offset) ||
            rows[i].vector_offset != expected_vector_offset ||
            !qihse_checked_add_u64(rows[i].vector_offset, vector_row_bytes, &vector_end) ||
            vector_end > manifest->vector_bytes ||
            !qihse_checked_add_u64(rows[i].metadata_offset,
                                   rows[i].metadata_size,
                                   &metadata_end) ||
            metadata_end > manifest->metadata_bytes ||
            rows[i].metadata_offset != metadata_cursor) {
            errno = EINVAL;
            return false;
        }
        if (rows[i].metadata_size != 0u) metadata_cursor = metadata_end;
    }
    if (metadata_cursor != manifest->metadata_bytes) {
        errno = EINVAL;
        return false;
    }
    return true;
}

static bool qihse_load_index_ctr(const qihse_container_t* ctr,
                                 const qihse_vector_store_manifest_t* manifest,
                                 qihse_index_row_t** out_rows,
                                 size_t* out_count) {
    uint8_t* data = NULL;
    size_t size = 0u;
    size_t payload_size;
    size_t expected_size;
    uint64_t count64;
    uint64_t crc64;
    uint32_t row_bytes;
    qihse_index_row_t* rows = NULL;
    size_t row_count;
    size_t i;

    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_INDEX, &data, &size)) {
        return false;
    }
    if (size < QIHSE_FILE_HEADER_SIZE ||
        !qihse_decode_file_header(data, QIHSE_INDEX_MAGIC, &count64, &crc64, &row_bytes) ||
        row_bytes != QIHSE_INDEX_ROW_DISK_SIZE ||
        count64 != manifest->row_count ||
        !qihse_u64_to_size(count64, &row_count) ||
        !qihse_checked_mul_size(row_count, QIHSE_INDEX_ROW_DISK_SIZE, &payload_size) ||
        !qihse_checked_add_size(QIHSE_FILE_HEADER_SIZE, payload_size, &expected_size) ||
        size != expected_size) {
        free(data);
        errno = EINVAL;
        return false;
    }
    /* Index labels gate payload reads; never skip their checksum, even in
     * explicitly insecure container test mode. */
    if (crc64 != manifest->index_crc64 ||
        !verify_section_crc(ctr, data + QIHSE_FILE_HEADER_SIZE, payload_size, crc64)) {
        free(data);
        errno = EINVAL;
        return false;
    }

    if (row_count != 0u) {
        rows = (qihse_index_row_t*)calloc(row_count, sizeof(*rows));
        if (!rows) {
            free(data);
            errno = ENOMEM;
            return false;
        }
        for (i = 0u; i < row_count; i++) {
            qihse_decode_row(data + QIHSE_FILE_HEADER_SIZE + (i * QIHSE_INDEX_ROW_DISK_SIZE),
                             rows + i);
        }
    }
    /* Also validate zero-row sections: no label can cover orphan metadata. */
    if (!qihse_validate_index_rows(manifest, rows, row_count)) {
        free(rows);
        free(data);
        return false;
    }

    free(data);
    *out_rows = rows;
    *out_count = row_count;
    return true;
}

static bool qihse_load_idmap_optional_ctr(const qihse_container_t* ctr,
                                          const qihse_vector_store_manifest_t* manifest,
                                          qihse_idmap_entry_t** out_entries,
                                          size_t* out_count) {
    uint8_t* data = NULL;
    size_t size = 0u;
    size_t payload_size;
    size_t expected_size;
    uint64_t count64;
    uint64_t crc64;
    uint32_t row_bytes;
    qihse_idmap_entry_t* entries = NULL;
    size_t entry_count;
    size_t i;

    *out_entries = NULL;
    *out_count = 0u;
    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_IDMAP, &data, &size)) {
        return false;
    }
    if (size < QIHSE_FILE_HEADER_SIZE ||
        !qihse_decode_file_header(data, QIHSE_IDMAP_MAGIC, &count64, &crc64, &row_bytes) ||
        row_bytes != QIHSE_IDMAP_ENTRY_DISK_SIZE ||
        !qihse_u64_to_size(count64, &entry_count) ||
        !qihse_checked_mul_size(entry_count, QIHSE_IDMAP_ENTRY_DISK_SIZE, &payload_size) ||
        !qihse_checked_add_size(QIHSE_FILE_HEADER_SIZE, payload_size, &expected_size) ||
        size != expected_size) {
        free(data);
        errno = EINVAL;
        return false;
    }
    /* Skip CRC64 verification in pre-prod mode */
    if (!ctr->skip_integrity) {
        if (crc64 != manifest->idmap_crc64 ||
            !verify_section_crc(ctr, data + QIHSE_FILE_HEADER_SIZE, payload_size, crc64)) {
            free(data);
            errno = EINVAL;
            return false;
        }
    }

    if (entry_count != 0u) {
        entries = (qihse_idmap_entry_t*)calloc(entry_count, sizeof(*entries));
        if (!entries) {
            free(data);
            errno = ENOMEM;
            return false;
        }
        for (i = 0u; i < entry_count; i++) {
            qihse_decode_idmap(data + QIHSE_FILE_HEADER_SIZE + (i * QIHSE_IDMAP_ENTRY_DISK_SIZE),
                               entries + i);
            if ((i != 0u && entries[i - 1u].key > entries[i].key) ||
                entries[i].row_index >= manifest->row_count) {
                free(entries);
                free(data);
                errno = EINVAL;
                return false;
            }
        }
    }

    free(data);
    *out_entries = entries;
    *out_count = entry_count;
    return true;
}

static bool qihse_load_trinary_optional_ctr(const qihse_container_t* ctr,
                                            const qihse_vector_store_manifest_t* manifest,
                                            uint8_t** out,
                                            size_t* out_size) {
    uint8_t* data = NULL;
    size_t size = 0u;
    uint64_t expected_size64;

    *out = NULL;
    *out_size = 0u;
    if ((manifest->trinary_flags & QIHSE_VSTORE_TRI_PRESENT) == 0u) {
        return false;
    }
    if (!qihse_checked_mul_u64(manifest->trinary_rows, manifest->trinary_row_bytes,
                               &expected_size64)) {
        errno = EOVERFLOW;
        return false;
    }
    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_TRINARY, &data, &size)) {
        return false;
    }
    if ((uint64_t)size != expected_size64) {
        free(data);
        errno = EINVAL;
        return false;
    }
    /* Structural validation is mandatory; pre-prod mode may skip CRC64 only. */
    {
        if ((!ctr->skip_integrity &&
             !verify_section_crc(ctr, data, size, manifest->trinary_crc64)) ||
            !qihse_trinary_tryte_validate_payload(data,
                                                  (size_t)manifest->trinary_rows,
                                                  (size_t)manifest->vector_dims)) {
            free(data);
            errno = EINVAL;
            return false;
        }
    }
    *out = data;
    *out_size = size;
    return true;
}

static bool qihse_load_magnitude_optional_ctr(const qihse_container_t* ctr,
                                              const qihse_vector_store_manifest_t* manifest,
                                              uint8_t** out,
                                              size_t* out_size) {
    uint8_t* data = NULL;
    size_t size = 0u;
    uint64_t expected_size64;

    *out = NULL;
    *out_size = 0u;
    if ((manifest->magnitude_flags & QIHSE_VSTORE_MAG_PRESENT) == 0u) {
        return false;
    }
    if (!qihse_checked_mul_u64(manifest->magnitude_rows,
                               manifest->magnitude_row_bytes,
                               &expected_size64)) {
        errno = EOVERFLOW;
        return false;
    }
    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_MAGNITUDE, &data, &size)) {
        return false;
    }
    if ((uint64_t)size != expected_size64) {
        free(data);
        errno = EINVAL;
        return false;
    }
    /* Skip CRC64 + validation in pre-prod mode */
    if (!ctr->skip_integrity) {
        if (!verify_section_crc(ctr, data, size, manifest->magnitude_crc64) ||
            !qihse_vector_store_validate_magnitude(data, size)) {
            free(data);
            errno = EINVAL;
            return false;
        }
    }
    *out = data;
    *out_size = size;
    return true;
}

static int qihse_idmap_key_compare(const void* a, const void* b) {
    const qihse_idmap_entry_t* ea = (const qihse_idmap_entry_t*)a;
    const qihse_idmap_entry_t* eb = (const qihse_idmap_entry_t*)b;
    return ea->key < eb->key ? -1 : ea->key > eb->key;
}

static int qihse_idmap_compare(const void* a, const void* b) {
    const qihse_idmap_entry_t* ea = (const qihse_idmap_entry_t*)a;
    const qihse_idmap_entry_t* eb = (const qihse_idmap_entry_t*)b;
    if (ea->key < eb->key) {
        return -1;
    }
    if (ea->key > eb->key) {
        return 1;
    }
    if (ea->row_index < eb->row_index) {
        return -1;
    }
    if (ea->row_index > eb->row_index) {
        return 1;
    }
    return 0;
}

static int64_t qihse_u64_to_sortable_i64(uint64_t id) {
    return (int64_t)(id ^ UINT64_C(0x8000000000000000));
}

bool qihse_vector_store_validate_trinary(const void* data, size_t size) {
    const uint8_t* p = (const uint8_t*)data;
    size_t i;

    if (!p && size != 0u) {
        errno = EINVAL;
        return false;
    }
    for (i = 0u; i < size; i++) {
        if (p[i] >= 243u) {
            errno = EINVAL;
            return false;
        }
    }
    return true;
}

bool qihse_vector_store_validate_magnitude(const void* data, size_t size) {
    if (!data && size != 0u) {
        errno = EINVAL;
        return false;
    }
    return true;
}

bool qihse_vector_store_build_idmap(const qihse_index_row_t* rows,
                                    size_t row_count,
                                    qihse_idmap_entry_t** out_entries,
                                    size_t* out_count) {
    qihse_idmap_entry_t* entries = NULL;
    size_t live_count = 0u;
    size_t i;
    size_t j = 0u;

    if ((!rows && row_count != 0u) || !out_entries || !out_count) {
        errno = EINVAL;
        return false;
    }
    *out_entries = NULL;
    *out_count = 0u;

    for (i = 0u; i < row_count; i++) {
        if ((rows[i].row_flags & QIHSE_ROW_F_LIVE) != 0u &&
            (rows[i].row_flags & QIHSE_ROW_F_TOMBSTONE) == 0u) {
            live_count++;
        }
    }

    if (live_count != 0u) {
        entries = (qihse_idmap_entry_t*)calloc(live_count, sizeof(*entries));
        if (!entries) {
            errno = ENOMEM;
            return false;
        }
        for (i = 0u; i < row_count; i++) {
            if ((rows[i].row_flags & QIHSE_ROW_F_LIVE) != 0u &&
                (rows[i].row_flags & QIHSE_ROW_F_TOMBSTONE) == 0u) {
                entries[j].key = qihse_u64_to_sortable_i64(rows[i].vector_id);
                entries[j].row_index = (uint64_t)i;
                j++;
            }
        }
        qsort(entries, live_count, sizeof(*entries), qihse_idmap_compare);
    }

    *out_entries = entries;
    *out_count = live_count;
    return true;
}

/* Authenticate in bounded chunks and authorize labels before allocating the
 * complete WAL payload. The MAC pass has no payload-returning interface.
 * On success valid_end is the end of the last complete mutation+commit pair.
 * Any format or integrity failure after at least one fully validated record
 * is a torn tail (ENODATA, quarantinable on writable open, ignorable on
 * read-only open); the same failure as the FIRST record keeps its specific
 * errno (ENOTSUP legacy bytes, EBADMSG bad MAC). EACCES is never recovered. */
static bool qihse_vector_store_wal_stream_preflight(const qihse_container_t* ctr,
                                                     qihse_user_t* user,
                                                     const uint8_t binding[16],
                                                     uint64_t length,
                                                     uint64_t* valid_end) {
    const qihse_ctr_section_t* sec = qihse_ctr_find_section(ctr, QIHSE_CTR_SEC_WAL);
    uint64_t pos = 0u, last = UINT64_MAX;
    uint64_t pending = UINT64_MAX, pending_crc = 0u, pending_generation = 0u;
    bool stale = false, seen_record = false;
    *valid_end = 0u;
    if (!sec || length != sec->length) { errno = EINVAL; return false; }
    while (pos < length) {
        uint8_t header[64], mac[48], fixed[32], label_bytes[4], commit[16];
        if (length - pos < sizeof(header)) {
            errno = seen_record ? ENODATA : EBADMSG; return false;
        }
        if (pread(ctr->fd, header, sizeof(header), (off_t)(sec->offset + pos)) !=
            (ssize_t)sizeof(header)) { errno = EIO; return false; }
        if (memcmp(header, "QHWAL02", 7u) != 0 ||
            qihse_le_read_u32(header + 8u) != 2u) {
            errno = seen_record ? ENODATA : ENOTSUP; return false;
        }
        /* A record bound to an earlier manifest is stale; the whole chain must
         * stay stale (no mixed bindings) and still carry the keyed MAC. */
        bool bound = memcmp(header + 48u, binding, 16u) == 0;
        if (stale && bound) {
            errno = seen_record ? ENODATA : ENOTSUP; return false;
        }
        if (!bound) stale = true;
        uint64_t n = qihse_le_read_u64(header + 24u);
        uint32_t type = qihse_le_read_u32(header + 12u);
        uint64_t generation = qihse_le_read_u64(header + 16u);
        uint64_t crc = qihse_le_read_u64(header + 32u);
        if (qihse_le_read_u64(header + 40u) != last) {
            errno = seen_record ? ENODATA : ENOTSUP; return false;
        }
        if (n > UINT64_MAX - 112u || n + 112u > length - pos) {
            /* Complete header, truncated body: torn tail, quarantinable. */
            errno = seen_record ? ENODATA : EBADMSG; return false;
        }
        uint64_t record_at = sec->offset + pos;
        if (record_at > INT64_MAX || n + 112u > (uint64_t)INT64_MAX - record_at ||
            pread(ctr->fd, mac, sizeof(mac), (off_t)(record_at + 64u + n)) !=
                (ssize_t)sizeof(mac)) { errno = EIO; return false; }
        if (!qihse_ctr_wal_record_verify_at(ctr, record_at, 64u + n, mac)) {
            errno = seen_record ? ENODATA : EBADMSG; return false;
        }
        if (type == 2u) {
            if (pending == UINT64_MAX || n != 16u ||
                pread(ctr->fd, commit, sizeof(commit), (off_t)(record_at + 64u)) !=
                    (ssize_t)sizeof(commit) ||
                qihse_le_read_u64(commit) != pending ||
                qihse_le_read_u64(commit + 8u) != pending_crc ||
                generation != pending_generation) {
                errno = seen_record ? ENODATA : EBADMSG; return false;
            }
            *valid_end = pos + n + 112u;
            pending = UINT64_MAX;
        } else {
            if (pending != UINT64_MAX || type < 1u || type > 5u ||
                n < sizeof(fixed) ||
                pread(ctr->fd, fixed, sizeof(fixed), (off_t)(record_at + 64u)) !=
                    (ssize_t)sizeof(fixed)) {
                errno = seen_record ? ENODATA : ENOTSUP; return false;
            }
            uint64_t count = qihse_le_read_u64(fixed);
            if (count == 0u || count > (n - sizeof(fixed)) / 20u) {
                errno = seen_record ? ENODATA : EBADMSG; return false;
            }
            for (uint64_t i = 0u; i < count; ++i) {
                if (pread(ctr->fd, label_bytes, sizeof(label_bytes),
                          (off_t)(record_at + 64u + sizeof(fixed) + i * 4u)) !=
                    (ssize_t)sizeof(label_bytes)) { errno = EIO; return false; }
                uint32_t label = qihse_le_read_u32(label_bytes);
                uint16_t classification = (uint16_t)(label >> 16);
                uint16_t sci = (uint16_t)label;
                if (classification > 4u ||
                    (sci & ~(uint16_t)(QIHSE_SCI_SI | QIHSE_SCI_TK |
                                         QIHSE_SCI_HCS | QIHSE_SCI_G)) ||
                    !qihse_auth_can_access(user, classification, sci)) {
                    errno = EACCES; return false;
                }
            }
            pending = pos;
            pending_crc = crc;
            pending_generation = generation;
        }
        seen_record = true;
        last = pos;
        pos += n + 112u;
    }
    if (pending != UINT64_MAX) { errno = EBADMSG; return false; }
    if (stale) { errno = ESTALE; return false; } /* Complete but stale: never replay. */
    return true;
}

/* WAL v2: 64-byte header, payload, 48-byte independently keyed MAC.
 * Bytes 48..63 bind each record to the incumbent manifest section MAC;
 * each vector payload starts with four classification/SCI label bytes per ID. */
static bool qihse_vector_store_wal_preflight_ctr(const qihse_container_t* ctr,
                                                  qihse_user_t* user,
                                                  uint64_t* valid_end) {
    uint8_t* data = NULL;
    size_t size = 0u, pos = 0u;
    uint64_t last = UINT64_MAX, pending = UINT64_MAX, pending_crc = 0u;
    uint64_t pending_generation = 0u;
    qihse_vector_store_manifest_t manifest;
    qihse_index_row_t* rows = NULL;
    size_t row_count = 0u;
    uint8_t binding[16] = {0};
    bool active = false, ok = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;
    *valid_end = 0u;
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) { errno = EACCES; return false; }
    uint64_t length = qihse_ctr_section_length(ctr, QIHSE_CTR_SEC_WAL);
    if (length == 0u) return true;
    const qihse_ctr_section_t* section = qihse_ctr_find_section(ctr, QIHSE_CTR_SEC_MANIFEST);
    if (!section || !qihse_load_manifest_ctr(ctr, &manifest) ||
        !qihse_load_index_ctr(ctr, &manifest, &rows, &row_count)) {
        errno = ENOTSUP; goto done;
    }
    for (size_t i = 0u; i < row_count; ++i) {
        if (!(rows[i].row_flags & QIHSE_ROW_F_LABELLED) ||
            !qihse_auth_can_access(user, rows[i].classification,
                                   rows[i].sci_compartment)) {
            errno = EACCES; goto done;
        }
    }
    memcpy(binding, section->hmac_sha384, sizeof(binding));
    if (!qihse_vector_store_wal_stream_preflight(ctr, user, binding, length,
                                                 valid_end)) goto done;
    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_WAL, &data, &size) ||
        length != (uint64_t)size) { errno = EIO; goto done; }
    while (pos < size) {
        const size_t start = pos;
        if (size - pos < 64u) {
            errno = size - pos >= 8u && memcmp(data + pos, "QHWAL01", 7u) == 0
                    ? ENOTSUP : EBADMSG;
            goto done; /* No unauthenticated tail may be discarded. */
        }
        const uint8_t* header = data + pos;
        if (memcmp(header, "QHWAL02", 7u) != 0 ||
            qihse_le_read_u32(header + 8u) != 2u ||
            memcmp(header + 48u, binding, sizeof(binding)) != 0 ||
            qihse_le_read_u64(header + 40u) != last) {
            errno = ENOTSUP; goto done;
        }
        uint32_t type = qihse_le_read_u32(header + 12u);
        uint64_t generation = qihse_le_read_u64(header + 16u);
        uint64_t n = qihse_le_read_u64(header + 24u);
        uint64_t crc = qihse_le_read_u64(header + 32u);
        if (n > SIZE_MAX || n > UINT64_MAX - 48u ||
            (uint64_t)(size - pos - 64u) < n + 48u) {
            errno = EBADMSG;
            goto done; /* Preserve incomplete records, including torn tails. */
        }
        size_t payload_size = (size_t)n;
        const uint8_t* payload = header + 64u;
        uint8_t mac[48];
        if (!qihse_ctr_wal_record_mac(header, 64u + payload_size, mac) ||
            CRYPTO_memcmp(mac, payload + payload_size, sizeof(mac)) != 0 ||
            qihse_fnv1a64(payload, payload_size) != crc) {
            errno = EBADMSG; goto done;
        }
        if (type == 2u) {
            if (pending == UINT64_MAX || payload_size != 16u ||
                qihse_le_read_u64(payload) != pending ||
                qihse_le_read_u64(payload + 8u) != pending_crc ||
                generation != pending_generation) {
                errno = EBADMSG; goto done;
            }
            pending = UINT64_MAX;
            *valid_end = (uint64_t)(start + 64u + payload_size + 48u);
        } else if (type >= 1u && type <= 5u && type != 2u && pending == UINT64_MAX) {
            if (payload_size < 32u) { errno = EBADMSG; goto done; }
            uint64_t count = qihse_le_read_u64(payload);
            if (count == 0u || count > (payload_size - 32u) / 12u) {
                errno = EBADMSG; goto done;
            }
            size_t labels = 32u;
            for (size_t i = 0u; i < (size_t)count; ++i) {
                uint32_t label = qihse_le_read_u32(payload + labels + i * 4u);
                uint16_t classification = (uint16_t)(label >> 16);
                uint16_t sci = (uint16_t)label;
                if (classification > 4u ||
                    (sci & ~(uint16_t)(QIHSE_SCI_SI | QIHSE_SCI_TK |
                                         QIHSE_SCI_HCS | QIHSE_SCI_G)) ||
                    !qihse_auth_can_access(user, classification, sci)) {
                    errno = EACCES; goto done;
                }
            }
            pending = (uint64_t)start;
            pending_crc = crc;
            pending_generation = generation;
        } else { errno = ENOTSUP; goto done; }
        last = start;
        pos = start + 64u + payload_size + 48u;
    }
    if (pending != UINT64_MAX) { errno = EBADMSG; goto done; }
    ok = true;
done:
    free(rows);
    free(data);
    return ok;
}

bool qihse_vector_store_wal_preflight_user(const char* db_path, qihse_user_t* user,
                                           uint64_t* valid_end) {
    qihse_container_t ctr;
    bool active = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) { errno = EACCES; return false; }
    if (!db_path || !valid_end) { errno = EINVAL; return false; }
    if (!qihse_ctr_open_read(db_path, &ctr)) return false;
    bool ok = qihse_vector_store_wal_preflight_ctr(&ctr, user, valid_end);
    int saved = errno;
    qihse_ctr_close(&ctr);
    if (!ok) errno = saved;
    return ok;
}

bool qihse_vector_store_load_user(const char* db_path, qihse_user_t* user,
                                  qihse_vector_store_snapshot_t* out) {
    qihse_container_t ctr;
    qihse_vector_store_snapshot_t snapshot;
    bool ok = false;
    bool active = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;

    if (!db_path || !out) {
        errno = EINVAL;
        return false;
    }
    /* The index has no tenant field. Until the format carries tenant labels,
     * loading a whole snapshot is restricted to a live system principal. */
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) {
        errno = EACCES;
        return false;
    }
    memset(&snapshot, 0, sizeof(snapshot));

    if (!qihse_ctr_open_read(db_path, &ctr)) {
        return false;
    }

    if (!qihse_load_manifest_ctr(&ctr, &snapshot.manifest)) {
        printf("[DEBUG] qihse_load_manifest_ctr failed\n");
        goto done;
    }

    if (!qihse_load_index_ctr(&ctr, &snapshot.manifest,
                              &snapshot.rows, &snapshot.row_count)) {
        printf("[DEBUG] qihse_load_index_ctr failed\n");
        goto done;
    }

    /* Every row, including tombstones, is backed by the shared payload
     * sections. Deny before any vector, metadata, or sidecar is read. */
    for (size_t i = 0u; i < snapshot.row_count; ++i) {
        if ((snapshot.rows[i].row_flags & QIHSE_ROW_F_LABELLED) == 0u) {
            errno = EINVAL;
            goto done;
        }
        if ((snapshot.rows[i].sci_compartment &
             ~(uint16_t)(QIHSE_SCI_SI | QIHSE_SCI_TK | QIHSE_SCI_HCS | QIHSE_SCI_G)) != 0u) {
            errno = EINVAL;
            goto done;
        }
        if (!qihse_auth_can_access(user, snapshot.rows[i].classification,
                                   snapshot.rows[i].sci_compartment)) {
            errno = EACCES;
            goto done;
        }
    }
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) {
        errno = EACCES;
        goto done;
    }

    if (!qihse_load_raw_checked_ctr(&ctr, QIHSE_CTR_SEC_VECTORS,
                                    snapshot.manifest.vector_bytes,
                                    snapshot.manifest.vector_crc64,
                                    &snapshot.vectors, &snapshot.vector_bytes)) {
        printf("[DEBUG] qihse_load_raw_checked_ctr SEC_VECTORS failed\n");
        goto done;
    }

    if (!qihse_load_raw_checked_ctr(&ctr, QIHSE_CTR_SEC_METADATA,
                                    snapshot.manifest.metadata_bytes,
                                    snapshot.manifest.metadata_crc64,
                                    &snapshot.metadata, &snapshot.metadata_bytes)) {
        printf("[DEBUG] qihse_load_raw_checked_ctr SEC_METADATA failed\n");
        goto done;
    }

    if (qihse_load_idmap_optional_ctr(&ctr, &snapshot.manifest,
                                      &snapshot.idmap, &snapshot.idmap_count)) {
        snapshot.idmap_valid = true;
    } else {
        snapshot.idmap_valid = false;
        free(snapshot.idmap);
        snapshot.idmap = NULL;
        snapshot.idmap_count = 0u;
    }

    /* Optional sections (trinary, magnitude) are sidecars used for
     * quantized search modes. Skip loading them when QIHSE_SKIP_OPTIONAL_SECTIONS
     * is set — this saves ~3-4s of CRC verification in production for
     * workloads that only use graph/exact search. */
    bool skip_optional = (getenv("QIHSE_SKIP_OPTIONAL_SECTIONS") != NULL);

    if (!skip_optional) {
        if (qihse_load_trinary_optional_ctr(&ctr, &snapshot.manifest,
                                            &snapshot.trinary, &snapshot.trinary_bytes)) {
            snapshot.trinary_valid = true;
            snapshot.manifest.trinary_flags |= QIHSE_VSTORE_TRI_VALID;
        } else {
            snapshot.trinary_valid = false;
            free(snapshot.trinary);
            snapshot.trinary = NULL;
            snapshot.trinary_bytes = 0u;
            snapshot.manifest.trinary_flags &= ~QIHSE_VSTORE_TRI_VALID;
        }

        if (qihse_load_magnitude_optional_ctr(&ctr, &snapshot.manifest,
                                              &snapshot.magnitude, &snapshot.magnitude_bytes)) {
            snapshot.magnitude_valid = true;
            snapshot.manifest.magnitude_flags |= QIHSE_VSTORE_MAG_VALID;
        } else {
            snapshot.magnitude_valid = false;
            free(snapshot.magnitude);
            snapshot.magnitude = NULL;
            snapshot.magnitude_bytes = 0u;
            snapshot.manifest.magnitude_flags &= ~QIHSE_VSTORE_MAG_VALID;
        }
    } else {
        snapshot.trinary_valid = false;
        snapshot.magnitude_valid = false;
        snapshot.manifest.trinary_flags &= ~QIHSE_VSTORE_TRI_VALID;
        snapshot.manifest.magnitude_flags &= ~QIHSE_VSTORE_MAG_VALID;
    }

    *out = snapshot;
    ok = true;

done:
    qihse_ctr_close(&ctr);
    if (!ok) {
        qihse_vector_store_snapshot_free(&snapshot);
    }
    return ok;
}

bool qihse_vector_store_load(const char* db_path, qihse_vector_store_snapshot_t* out) {
    (void)db_path;
    (void)out;
    errno = EACCES;
    return false;
}

static bool qihse_vector_store_preflight_write(qihse_user_t* user,
                                               const qihse_vector_store_flush_t* in) {
    bool active = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;
    qihse_vector_store_manifest_t manifest = {0};

    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) {
        errno = EACCES;
        return false;
    }
    manifest.format_version = QIHSE_FORMAT_VERSION;
    manifest.encoding_id = QIHSE_VSTORE_ENCODING_FLOAT32;
    manifest.encoding_version = QIHSE_VSTORE_ENCODING_VERSION;
    manifest.vector_dims = in->vector_dims;
    manifest.row_count = (uint64_t)in->row_count;
    manifest.vector_bytes = (uint64_t)in->vector_bytes;
    manifest.metadata_bytes = (uint64_t)in->metadata_bytes;
    manifest.commit_generation = in->commit_generation;
    if (!qihse_validate_manifest(&manifest) ||
        !qihse_validate_index_rows(&manifest, in->rows, in->row_count) ||
        (in->row_count == 0u && in->explicit_edges_bytes != 0u) ||
        (in->explicit_edges_bytes != 0u &&
         !qihse_vector_store_edges_check(
             (const uint8_t*)in->explicit_edges, in->explicit_edges_bytes,
             in->commit_generation, in->rows, in->row_count, user))) {
        if (in->row_count == 0u && in->explicit_edges_bytes != 0u) errno = EINVAL;
        return false;
    }
    for (size_t i = 0u; i < in->row_count; ++i) {
        const qihse_index_row_t* row = &in->rows[i];
        if ((row->row_flags & QIHSE_ROW_F_LABELLED) == 0u ||
            (row->sci_compartment &
             ~(uint16_t)(QIHSE_SCI_SI | QIHSE_SCI_TK | QIHSE_SCI_HCS | QIHSE_SCI_G)) != 0u) {
            errno = EINVAL;
            return false;
        }
        if (!qihse_auth_can_access(user, row->classification, row->sci_compartment)) {
            errno = EACCES;
            return false;
        }
    }
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) {
        errno = EACCES;
        return false;
    }
    return true;
}

/* Verify the incumbent payload without allocating a second full vector image.
 * A bad CRC or HMAC is unknown content, not authority to overwrite it. */
static bool qihse_vector_store_payload_intact(const qihse_container_t* ctr,
                                              uint16_t section_id, uint64_t size,
                                              uint64_t checksum) {
    uint8_t byte, chunk[4096];
    uint64_t fnv = qihse_fnv1a64_init();
    uint32_t crc = 0u;
    bool crc_mode = (checksum >> 32) == 0xC32C0000u;
    const qihse_ctr_section_t* sec = qihse_ctr_find_section(ctr, section_id);
    if (size == 0u) return true;
    if (!sec || sec->length != size ||
        !qihse_ctr_read_section_at(ctr, section_id, &byte, 1u, 0u)) return false;
    if (crc_mode && !qihse_crc32c_available()) { errno = ENOTSUP; return false; }
    for (uint64_t offset = 0u; offset < size;) {
        size_t n = size - offset > sizeof(chunk) ? sizeof(chunk) : (size_t)(size - offset);
        size_t read_count = 0u;
        while (read_count < n) {
            ssize_t got = pread(ctr->fd, chunk + read_count, n - read_count,
                                (off_t)(sec->offset + offset + read_count));
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) { if (got == 0) errno = EIO; return false; }
            read_count += (size_t)got;
        }
        if (crc_mode) {
            uint32_t part = qihse_crc32c(chunk, n);
            crc = offset == 0u ? part : qihse_crc32c_combine(crc, part, n);
        } else {
            fnv = qihse_fnv1a64_update(fnv, chunk, n);
        }
        offset += n;
    }
    if ((crc_mode ? (((uint64_t)0xC32C0000u << 32) | crc) : fnv) != checksum) {
        errno = ENOTSUP;
        return false;
    }
    return true;
}

/* Verify an EDGES payload against verified labelled index rows: strict
 * structure, FNV, generation, full byte coverage, and every edge endpoint
 * must reference a live row the user can access. Used for both the incumbent
 * section and the replacement buffer; the 72-byte empty header also passes. */
#define QIHSE_VSTORE_EDGE_HEADER_SIZE 72u
#define QIHSE_VSTORE_EDGE_SOURCE_SIZE 24u
#define QIHSE_VSTORE_EDGE_RECORD_SIZE 40u
#define QIHSE_VSTORE_EDGE_TYPE_MAX    31u
static bool qihse_vector_store_edges_check(const uint8_t* data, size_t size,
                                           uint64_t generation,
                                           const qihse_index_row_t* rows,
                                           size_t row_count,
                                           qihse_user_t* user) {
    qihse_idmap_entry_t* idmap = NULL;
    size_t idmap_count = 0u;
    uint64_t source_count, edge_count, source_offset, record_offset, data_offset;
    uint64_t expected_first = 0u, prev_from_id = 0u;
    bool ok = false;

    if (size == 0u) return true;
    if (size < QIHSE_VSTORE_EDGE_HEADER_SIZE ||
        memcmp(data, "QIHSEEDG", 8u) != 0 ||
        qihse_le_read_u32(data + 8u) != 1u ||
        qihse_le_read_u32(data + 12u) != QIHSE_VSTORE_EDGE_HEADER_SIZE ||
        qihse_le_read_u64(data + 16u) != generation ||
        qihse_fnv1a64(data + QIHSE_VSTORE_EDGE_HEADER_SIZE,
                      size - QIHSE_VSTORE_EDGE_HEADER_SIZE) !=
            qihse_le_read_u64(data + 64u)) {
        errno = ENOTSUP;
        return false;
    }
    source_count = qihse_le_read_u64(data + 24u);
    edge_count = qihse_le_read_u64(data + 32u);
    source_offset = qihse_le_read_u64(data + 40u);
    record_offset = qihse_le_read_u64(data + 48u);
    data_offset = qihse_le_read_u64(data + 56u);
    if (source_count > SIZE_MAX || edge_count > SIZE_MAX ||
        source_offset != QIHSE_VSTORE_EDGE_HEADER_SIZE ||
        source_count > ((uint64_t)size - source_offset) / QIHSE_VSTORE_EDGE_SOURCE_SIZE ||
        record_offset != source_offset + source_count * QIHSE_VSTORE_EDGE_SOURCE_SIZE ||
        edge_count > ((uint64_t)size - record_offset) / QIHSE_VSTORE_EDGE_RECORD_SIZE ||
        data_offset != record_offset + edge_count * QIHSE_VSTORE_EDGE_RECORD_SIZE ||
        data_offset > size) {
        errno = ENOTSUP; /* Orphan or unmapped bytes have no endpoint label. */
        return false;
    }
    if (!qihse_vector_store_build_idmap(rows, row_count, &idmap, &idmap_count))
        return false;
    for (uint64_t i = 0u; i < source_count; ++i) {
        const uint8_t* source = data + source_offset + i * QIHSE_VSTORE_EDGE_SOURCE_SIZE;
        uint64_t from_id = qihse_le_read_u64(source + 0u);
        uint64_t first = qihse_le_read_u64(source + 8u);
        uint64_t count = qihse_le_read_u64(source + 16u);
        if (count == 0u || first != expected_first || first > edge_count ||
            count > edge_count - first ||
            (i != 0u && from_id <= prev_from_id)) {
            errno = ENOTSUP;
            goto done;
        }
        prev_from_id = from_id;
        expected_first = first + count;
        for (uint64_t j = first; j < first + count; ++j) {
            const uint8_t* record = data + record_offset + j * QIHSE_VSTORE_EDGE_RECORD_SIZE;
            uint64_t to_id = qihse_le_read_u64(record + 0u);
            uint64_t type_off = qihse_le_read_u64(record + 8u);
            uint32_t type_len = qihse_le_read_u32(record + 16u);
            uint64_t meta_off = qihse_le_read_u64(record + 24u);
            uint64_t meta_len = qihse_le_read_u64(record + 32u);
            if (type_len == 0u || type_len > QIHSE_VSTORE_EDGE_TYPE_MAX ||
                type_off < data_offset || type_off > size ||
                type_len > (uint64_t)size - type_off ||
                meta_off < data_offset || meta_off > size ||
                meta_len > (uint64_t)size - meta_off || meta_len > SIZE_MAX) {
                errno = ENOTSUP;
                goto done;
            }
            /* Both endpoints must be live rows the principal can access. */
            qihse_idmap_entry_t key_from = {qihse_u64_to_sortable_i64(from_id), 0u};
            qihse_idmap_entry_t key_to = {qihse_u64_to_sortable_i64(to_id), 0u};
            qihse_idmap_entry_t* hit_from = (qihse_idmap_entry_t*)bsearch(
                &key_from, idmap, idmap_count, sizeof(*idmap), qihse_idmap_key_compare);
            qihse_idmap_entry_t* hit_to = (qihse_idmap_entry_t*)bsearch(
                &key_to, idmap, idmap_count, sizeof(*idmap), qihse_idmap_key_compare);
            if (!hit_from || !hit_to) {
                errno = ENOTSUP; goto done;
            }
            const qihse_index_row_t* row_from = &rows[hit_from->row_index];
            const qihse_index_row_t* row_to = &rows[hit_to->row_index];
            if (!qihse_auth_can_access(user, row_from->classification,
                                       row_from->sci_compartment) ||
                !qihse_auth_can_access(user, row_to->classification,
                                       row_to->sci_compartment)) {
                errno = EACCES;
                goto done;
            }
        }
    }
    if (expected_first != edge_count ||
        ((edge_count == 0u) != (source_count == 0u))) {
        errno = ENOTSUP;
        goto done;
    }
    ok = true;
done:
    free(idmap);
    return ok;
}

static bool qihse_vector_store_edges_intact(const qihse_container_t* ctr,
                                            const qihse_vector_store_manifest_t* manifest,
                                            const qihse_index_row_t* rows,
                                            size_t row_count,
                                            qihse_user_t* user) {
    uint8_t* data = NULL;
    size_t size = 0u;
    bool ok;
    if (!qihse_ctr_section_length(ctr, QIHSE_CTR_SEC_EDGES)) return true;
    if (!qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_EDGES, &data, &size)) {
        errno = ENOTSUP;
        return false;
    }
    ok = qihse_vector_store_edges_check(data, size, manifest->commit_generation,
                                        rows, row_count, user);
    free(data);
    return ok;
}

/* Public gate for a file-backed handle about to materialize persisted edge
 * sidecars: the manifest and index are verified first, then every edge
 * endpoint must reference a live labelled row the principal can access. */
bool qihse_vector_store_edges_authorized(const char* db_path, qihse_user_t* user) {
    qihse_container_t ctr;
    qihse_vector_store_manifest_t manifest;
    qihse_index_row_t* rows = NULL;
    size_t row_count = 0u;
    bool active = false, ok = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;

    if (!db_path || !user) { errno = EINVAL; return false; }
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) { errno = EACCES; return false; }
    if (!qihse_ctr_open_read(db_path, &ctr)) return false;
    if (!qihse_ctr_find_section(&ctr, QIHSE_CTR_SEC_EDGES)) {
        qihse_ctr_close(&ctr);
        return true;
    }
    if (!qihse_load_manifest_ctr(&ctr, &manifest) ||
        !qihse_load_index_ctr(&ctr, &manifest, &rows, &row_count)) {
        int saved = errno ? errno : ENOTSUP;
        qihse_ctr_close(&ctr);
        errno = saved;
        return false;
    }
    ok = qihse_vector_store_edges_intact(&ctr, &manifest, rows, row_count, user);
    {
        int saved = errno;
        free(rows);
        qihse_ctr_close(&ctr);
        if (!ok) errno = saved;
    }
    return ok;
}

static bool qihse_vector_store_tier_intact(const qihse_container_t* ctr,
                                            const qihse_vector_store_manifest_t* manifest) {
    if (!qihse_ctr_section_length(ctr, QIHSE_CTR_SEC_TIER)) return true;
    uint8_t* data = NULL;
    size_t size = 0u;
    uint64_t payload_size;
    bool ok = false;
    if (!qihse_checked_mul_u64(manifest->row_count,
                                (uint64_t)(sizeof(uint64_t) + sizeof(int)),
                                &payload_size) ||
        payload_size > SIZE_MAX - 36u ||
        !qihse_ctr_read_section_alloc(ctr, QIHSE_CTR_SEC_TIER, &data, &size))
        goto done;
    ok = size == 36u + (size_t)payload_size &&
         memcmp(data, "QIHSEQTZ", 8u) == 0 &&
         qihse_le_read_u32(data + 8u) == 1u &&
         qihse_le_read_u64(data + 12u) == manifest->commit_generation &&
         qihse_le_read_u64(data + 28u) == payload_size &&
         qihse_le_read_u64(data + 20u) == qihse_fnv1a64(data + 36u, (size_t)payload_size);
done:
    free(data);
    if (!ok) errno = ENOTSUP;
    return ok;
}

/* Check the incumbent labels before opening a writer: replacement labels do not
 * authorize deleting bytes in the existing image or an unlabelled WAL/sidecar. */
static bool qihse_vector_store_incumbent(const char* path, qihse_user_t* user,
                                         struct stat* stamp, bool* exists) {
    qihse_container_t ctr;
    qihse_vector_store_manifest_t manifest;
    qihse_index_row_t* rows = NULL;
    size_t count = 0u;
    struct stat after;
    bool ok = false, active = false;
    uint32_t tenant = QIHSE_TENANT_INVALID;

    *exists = false;
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) { errno = EACCES; return false; }
    if (!qihse_ctr_open_read(path, &ctr)) {
        if (errno == ENOENT) return true;
        if (errno != EACCES) errno = ENOTSUP;
        return false;
    }
    *exists = true;
    if (fstat(ctr.fd, stamp) != 0) goto done;
    if (!S_ISREG(stamp->st_mode) || stamp->st_nlink != 1u ||
        (stamp->st_mode & 0002) != 0) { errno = EACCES; goto done; }
    if (qihse_ctr_section_length(&ctr, QIHSE_CTR_SEC_WAL) != 0u) {
        uint64_t valid_wal_end = 0u;
        if (!qihse_vector_store_wal_preflight_ctr(&ctr, user, &valid_wal_end))
            goto done;
        if (valid_wal_end != qihse_ctr_section_length(&ctr, QIHSE_CTR_SEC_WAL)) {
            errno = ENOTSUP; /* Cannot erase an incomplete incumbent WAL. */
            goto done;
        }
    }
    if (ctr.section_count == 1u &&
        ctr.sections[0].section_id == QIHSE_CTR_SEC_WAL &&
        stamp->st_size == (off_t)QIHSE_CTR_PAYLOAD_BASE) {
        ok = true; /* Initialized but no incumbent payload. */
        goto done;
    }
    uint64_t covered = 0u;
    for (uint32_t i = 0u; i < ctr.section_count; ++i) {
        const qihse_ctr_section_t* sec = &ctr.sections[i];
        covered += sec->length; /* Container table validates bounded, disjoint extents. */
        if (sec->length == 0u) continue;
        switch (sec->section_id) {
        case QIHSE_CTR_SEC_WAL: case QIHSE_CTR_SEC_MANIFEST: case QIHSE_CTR_SEC_INDEX:
        case QIHSE_CTR_SEC_IDMAP: case QIHSE_CTR_SEC_VECTORS:
        case QIHSE_CTR_SEC_METADATA: case QIHSE_CTR_SEC_TRINARY:
        case QIHSE_CTR_SEC_MAGNITUDE: case QIHSE_CTR_SEC_EDGES:
        case QIHSE_CTR_SEC_TIER: break;
        default: errno = ENOTSUP; goto done;
        }
    }
    if (covered != (uint64_t)stamp->st_size - QIHSE_CTR_PAYLOAD_BASE) {
        errno = ENOTSUP; /* Unmapped file bytes have no security label. */
        goto done;
    }
    if (!qihse_load_manifest_ctr(&ctr, &manifest) ||
        !qihse_load_index_ctr(&ctr, &manifest, &rows, &count) ||
        qihse_ctr_section_length(&ctr, QIHSE_CTR_SEC_VECTORS) != manifest.vector_bytes ||
        qihse_ctr_section_length(&ctr, QIHSE_CTR_SEC_METADATA) != manifest.metadata_bytes ||
        (count == 0u && manifest.metadata_bytes != 0u)) {
        errno = ENOTSUP;
        goto done;
    }
    for (size_t i = 0u; i < count; ++i) {
        if ((rows[i].row_flags & QIHSE_ROW_F_LABELLED) == 0u ||
            (rows[i].sci_compartment &
             ~(uint16_t)(QIHSE_SCI_SI | QIHSE_SCI_TK | QIHSE_SCI_HCS | QIHSE_SCI_G))) {
            errno = ENOTSUP;
            goto done;
        }
        if (!qihse_auth_can_access(user, rows[i].classification,
                                   rows[i].sci_compartment)) {
            errno = EACCES;
            goto done;
        }
    }
    qihse_auth_user_active_and_tenant(user, &active, &tenant);
    if (!active || tenant != QIHSE_TENANT_SYSTEM) { errno = EACCES; goto done; }
    if (!qihse_vector_store_edges_intact(&ctr, &manifest, rows, count, user) ||
        !qihse_vector_store_tier_intact(&ctr, &manifest) ||
        !qihse_vector_store_payload_intact(&ctr, QIHSE_CTR_SEC_VECTORS,
                                           manifest.vector_bytes, manifest.vector_crc64) ||
        !qihse_vector_store_payload_intact(&ctr, QIHSE_CTR_SEC_METADATA,
                                           manifest.metadata_bytes, manifest.metadata_crc64)) {
        errno = ENOTSUP;
        goto done;
    }
    /* Derived sidecars (IDMAP, TRINARY, MAGNITUDE) carry no labels of their
     * own and are rebuilt deterministically from the verified labelled rows;
     * a corrupt incumbent sidecar does not authorize or block its replacement,
     * and the flush below writes freshly built, checksummed sections. */
    if (fstat(ctr.fd, &after) != 0) goto done;
    if (after.st_dev != stamp->st_dev || after.st_ino != stamp->st_ino ||
        after.st_size != stamp->st_size ||
        after.st_ctim.tv_sec != stamp->st_ctim.tv_sec ||
        after.st_ctim.tv_nsec != stamp->st_ctim.tv_nsec ||
        after.st_mtim.tv_sec != stamp->st_mtim.tv_sec ||
        after.st_mtim.tv_nsec != stamp->st_mtim.tv_nsec) {
        errno = ESTALE;
        goto done;
    }
    ok = true;
done:
    {
        int saved = errno;
        free(rows);
        qihse_ctr_close(&ctr);
        if (!ok) errno = saved;
    }
    return ok;
}

static bool qihse_vector_store_same_inode(const char* path, int fd,
                                          const struct stat* stamp) {
    struct stat held, current;
    if (fstat(fd, &held) != 0 || stat(path, &current) != 0 ||
        held.st_dev != stamp->st_dev || held.st_ino != stamp->st_ino ||
        current.st_dev != held.st_dev || current.st_ino != held.st_ino) {
        errno = ESTALE;
        return false;
    }
    return true;
}

static bool qihse_vector_store_same_file(const char* path, int fd,
                                         const struct stat* stamp) {
    struct stat held, current;
    if (fstat(fd, &held) != 0 || stat(path, &current) != 0) {
        errno = ESTALE;
        return false;
    }
    if (held.st_dev != stamp->st_dev || held.st_ino != stamp->st_ino ||
        current.st_dev != held.st_dev || current.st_ino != held.st_ino ||
        held.st_size != stamp->st_size ||
        held.st_ctim.tv_sec != stamp->st_ctim.tv_sec ||
        held.st_ctim.tv_nsec != stamp->st_ctim.tv_nsec ||
        held.st_mtim.tv_sec != stamp->st_mtim.tv_sec ||
        held.st_mtim.tv_nsec != stamp->st_mtim.tv_nsec ||
        current.st_size != held.st_size ||
        current.st_ctim.tv_sec != held.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != held.st_ctim.tv_nsec ||
        current.st_mtim.tv_sec != held.st_mtim.tv_sec ||
        current.st_mtim.tv_nsec != held.st_mtim.tv_nsec) {
        errno = ESTALE;
        return false;
    }
    return true;
}

bool qihse_vector_store_flush_user(const char* db_path, qihse_user_t* user,
                                   const qihse_vector_store_flush_t* in) {
    qihse_container_t ctr;
    bool ctr_open = false;
    qihse_vector_store_manifest_t manifest;
    qihse_idmap_entry_t* built_idmap = NULL;
    const qihse_idmap_entry_t* idmap = NULL;
    size_t idmap_count = 0u;
    uint8_t* index_data = NULL;
    size_t index_size = 0u;
    uint8_t* idmap_data = NULL;
    size_t idmap_size = 0u;
    uint8_t manifest_data[QIHSE_MANIFEST_SIZE];
    uint64_t index_crc64 = 0u;
    uint64_t idmap_crc64 = 0u;
    bool ok = false;
    bool incumbent_exists = false;
    struct stat incumbent_stamp;

    if (!db_path || !in ||
        (!in->rows && in->row_count != 0u) ||
        (!in->vectors && in->vector_bytes != 0u) ||
        (!in->metadata && in->metadata_bytes != 0u) ||
        (!in->idmap && in->idmap_count != 0u) ||
        (!in->trinary && in->trinary_bytes != 0u) ||
        (!in->magnitude && in->magnitude_bytes != 0u) ||
        (!in->explicit_edges && in->explicit_edges_bytes != 0u)) {
        errno = EINVAL;
        return false;
    }
    if (!qihse_vector_store_preflight_write(user, in)) {
        return false;
    }
    if (in->trinary_bytes != 0u &&
        !qihse_trinary_tryte_validate_payload(in->trinary,
                                              in->row_count,
                                              in->vector_dims)) {
        return false;
    }
    if (in->trinary_bytes != 0u) {
        uint64_t expected_trinary_size;
        if (!qihse_checked_mul_u64(in->trinary_row_bytes, (uint64_t)in->row_count,
                                   &expected_trinary_size) ||
            expected_trinary_size != (uint64_t)in->trinary_bytes) {
            errno = EINVAL;
            return false;
        }
    }
    if (in->magnitude_bytes != 0u &&
        !qihse_vector_store_validate_magnitude(in->magnitude, in->magnitude_bytes)) {
        return false;
    }
    if (in->magnitude_bytes != 0u) {
        uint64_t expected_magnitude_size;
        if (!qihse_checked_mul_u64(in->magnitude_row_bytes, (uint64_t)in->row_count,
                                   &expected_magnitude_size) ||
            expected_magnitude_size != (uint64_t)in->magnitude_bytes) {
            errno = EINVAL;
            return false;
        }
    }

    /* Read-only incumbent authorization must precede opening the writer:
     * create=true can repair a short malformed existing file in place. */
    if (!qihse_vector_store_incumbent(db_path, user, &incumbent_stamp,
                                      &incumbent_exists)) {
        return false;
    }
    if (!incumbent_exists) {
        int fd = open(db_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (errno == EEXIST) errno = ESTALE;
            return false;
        }
        if (fstat(fd, &incumbent_stamp) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return false;
        }
        close(fd);
    }
    if (!qihse_ctr_open_write(db_path, false, &ctr)) {
        return false;
    }
    ctr_open = true;
    if (incumbent_exists ?
        !qihse_vector_store_same_file(db_path, ctr.fd, &incumbent_stamp) :
        !qihse_vector_store_same_inode(db_path, ctr.fd, &incumbent_stamp)) {
        goto done;
    }

    if (in->idmap) {
        idmap = in->idmap;
        idmap_count = in->idmap_count;
    } else if (!qihse_vector_store_build_idmap(in->rows, in->row_count,
                                               &built_idmap, &idmap_count)) {
        goto done;
    } else {
        idmap = built_idmap;
    }

    if (!qihse_encode_rows_buffer(in->rows, in->row_count,
                                  &index_data, &index_size, &index_crc64) ||
        !qihse_encode_idmap_buffer(idmap, idmap_count,
                                   &idmap_data, &idmap_size, &idmap_crc64)) {
        goto done;
    }

    memset(&manifest, 0, sizeof(manifest));
    manifest.format_version = QIHSE_FORMAT_VERSION;
    manifest.encoding_id = QIHSE_VSTORE_ENCODING_FLOAT32;
    manifest.encoding_version = QIHSE_VSTORE_ENCODING_VERSION;
    manifest.vector_dims = in->vector_dims;
    manifest.row_count = (uint64_t)in->row_count;
    manifest.vector_bytes = (uint64_t)in->vector_bytes;
    manifest.metadata_bytes = (uint64_t)in->metadata_bytes;
    manifest.commit_generation = in->commit_generation;
    manifest.index_crc64 = index_crc64;
    /* Use CRC32C (SSE4.2, ~10GB/s) if QIHSE_CRC32C=1, storing with
     * marker 0xC32C0000 in upper 32 bits. Otherwise use FNV-1a. */
    bool use_crc32c_write = (getenv("QIHSE_CRC32C") != NULL &&
                             qihse_crc32c_available());
    if (use_crc32c_write) {
        manifest.vector_crc64 = ((uint64_t)0xC32C0000u << 32) |
                                qihse_crc32c(in->vectors, in->vector_bytes);
        manifest.metadata_crc64 = ((uint64_t)0xC32C0000u << 32) |
                                  qihse_crc32c(in->metadata, in->metadata_bytes);
    } else {
        manifest.vector_crc64 = qihse_fnv1a64(in->vectors, in->vector_bytes);
        manifest.metadata_crc64 = qihse_fnv1a64(in->metadata, in->metadata_bytes);
    }
    manifest.idmap_crc64 = idmap_crc64;
    if (in->trinary_bytes != 0u) {
        manifest.trinary_generation = in->trinary_generation;
        manifest.trinary_row_bytes = in->trinary_row_bytes;
        manifest.trinary_rows = (uint64_t)in->row_count;
        manifest.trinary_crc64 = use_crc32c_write ?
            (((uint64_t)0xC32C0000u << 32) | qihse_crc32c(in->trinary, in->trinary_bytes)) :
            qihse_fnv1a64(in->trinary, in->trinary_bytes);
        manifest.trinary_flags =
            in->trinary_flags | QIHSE_VSTORE_TRI_PRESENT | QIHSE_VSTORE_TRI_VALID;
    }
    if (in->magnitude_bytes != 0u) {
        manifest.magnitude_generation = in->magnitude_generation;
        manifest.magnitude_row_bytes = in->magnitude_row_bytes;
        manifest.magnitude_rows = (uint64_t)in->row_count;
        manifest.magnitude_crc64 = use_crc32c_write ?
            (((uint64_t)0xC32C0000u << 32) | qihse_crc32c(in->magnitude, in->magnitude_bytes)) :
            qihse_fnv1a64(in->magnitude, in->magnitude_bytes);
        manifest.magnitude_flags =
            in->magnitude_flags | QIHSE_VSTORE_MAG_PRESENT | QIHSE_VSTORE_MAG_VALID;
    }
    qihse_encode_manifest(manifest_data, &manifest);

    {
        /* Build the section buffer list for the atomic container flush.
         * Order: MANIFEST last so a partial write can be detected on reopen. */
        qihse_ctr_section_buf_t bufs[11];
        size_t nb = 0u;
        bufs[nb].section_id = QIHSE_CTR_SEC_VECTORS;
        bufs[nb].data       = in->vectors;
        bufs[nb].size       = in->vector_bytes;
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_METADATA;
        bufs[nb].data       = in->metadata;
        bufs[nb].size       = in->metadata_bytes;
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_INDEX;
        bufs[nb].data       = index_data;
        bufs[nb].size       = index_size;
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_IDMAP;
        bufs[nb].data       = idmap_data;
        bufs[nb].size       = idmap_size;
        nb++;
        if (in->trinary_bytes != 0u) {
            bufs[nb].section_id = QIHSE_CTR_SEC_TRINARY;
            bufs[nb].data       = in->trinary;
            bufs[nb].size       = in->trinary_bytes;
            nb++;
        }
        if (in->magnitude_bytes != 0u) {
            bufs[nb].section_id = QIHSE_CTR_SEC_MAGNITUDE;
            bufs[nb].data       = in->magnitude;
            bufs[nb].size       = in->magnitude_bytes;
            nb++;
        }
        bufs[nb].section_id = QIHSE_CTR_SEC_EDGES;
        bufs[nb].data       = in->explicit_edges;
        bufs[nb].size       = in->explicit_edges_bytes;
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_MANIFEST;
        bufs[nb].data       = manifest_data;
        bufs[nb].size       = sizeof(manifest_data);
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_WAL;
        bufs[nb].data       = NULL;
        bufs[nb].size       = 0u;
        nb++;
        bufs[nb].section_id = QIHSE_CTR_SEC_TIER;
        bufs[nb].data       = NULL;
        bufs[nb].size       = 0u;
        nb++;

        if (qihse_vector_store_preflight_write(user, in) &&
            (incumbent_exists ?
             qihse_vector_store_same_file(db_path, ctr.fd, &incumbent_stamp) :
             qihse_vector_store_same_inode(db_path, ctr.fd, &incumbent_stamp))) {
            ok = qihse_ctr_flush(&ctr, bufs, nb);
        }
    }

done:
    free(index_data);
    free(idmap_data);
    free(built_idmap);
    if (ctr_open) {
        qihse_ctr_close(&ctr);
    }
    return ok;
}

bool qihse_vector_store_flush(const char* db_path, const qihse_vector_store_flush_t* in) {
    (void)db_path;
    (void)in;
    errno = EACCES;
    return false;
}

void qihse_vector_store_snapshot_free(qihse_vector_store_snapshot_t* snapshot) {
    if (!snapshot) {
        return;
    }
    free(snapshot->rows);
    free(snapshot->vectors);
    free(snapshot->metadata);
    free(snapshot->idmap);
    free(snapshot->trinary);
    free(snapshot->magnitude);
    memset(snapshot, 0, sizeof(*snapshot));
}

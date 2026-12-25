/* Exercise the canonical snapshot loader before any classified payload read. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "qihse_auth.h"
#include "qihse_audit.h"
#include "persistence/qihse_vector_store.h"
#include "persistence/qihse_container.h"
#include "persistence/qihse_persist_format.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void remove_fixture(const char* directory) {
    DIR* dir = opendir(directory);
    assert(dir);
    struct dirent* entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
        assert(n > 0 && (size_t)n < sizeof(path));
        assert(unlink(path) == 0);
    }
    assert(closedir(dir) == 0);
    assert(rmdir(directory) == 0);
}

static unsigned char* image_bytes(const char* path, size_t* size) {
    struct stat st;
    assert(stat(path, &st) == 0 && st.st_size >= 0);
    *size = (size_t)st.st_size;
    unsigned char* bytes = malloc(*size ? *size : 1u);
    assert(bytes);
    FILE* f = fopen(path, "rb");
    assert(f && fread(bytes, 1u, *size, f) == *size);
    assert(fclose(f) == 0);
    return bytes;
}

static void denied_unchanged(const char* path, qihse_user_t* user,
                             const qihse_vector_store_flush_t* image, int error) {
    size_t before_size, after_size;
    unsigned char* before = image_bytes(path, &before_size);
    errno = 0;
    bool denied = !qihse_vector_store_flush_user(path, user, image);
    assert(denied && errno == error);
    unsigned char* after = image_bytes(path, &after_size);
    assert(before_size == after_size && !memcmp(before, after, before_size));
    assert(qihse_fnv1a64(before, before_size) == qihse_fnv1a64(after, after_size));
    free(before);
    free(after);
}

static void append_orphan_metadata(const char* path) {
    qihse_container_t ctr;
    uint8_t* manifest = NULL;
    size_t manifest_size = 0u;
    static const char orphan_high[] = "ORPHAN-HIGH-SCI-BYTES";
    assert(qihse_ctr_open_read(path, &ctr));
    assert(qihse_ctr_read_section_alloc(&ctr, QIHSE_CTR_SEC_MANIFEST,
                                        &manifest, &manifest_size));
    qihse_ctr_close(&ctr);
    assert(manifest_size >= 80u);
    size_t existing = (size_t)qihse_le_read_u64(manifest + 40u);
    uint8_t* payload = malloc(existing + sizeof(orphan_high));
    assert(payload);
    if (existing) {
        assert(qihse_ctr_open_read(path, &ctr));
        assert(qihse_ctr_read_section_at(&ctr, QIHSE_CTR_SEC_METADATA,
                                         payload, existing, 0u));
        qihse_ctr_close(&ctr);
    }
    memcpy(payload + existing, orphan_high, sizeof(orphan_high));
    qihse_le_write_u64(manifest + 40u, existing + sizeof(orphan_high));
    qihse_le_write_u64(manifest + 72u,
                       qihse_fnv1a64(payload, existing + sizeof(orphan_high)));
    qihse_ctr_section_buf_t parts[2] = {
        {QIHSE_CTR_SEC_METADATA, payload, existing + sizeof(orphan_high)},
        {QIHSE_CTR_SEC_MANIFEST, manifest, manifest_size}
    };
    assert(qihse_ctr_open_write(path, false, &ctr));
    assert(qihse_ctr_flush(&ctr, parts, 2u));
    qihse_ctr_close(&ctr);
    free(payload);
    free(manifest);
}

static void denied(const char* path, qihse_user_t* user) {
    qihse_vector_store_snapshot_t snapshot = {0};
    errno = 0;
    assert(!qihse_vector_store_load_user(path, user, &snapshot));
    assert(errno == EACCES);
    assert(snapshot.rows == NULL && snapshot.vectors == NULL &&
           snapshot.metadata == NULL && snapshot.trinary == NULL);
}

int main(void) {
    char directory[] = "./tests/qihse-vector-loader-preflight-XXXXXX";
    assert(mkdtemp(directory));
    assert(setenv("QIHSE_DATA_DIR", directory, 1) == 0);
    assert(setenv("QIHSE_FIPS_MODE", "disabled", 1) == 0);
    assert(setenv("QIHSE_ALLOW_INSECURE_CONTAINER", "1", 1) == 0);
    assert(setenv("QIHSE_ENFORCE_INTEGRITY", "1", 1) == 0);
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("VectorLoaderOperatorPass1!"));
    qihse_user_t* op = qihse_auth_get_user(0u);
    assert(op);
    qihse_user_t* low = qihse_auth_create_user(op, 830u, QIHSE_ROLE_ANALYST,
        QIHSE_CLASS_CONFIDENTIAL, QIHSE_SCI_SI, "VectorLoaderLowPass1!", false);
    qihse_user_t* wrong_sci = qihse_auth_create_user(op, 831u, QIHSE_ROLE_ANALYST,
        QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_NONE, "VectorLoaderSciPass1!", false);
    qihse_user_t* foreign = qihse_auth_create_tenant_user(op, 7u, 832u,
        QIHSE_ROLE_ANALYST, QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_SI,
        "VectorLoaderTenantPass1!", false);
    qihse_user_t* inactive = qihse_auth_create_user(op, 833u, QIHSE_ROLE_ANALYST,
        QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_SI, "VectorLoaderInactivePass1!", false);
    assert(low && wrong_sci && foreign && inactive);

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/vectors.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(path));
    float vectors[2][2] = {{1.0f, 2.0f}, {3.0f, 4.0f}};
    static const char metadata[] = "HIGH-ROW-MARKER\0public";
    qihse_index_row_t rows[2] = {{0}};
    for (size_t i = 0u; i < 2u; ++i) {
        rows[i].vector_id = i + 1u;
        rows[i].vector_offset = i * sizeof(vectors[0]);
        rows[i].commit_generation = 1u;
        rows[i].row_flags = QIHSE_ROW_F_LIVE | QIHSE_ROW_F_LABELLED;
    }
    rows[0].metadata_size = sizeof("HIGH-ROW-MARKER");
    rows[0].classification = QIHSE_CLASS_SECRET;
    rows[0].sci_compartment = QIHSE_SCI_SI;
    rows[1].metadata_offset = rows[0].metadata_size;
    rows[1].metadata_size = sizeof("public");
    qihse_vector_store_flush_t image = {0};
    image.vector_dims = 2u;
    image.commit_generation = 1u;
    image.rows = rows;
    image.row_count = 2u;
    image.vectors = vectors;
    image.vector_bytes = sizeof(vectors);
    image.metadata = metadata;
    image.metadata_bytes = sizeof(metadata);
    errno = 0;
    assert(!qihse_vector_store_flush(path, &image) && errno == EACCES);
    assert(access(path, F_OK) != 0 && errno == ENOENT);
    assert(qihse_vector_store_flush_user(path, op, &image));

    denied(path, low);
    denied(path, wrong_sci);
    denied(path, foreign);
    denied(path, NULL);
    assert(qihse_auth_destroy_user(op, 833u));
    denied(path, inactive);
    qihse_vector_store_snapshot_t snapshot = {0};
    errno = 0;
    assert(!qihse_vector_store_load(path, &snapshot) && errno == EACCES);
    if (!qihse_vector_store_load_user(path, op, &snapshot)) {
        perror("authorized snapshot load");
        abort();
    }
    assert(snapshot.row_count == 2u && snapshot.vector_bytes == sizeof(vectors));
    assert(snapshot.metadata_bytes == sizeof(metadata));
    assert(!memcmp(snapshot.metadata, metadata, sizeof(metadata)));
    qihse_vector_store_snapshot_free(&snapshot);

    /* Replacement authorization alone must not erase incumbent classified
     * rows, even when the replacement has no rows at all. */
    qihse_vector_store_flush_t empty = {0};
    /* Valid container/HMAC/CRC, but no index row covers the appended payload.
     * A zero-row index must not authorize materializing orphaned bytes. */
    char orphan_path[512];
    n = snprintf(orphan_path, sizeof(orphan_path), "%s/orphan.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(orphan_path));
    assert(qihse_vector_store_flush_user(orphan_path, op, &empty));
    append_orphan_metadata(orphan_path);
    errno = 0;
    assert(!qihse_vector_store_load_user(orphan_path, low, &snapshot) &&
           errno == EINVAL && snapshot.metadata == NULL && snapshot.vectors == NULL);
    denied_unchanged(orphan_path, op, &empty, ENOTSUP);
    denied_unchanged(path, low, &empty, EACCES);
    denied_unchanged(path, wrong_sci, &empty, EACCES);
    denied_unchanged(path, foreign, &empty, EACCES);
    qihse_index_row_t public_rows[2];
    memcpy(public_rows, rows, sizeof(public_rows));
    public_rows[0].classification = QIHSE_CLASS_UNCLASSIFIED;
    public_rows[0].sci_compartment = QIHSE_SCI_NONE;
    qihse_vector_store_flush_t public_image = image;
    public_image.rows = public_rows;
    denied_unchanged(path, low, &public_image, EACCES);
    denied_unchanged(path, wrong_sci, &public_image, EACCES);
    denied_unchanged(path, foreign, &public_image, EACCES);
    char orphan_row_path[512];
    n = snprintf(orphan_row_path, sizeof(orphan_row_path), "%s/orphan-row.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(orphan_row_path));
    assert(qihse_vector_store_flush_user(orphan_row_path, low, &public_image));
    append_orphan_metadata(orphan_row_path);
    errno = 0;
    assert(!qihse_vector_store_load_user(orphan_row_path, low, &snapshot) &&
           errno == EINVAL && snapshot.metadata == NULL && snapshot.vectors == NULL);
    denied_unchanged(orphan_row_path, low, &public_image, ENOTSUP);
    assert(qihse_vector_store_flush_user(path, op, &image));
    char public_path[512];
    n = snprintf(public_path, sizeof(public_path), "%s/public.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(public_path));
    assert(qihse_vector_store_flush_user(public_path, low, &public_image));
    assert(qihse_vector_store_flush_user(public_path, low, &public_image));
    /* Exercise the bounded CRC stream across more than one I/O chunk. */
    uint8_t large_metadata[8193];
    memset(large_metadata, 0x6d, sizeof(large_metadata));
    qihse_index_row_t large_rows[2];
    memcpy(large_rows, public_rows, sizeof(large_rows));
    large_rows[0].metadata_size = sizeof(large_metadata);
    large_rows[1].metadata_offset = sizeof(large_metadata);
    large_rows[1].metadata_size = 0u;
    qihse_vector_store_flush_t large_image = public_image;
    large_image.rows = large_rows;
    large_image.metadata = large_metadata;
    large_image.metadata_bytes = sizeof(large_metadata);
    assert(qihse_vector_store_flush_user(public_path, low, &large_image));
    assert(qihse_vector_store_flush_user(public_path, low, &large_image));
    /* The vector DB persists a v1 72-byte EDGES header even with zero edges. */
    uint8_t empty_edges[72] = {0};
    memcpy(empty_edges, "QIHSEEDG", 8u);
    qihse_le_write_u32(empty_edges + 8u, 1u);
    qihse_le_write_u32(empty_edges + 12u, 72u);
    qihse_le_write_u64(empty_edges + 16u, large_image.commit_generation);
    for (size_t offset = 40u; offset <= 56u; offset += 8u)
        qihse_le_write_u64(empty_edges + offset, 72u);
    qihse_le_write_u64(empty_edges + 64u, qihse_fnv1a64_init());
    qihse_ctr_section_buf_t empty_edge_buf = {QIHSE_CTR_SEC_EDGES, empty_edges, sizeof(empty_edges)};
    qihse_container_t edge_writer;
    assert(qihse_ctr_open_write(public_path, false, &edge_writer));
    assert(qihse_ctr_flush(&edge_writer, &empty_edge_buf, 1u));
    qihse_ctr_close(&edge_writer);
    assert(qihse_vector_store_flush_user(public_path, low, &large_image));
    qihse_le_write_u64(empty_edges + 32u, 1u); /* Claimed edge records have no labels. */
    assert(qihse_ctr_open_write(public_path, false, &edge_writer));
    assert(qihse_ctr_flush(&edge_writer, &empty_edge_buf, 1u));
    qihse_ctr_close(&edge_writer);
    denied_unchanged(public_path, low, &large_image, ENOTSUP);

    /* All rejected writes leave the previous snapshot intact. */
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, NULL, &image) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, low, &image) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, wrong_sci, &image) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, foreign, &image) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, inactive, &image) && errno == EACCES);
    rows[1].row_flags &= ~QIHSE_ROW_F_LABELLED;
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, op, &image) && errno == EINVAL);
    rows[1].row_flags |= QIHSE_ROW_F_LABELLED;
    rows[1].sci_compartment = 0x8000u;
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, op, &image) && errno == EINVAL);
    rows[1].sci_compartment = QIHSE_SCI_NONE;
    assert(qihse_vector_store_load_user(path, op, &snapshot));
    assert(snapshot.row_count == 2u && snapshot.metadata_bytes == sizeof(metadata));
    qihse_vector_store_snapshot_free(&snapshot);

    /* Even an operator cannot write bytes not covered by any index label. */
    char orphan_metadata[sizeof(metadata) + 1u];
    memcpy(orphan_metadata, metadata, sizeof(metadata));
    orphan_metadata[sizeof(metadata)] = 'S';
    image.metadata = orphan_metadata;
    image.metadata_bytes = sizeof(orphan_metadata);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, op, &image) && errno == EINVAL);
    assert(qihse_vector_store_load_user(path, op, &snapshot));
    assert(snapshot.metadata_bytes == sizeof(metadata));
    qihse_vector_store_snapshot_free(&snapshot);
    image.metadata = metadata;
    image.metadata_bytes = sizeof(metadata);
    rows[1].vector_offset = 0u; /* Alias row 0; row 1's bytes are orphaned. */
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, op, &image) && errno == EINVAL);
    assert(qihse_vector_store_load_user(path, op, &snapshot));
    assert(snapshot.vector_bytes == sizeof(vectors));
    qihse_vector_store_snapshot_free(&snapshot);
    rows[1].vector_offset = sizeof(vectors[0]);
    assert(qihse_vector_store_flush_user(path, op, &image));

    /* An index without an explicit label marker is not implicitly public,
     * even when the header, section HMAC, and index checksum all verify. */
    qihse_container_t reader;
    uint8_t *index = NULL, *manifest = NULL;
    size_t index_size = 0u, manifest_size = 0u;
    assert(qihse_ctr_open_read(path, &reader));
    assert(qihse_ctr_read_section_alloc(&reader, QIHSE_CTR_SEC_INDEX,
                                        &index, &index_size));
    assert(qihse_ctr_read_section_alloc(&reader, QIHSE_CTR_SEC_MANIFEST,
                                        &manifest, &manifest_size));
    qihse_ctr_close(&reader);
    assert(index_size == 32u + 2u * 48u && manifest_size >= 64u);
    uint8_t* labelled_index = malloc(index_size);
    uint8_t* labelled_manifest = malloc(manifest_size);
    assert(labelled_index && labelled_manifest);
    memcpy(labelled_index, index, index_size);
    memcpy(labelled_manifest, manifest, manifest_size);
    qihse_le_write_u32(index + 32u + 40u,
                       qihse_le_read_u32(index + 32u + 40u) & ~QIHSE_ROW_F_LABELLED);
    uint64_t checksum = qihse_fnv1a64(index + 32u, index_size - 32u);
    qihse_le_write_u64(index + 24u, checksum);
    qihse_le_write_u64(manifest + 56u, checksum);
    qihse_ctr_section_buf_t unlabeled[2] = {
        {QIHSE_CTR_SEC_INDEX, index, index_size},
        {QIHSE_CTR_SEC_MANIFEST, manifest, manifest_size}
    };
    qihse_container_t writer;
    assert(qihse_ctr_open_write(path, false, &writer));
    assert(qihse_ctr_flush(&writer, unlabeled, 2u));
    qihse_ctr_close(&writer);
    free(index);
    free(manifest);
    errno = 0;
    assert(!qihse_vector_store_load_user(path, op, &snapshot));
    assert(errno == EINVAL && snapshot.vectors == NULL);
    denied_unchanged(path, op, &image, ENOTSUP);
    qihse_ctr_section_buf_t relabelled[2] = {
        {QIHSE_CTR_SEC_INDEX, labelled_index, index_size},
        {QIHSE_CTR_SEC_MANIFEST, labelled_manifest, manifest_size}
    };
    assert(qihse_ctr_open_write(path, false, &writer));
    assert(qihse_ctr_flush(&writer, relabelled, 2u));
    qihse_ctr_close(&writer);
    free(labelled_index);
    free(labelled_manifest);
    assert(qihse_vector_store_flush_user(path, op, &image));

    /* A nonempty WAL and unlabelled sidecars cannot be replaced by a snapshot
     * flush: their contents are not authorized by snapshot index labels. */
    assert(qihse_ctr_open_write(path, false, &writer));
    static const char wal_record[] = "unlabelled WAL bytes";
    assert(qihse_ctr_wal_append(&writer, wal_record, sizeof(wal_record)));
    qihse_ctr_close(&writer);
    denied_unchanged(path, op, &image, EBADMSG);
    assert(qihse_ctr_open_write(path, false, &writer));
    assert(qihse_ctr_wal_truncate(&writer, 0u));
    qihse_ctr_close(&writer);
    uint8_t graph_byte = 0x42u;
    qihse_ctr_section_buf_t graph = {QIHSE_CTR_SEC_GRAPH, &graph_byte, 1u};
    assert(qihse_ctr_open_write(path, false, &writer));
    assert(qihse_ctr_flush(&writer, &graph, 1u));
    qihse_ctr_close(&writer);
    denied_unchanged(path, op, &image, ENOTSUP);
    graph.data = NULL;
    graph.size = 0u;
    assert(qihse_ctr_open_write(path, false, &writer));
    assert(qihse_ctr_flush(&writer, &graph, 1u));
    qihse_ctr_close(&writer);
    assert(qihse_vector_store_flush_user(path, op, &image));

    char legacy_path[512];
    n = snprintf(legacy_path, sizeof(legacy_path), "%s/legacy.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(legacy_path));
    FILE* legacy = fopen(legacy_path, "wb");
    assert(legacy && fwrite("legacy", 1u, 6u, legacy) == 6u);
    assert(fclose(legacy) == 0);
    denied_unchanged(legacy_path, op, &empty, ENOTSUP);
    char zero_path[512];
    n = snprintf(zero_path, sizeof(zero_path), "%s/zero.qdb", directory);
    assert(n > 0 && (size_t)n < sizeof(zero_path));
    FILE* zero = fopen(zero_path, "wb");
    assert(zero && fclose(zero) == 0);
    denied_unchanged(zero_path, op, &empty, ENOTSUP);

    /* Change only the vector section: the operator detects its stale CRC,
     * while low-clearance reads must be rejected before touching it. */
    assert(qihse_ctr_open_write(path, false, &writer));
    uint8_t malformed_vector[sizeof(vectors)];
    memcpy(malformed_vector, vectors, sizeof(vectors));
    malformed_vector[0] ^= 0xffu;
    qihse_ctr_section_buf_t replacement = {
        QIHSE_CTR_SEC_VECTORS, malformed_vector, sizeof(malformed_vector)
    };
    assert(qihse_ctr_flush(&writer, &replacement, 1u));
    qihse_ctr_close(&writer);
    denied(path, low);
    errno = 0;
    assert(!qihse_vector_store_load_user(path, op, &snapshot));
    assert(errno == EINVAL && snapshot.vectors == NULL);
    denied_unchanged(path, op, &image, ENOTSUP);

    qihse_audit_shutdown();
    remove_fixture(directory);
    puts("PASS vector store all-row load/write preflight and raw-denial");
    return 0;
}

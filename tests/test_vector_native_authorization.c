/* Real native principal-bound vector container and WAL authorization gate. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "core/qihse_abi.h"
#include "qihse_auth.h"
#include "qihse_audit.h"
#include "qihse_vector_db.h"
#include "persistence/qihse_vector_store.h"
#include "persistence/qihse_container.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int remove_fixture_entry(const char* path, const struct stat* st,
                                int type, struct FTW* ftw) {
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

static void remove_fixture(const char* directory) {
    assert(nftw(directory, remove_fixture_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

static void denied_id(qihse_vector_db_t db, qihse_user_t* user, uint64_t id) {
    float output[2] = {42.0f, 43.0f};
    size_t dims = 77u;
    void* metadata = (void*)1;
    size_t metadata_size = 77u;
    errno = 0;
    assert(!qihse_vector_db_get_vector_by_id_user(db, user, id, output, &dims));
    assert(errno == EACCES && output[0] == 42.0f && output[1] == 43.0f);
    errno = 0;
    assert(!qihse_vector_db_get_metadata_by_id_user(db, user, id,
        &metadata, &metadata_size));
    assert(errno == EACCES && metadata == NULL && metadata_size == 0u);
}

static void denied_search(qihse_vector_db_t db, qihse_user_t* user,
                          const float vector[2], uint64_t forbidden_id,
                          bool entirely_denied) {
    qihse_vector_query_t query = {0};
    qihse_vector_result_t results[4] = {{0}};
    query.query_vector = vector;
    query.vector_dims = 2u;
    query.top_k = 4u;
    query.include_vectors = true;
    query.include_metadata = true;
    query.user = user;
    int found = qihse_vector_db_search(db, &query, results, 4u);
    if (entirely_denied) {
        assert(found == -1 && errno == EACCES);
        for (size_t i = 0; i < 4u; ++i)
            assert(results[i].vector == NULL && results[i].metadata == NULL);
        return;
    }
    assert(found >= 0 && found <= 4);
    for (int i = 0; i < found; ++i) {
        assert(results[i].id != forbidden_id);
        if (results[i].metadata)
            assert(!strstr((const char*)results[i].metadata, "HIGH-VECTOR-MARKER"));
        free(results[i].vector);
        free(results[i].metadata);
    }
}

int main(void) {
    char data_dir[] = "./tests/qihse-vector-native-auth-XXXXXX";
    assert(mkdtemp(data_dir));
    assert(setenv("QIHSE_DATA_DIR", data_dir, 1) == 0);
    assert(setenv("QIHSE_FIPS_MODE", "disabled", 1) == 0);
    assert(setenv("QIHSE_ALLOW_INSECURE_CONTAINER", "1", 1) == 0);
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("VectorNativeOperatorPass1!"));
    qihse_user_t* op = qihse_auth_get_user(0u);
    assert(op);
    qihse_user_t* low = qihse_auth_create_user(op, 811u,
        QIHSE_ROLE_ANALYST, QIHSE_CLASS_CONFIDENTIAL, QIHSE_SCI_SI,
        "VectorNativeLowPass1!", false);
    qihse_user_t* wrong_sci = qihse_auth_create_user(op, 812u,
        QIHSE_ROLE_ANALYST, QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_NONE,
        "VectorNativeSciPass1!", false);
    qihse_user_t* foreign = qihse_auth_create_tenant_user(op, 8u, 813u,
        QIHSE_ROLE_ANALYST, QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_SI,
        "VectorNativeForeignPass1!", false);
    assert(low && wrong_sci && foreign);

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/vectors.qdb", data_dir);
    assert(n > 0 && (size_t)n < sizeof(path));
    const uint64_t ids[] = {711u, 712u, 813u, 900u};
    const float vectors[][2] = {{1.0f, 0.0f}, {0.0f, 1.0f},
                                {-1.0f, 0.0f}, {0.0f, -1.0f}};
    static const char labels[] = "t:7/HIGH-VECTOR-MARKER\0t:7/sci\0"
                                 "t:8/foreign\0commons/public\0";
    static const char* const tags[] = {"t:7/HIGH-VECTOR-MARKER", "t:7/sci",
                                       "t:8/foreign", "commons/public"};
    qihse_index_row_t rows[4] = {{0}};
    size_t offset = 0u;
    for (size_t i = 0; i < 4u; ++i) {
        rows[i].vector_id = ids[i];
        rows[i].vector_offset = i * sizeof(vectors[0]);
        rows[i].metadata_offset = offset;
        rows[i].metadata_size = strlen(tags[i]) + 1u;
        rows[i].commit_generation = 1u;
        rows[i].row_flags = QIHSE_ROW_F_LIVE | QIHSE_ROW_F_LABELLED;
        offset += rows[i].metadata_size;
    }
    rows[0].classification = QIHSE_CLASS_SECRET;
    rows[0].sci_compartment = QIHSE_SCI_SI;
    rows[1].classification = QIHSE_CLASS_CONFIDENTIAL;
    rows[1].sci_compartment = QIHSE_SCI_SI;
    /* The fixture's high labels are committed only by the authenticated
     * native store writer; the raw compatibility writer must fail closed. */
    qihse_vector_store_flush_t seed = {0};
    seed.vector_dims = 2u;
    seed.commit_generation = 1u;
    seed.rows = rows;
    seed.row_count = 4u;
    seed.vectors = vectors;
    seed.vector_bytes = sizeof(vectors);
    seed.metadata = labels;
    seed.metadata_bytes = offset;
    qihse_user_t* denied_users[] = {low, wrong_sci, foreign, NULL};
    errno = 0;
    assert(!qihse_vector_store_flush(path, &seed) && errno == EACCES);
    for (size_t i = 0; i < 4u; ++i) {
        errno = 0;
        assert(!qihse_vector_store_flush_user(path, denied_users[i], &seed) &&
               errno == EACCES);
    }
    assert(access(path, F_OK) == -1 && errno == ENOENT);
    assert(qihse_vector_store_flush_user(path, op, &seed));

    /* Loading a snapshot must authorize before materializing its payloads. */
    for (size_t i = 0; i < 4u; ++i) {
        qihse_vector_store_snapshot_t rejected = {0};
        errno = 0;
        assert(!qihse_vector_store_load_user(path, denied_users[i], &rejected));
        assert(errno == EACCES && rejected.vectors == NULL &&
               rejected.metadata == NULL && rejected.row_count == 0u);
        errno = 0;
        assert(qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
            QIHSE_VDB_OPEN_FILE_BACKED, denied_users[i]) == NULL);
        assert(errno == EACCES);
    }
    qihse_vector_store_snapshot_t exported = {0};
    errno = 0;
    assert(!qihse_vector_store_load(path, &exported) && errno == EACCES &&
           exported.vectors == NULL && exported.metadata == NULL);
    assert(qihse_vector_store_load_user(path, op, &exported));
    assert(exported.row_count == 4u &&
           exported.vector_bytes == sizeof(vectors) &&
           exported.metadata_bytes == offset &&
           memcmp(exported.vectors, vectors, sizeof(vectors)) == 0);
    qihse_vector_store_snapshot_free(&exported);
    errno = 0;
    assert(!qihse_vector_db_open(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED) && errno == EACCES);
    qihse_vector_db_t db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY,
        NULL, path, QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    denied_id(db, low, ids[0]);
    denied_id(db, wrong_sci, ids[1]);
    denied_id(db, foreign, ids[0]);
    denied_id(db, foreign, ids[1]);
    denied_id(db, NULL, ids[0]);
    denied_id(db, NULL, ids[3]);
    float visible[2] = {0};
    size_t visible_dims = 0u;
    denied_id(db, foreign, ids[2]);
    assert(qihse_vector_db_get_vector_by_id_user(db, low, ids[3],
        visible, &visible_dims) && visible_dims == 2u &&
        visible[0] == vectors[3][0]);
    denied_search(db, low, vectors[0], ids[0], false);
    denied_search(db, wrong_sci, vectors[1], ids[1], false);
    denied_search(db, foreign, vectors[0], ids[0], true);
    denied_search(db, NULL, vectors[0], ids[0], true);

    const float replacement[2] = {7.0f, 8.0f};
    for (size_t i = 0; i < 4u; ++i) {
        errno = 0;
        assert(!qihse_vector_db_update_by_id_user(db, denied_users[i], ids[0],
            replacement, 2u, NULL, 0u) && errno == EACCES);
        errno = 0;
        assert(!qihse_vector_db_delete_by_id_user(db, denied_users[i], ids[0]) &&
               errno == EACCES);
    }
    float got[2] = {0};
    size_t dims = 0u;
    assert(qihse_vector_db_get_vector_by_id_user(db, op, ids[0], got, &dims));
    assert(dims == 2u && got[0] == vectors[0][0] && got[1] == vectors[0][1]);
    assert(qihse_vector_db_update_by_id_user(db, op, ids[0], replacement,
        2u, NULL, 0u));
    qihse_vector_db_persistence_stats_t before, after;
    assert(qihse_vector_db_get_persistence_stats(db, &before));
    for (size_t i = 0; i < 4u; ++i) {
        errno = 0;
        assert(!qihse_vector_db_flush_user(db, denied_users[i]) && errno == EACCES);
        errno = 0;
        assert(!qihse_vector_db_checkpoint_user(db, denied_users[i]) && errno == EACCES);
        errno = 0;
        assert(!qihse_vector_db_close_user(db, denied_users[i]) && errno == EACCES);
    }
    errno = 0;
    assert(!qihse_vector_db_flush(db) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_db_close(db) && errno == EACCES);
    assert(qihse_vector_db_get_persistence_stats(db, &after));
    assert(after.wal_bytes_pending == before.wal_bytes_pending &&
           after.live_vectors == before.live_vectors);
    assert(qihse_vector_db_flush_user(db, op));
    assert(qihse_vector_db_close_user(db, op));
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, low) && errno == EACCES);
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    denied_id(db, low, ids[0]);
    denied_id(db, foreign, ids[0]);
    denied_search(db, low, replacement, ids[0], false);
    assert(qihse_vector_db_get_vector_by_id_user(db, op, ids[0], got, &dims));
    assert(got[0] == replacement[0] && got[1] == replacement[1]);
    assert(qihse_vector_db_close_user(db, op));
    qihse_user_t* revoked = qihse_auth_create_user(op, 814u,
        QIHSE_ROLE_ANALYST, QIHSE_CLASS_TOP_SECRET, QIHSE_SCI_SI,
        "VectorNativeRevokedPass1!", false);
    assert(revoked);
    uint64_t generation = 0u;
    qihse_user_t* held = qihse_auth_borrow_principal_scoped(814u, &generation);
    assert(held == revoked && generation != 0u);
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, held);
    assert(db && qihse_auth_destroy_user(op, 814u));
    denied_id(db, held, ids[0]);
    errno = 0;
    assert(!qihse_vector_db_flush_user(db, held) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_db_close_user(db, held) && errno == EACCES);
    qihse_vector_db_destroy(db);
    qihse_auth_release_principal_scoped(held);

    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    const float unflushed[2] = {9.0f, 10.0f};
    assert(qihse_vector_db_update_by_id_user(db, op, ids[0], unflushed,
        2u, NULL, 0u));
    assert(qihse_vector_db_get_persistence_stats(db, &after) &&
           after.wal_bytes_pending > 0u);
    qihse_vector_db_destroy(db);
    /* Corrupt MACs and legacy unlabelled records must not replay or be erased. */
    qihse_container_t wal_container;
    assert(qihse_ctr_open_read(path, &wal_container));
    const qihse_ctr_section_t* wal_section =
        qihse_ctr_find_section(&wal_container, QIHSE_CTR_SEC_WAL);
    assert(wal_section && wal_section->length > 8u);
    uint64_t wal_offset = wal_section->offset;
    uint64_t wal_length = wal_section->length;
    qihse_ctr_close(&wal_container);
    int wal_fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    assert(wal_fd >= 0);
    uint8_t original_magic[8];
    assert(pread(wal_fd, original_magic, 8u, (off_t)wal_offset) == 8);
    assert(pwrite(wal_fd, "QHWAL01\0", 8u, (off_t)wal_offset) == 8);
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op) && errno == ENOTSUP);
    assert(!qihse_vector_store_flush_user(path, op, &seed));
    assert(pwrite(wal_fd, original_magic, 8u, (off_t)wal_offset) == 8);
    uint8_t first_mac;
    assert(pread(wal_fd, &first_mac, 1u, (off_t)(wal_offset + 64u + 56u)) == 1);
    uint8_t corrupt_mac = first_mac ^ 0x80u;
    assert(pwrite(wal_fd, &corrupt_mac, 1u, (off_t)(wal_offset + 64u + 56u)) == 1);
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op) && errno == EBADMSG);
    assert(!qihse_vector_store_flush_user(path, op, &seed));
    assert(pwrite(wal_fd, &first_mac, 1u, (off_t)(wal_offset + 64u + 56u)) == 1);
    assert(fsync(wal_fd) == 0 && close(wal_fd) == 0);
    assert(qihse_ctr_open_read(path, &wal_container));
    assert(qihse_ctr_section_length(&wal_container, QIHSE_CTR_SEC_WAL) == wal_length);
    qihse_ctr_close(&wal_container);
    assert(qihse_ctr_open_write(path, false, &wal_container));
    assert(qihse_ctr_wal_append(&wal_container, "BAD", 3u));
    qihse_ctr_close(&wal_container);
    errno = 0;
    assert(!qihse_vector_store_flush_user(path, op, &seed));
    /* Garbage after a valid authenticated prefix is a torn tail: a read-only
     * open ignores it without touching bytes; a writable open quarantines it
     * durably before truncation. It is never replayed or silently discarded. */
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED | QIHSE_VDB_OPEN_READ_ONLY, op);
    assert(db);
    qihse_vector_db_destroy(db);
    assert(qihse_ctr_open_read(path, &wal_container));
    assert(qihse_ctr_section_length(&wal_container, QIHSE_CTR_SEC_WAL) == wal_length + 3u);
    qihse_ctr_close(&wal_container);
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    qihse_vector_db_destroy(db);
    assert(qihse_ctr_open_read(path, &wal_container));
    assert(qihse_ctr_section_length(&wal_container, QIHSE_CTR_SEC_WAL) == wal_length);
    qihse_ctr_close(&wal_container);
    char quarantine_path[512];
    assert(snprintf(quarantine_path, sizeof(quarantine_path),
                    "%s.wal-quarantine", path) < (int)sizeof(quarantine_path));
    struct stat quarantine_stat;
    assert(stat(quarantine_path, &quarantine_stat) == 0 &&
           quarantine_stat.st_size >= 64 + 3);
    unlink(quarantine_path);
    /* Fixture repair is explicit; only the writable open quarantined the tail. */
    /* Authenticated v2 WAL replays for the same authorized principal only. */
    qihse_user_t* wal_users[] = {low, wrong_sci};
    for (size_t i = 0; i < 2u; ++i) {
        errno = 0;
        assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
            QIHSE_VDB_OPEN_FILE_BACKED, wal_users[i]) && errno == EACCES);
    }
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
                                   QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    assert(qihse_vector_db_get_vector_by_id_user(db, op, ids[0], got, &dims));
    assert(got[0] == unflushed[0] && got[1] == unflushed[1]);
    assert(qihse_vector_db_flush_user(db, op));
    assert(qihse_vector_db_close_user(db, op));
    /* An older handle cannot append against a manifest replaced by another writer. */
    qihse_vector_db_t stale = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY,
        NULL, path, QIHSE_VDB_OPEN_FILE_BACKED, op);
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(stale && db);
    assert(qihse_vector_db_update_by_id_user(db, op, ids[3], replacement,
        2u, NULL, 0u));
    assert(qihse_vector_db_flush_user(db, op));
    assert(qihse_vector_db_close_user(db, op));
    errno = 0;
    assert(!qihse_vector_db_update_by_id_user(stale, op, ids[3], replacement,
        2u, NULL, 0u) && errno == ESTALE);
    qihse_vector_db_destroy(stale);
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, foreign) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, path,
        QIHSE_VDB_OPEN_FILE_BACKED, NULL) && errno == EACCES);

    char insert_path[512];
    n = snprintf(insert_path, sizeof(insert_path), "%s/labelled-insert.qdb", data_dir);
    assert(n > 0 && (size_t)n < sizeof(insert_path));
    db = qihse_vector_db_create_user(QIHSE_VECTOR_DB_INMEMORY, NULL, insert_path, op);
    assert(db && qihse_vector_db_close_user(db, op));
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, insert_path,
                                   QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    const uint64_t inserted_id = 991u;
    const float inserted_vector[2] = {5.0f, 6.0f};
    errno = 0;
    assert(!qihse_vector_db_add_vectors_user(db, low, inserted_vector, 1u, 2u,
        &inserted_id, NULL, NULL, QIHSE_CLASS_SECRET, QIHSE_SCI_SI) && errno == EACCES);
    errno = 0;
    assert(!qihse_vector_db_add_vectors_user(db, NULL, inserted_vector, 1u, 2u,
        &inserted_id, NULL, NULL, QIHSE_CLASS_SECRET, QIHSE_SCI_SI) && errno == EACCES);
    assert(qihse_vector_db_add_vectors_user(db, op, inserted_vector, 1u, 2u,
        &inserted_id, NULL, NULL, QIHSE_CLASS_SECRET, QIHSE_SCI_SI));
    qihse_vector_db_destroy(db); /* Simulate a restart before snapshot flush. */
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, insert_path,
        QIHSE_VDB_OPEN_FILE_BACKED, low) && errno == EACCES);
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, insert_path,
                                   QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db && qihse_vector_db_get_vector_by_id_user(db, op, inserted_id, got, &dims));
    assert(got[0] == inserted_vector[0] && got[1] == inserted_vector[1]);
    assert(qihse_vector_db_flush_user(db, op) && qihse_vector_db_close_user(db, op));
    qihse_vector_store_snapshot_t inserted = {0};
    errno = 0;
    assert(!qihse_vector_store_load_user(insert_path, low, &inserted) && errno == EACCES);
    assert(qihse_vector_store_load_user(insert_path, op, &inserted));
    assert(inserted.row_count == 1u && inserted.rows[0].vector_id == inserted_id &&
           inserted.rows[0].classification == QIHSE_CLASS_SECRET &&
           inserted.rows[0].sci_compartment == QIHSE_SCI_SI);
    qihse_vector_store_snapshot_free(&inserted);

    /* Labelled edge sidecars: principal-bound mutation, atomic flush
     * persistence, verified reopen, and tamper refusal. */
    char edge_path[512];
    n = snprintf(edge_path, sizeof(edge_path), "%s/edge-sidecar.qdb", data_dir);
    assert(n > 0 && (size_t)n < sizeof(edge_path));
    db = qihse_vector_db_create_user(QIHSE_VECTOR_DB_INMEMORY, NULL, edge_path, op);
    assert(db && qihse_vector_db_close_user(db, op));
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, edge_path,
                                   QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    const uint64_t edge_ids[2] = {501u, 502u};
    const float edge_vectors[4] = {1.0f, 0.0f, 0.0f, 1.0f};
    assert(qihse_vector_db_add_vectors_user(db, op, edge_vectors, 2u, 2u,
        edge_ids, NULL, NULL, QIHSE_CLASS_SECRET, QIHSE_SCI_SI));
    qihse_edge_input_t edge = {501u, 502u, "trust", NULL, 0u};
    errno = 0;
    assert(!qihse_vector_db_add_edges_user(db, low, &edge, 1u, NULL) && errno == EACCES);
    assert(!qihse_vector_db_add_edges_user(db, NULL, &edge, 1u, NULL) && errno == EACCES);
    assert(qihse_vector_db_add_edges_user(db, op, &edge, 1u, NULL));
    assert(qihse_vector_db_flush_user(db, op) && qihse_vector_db_close_user(db, op));
    db = qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, edge_path,
                                   QIHSE_VDB_OPEN_FILE_BACKED, op);
    assert(db);
    uint64_t neighbors[4] = {0};
    int neighbor_count = qihse_vector_db_get_typed_neighbors(
        db, 501u, "trust", QIHSE_EDGE_OUTGOING, neighbors, 4u);
    assert(neighbor_count == 1 && neighbors[0] == 502u);
    qihse_vector_db_destroy(db);
    /* Tamper the persisted sidecar payload; the container MAC still verifies
     * but the payload FNV does not, so reopen must refuse without loading. */
    qihse_container_t edge_ctr;
    uint8_t* edge_data = NULL;
    size_t edge_size = 0u;
    assert(qihse_ctr_open_read(edge_path, &edge_ctr));
    assert(qihse_ctr_read_section_alloc(&edge_ctr, QIHSE_CTR_SEC_EDGES,
                                        &edge_data, &edge_size));
    qihse_ctr_close(&edge_ctr);
    assert(edge_size >= 73u);
    edge_data[72] ^= 0x01u;
    qihse_ctr_section_buf_t edge_buf = {QIHSE_CTR_SEC_EDGES, edge_data, edge_size};
    assert(qihse_ctr_open_write(edge_path, false, &edge_ctr));
    assert(qihse_ctr_flush(&edge_ctr, &edge_buf, 1u));
    qihse_ctr_close(&edge_ctr);
    free(edge_data);
    errno = 0;
    assert(!qihse_vector_db_open_user(QIHSE_VECTOR_DB_INMEMORY, NULL, edge_path,
        QIHSE_VDB_OPEN_FILE_BACKED, op) && errno == ENOTSUP);
    qihse_audit_shutdown();
    remove_fixture(data_dir);
    puts("PASS native vector snapshot authorization and authenticated WAL v2 replay");
    return 0;
}

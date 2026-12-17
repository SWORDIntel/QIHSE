/*
 * test_federation_f2.c — F2 Event journal + watches.
 *
 * Acceptance criteria exercised:
 *   AC5 — Duplicate mutation requests are idempotent.
 *
 * Covers:
 *   - mutation envelope construction and round-trip
 *   - idempotency ledger: record, lookup, seen, duplicate rejection
 *   - event journal: append with envelope, replay from cursor, hash chain
 *   - resumable watches: open, next, prefix filter, ack, resume
 *
 * The journal log directory is isolated under build/ via mkdtemp().
 */
#include "qihse_auth.h"
#include "qihse_cluster_slot.h"
#include "qihse_federation.h"
#include "qihse_kv_store.h"
#include "qihse_resp_wire.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* ── Idempotency ledger ─────────────────────────────────────────────────── */

static void test_idempotency_ledger(void) {
    char data_root[] = "build/fed_f2_idem_XXXXXX";
    assert(mkdtemp(data_root));
    setenv("QIHSE_DATA_DIR", data_root, 1);

    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("F2IdemOpPass1!"));
    qihse_user_t* op = qihse_auth_get_user(0);
    assert(op);

    qihse_kv_store_t* store = qihse_kv_store_create();
    assert(store);

    qihse_uuid_t req_id;
    assert(qihse_uuid_generate(&req_id));

    /* Not seen yet. */
    assert(!qihse_federation_request_seen(store, op, &req_id));

    /* Record a completed request. */
    qihse_federation_request_result_t result;
    memset(&result, 0, sizeof(result));
    result.request_id = req_id;
    result.completed_generation = 42;
    result.result_code = 0;
    snprintf(result.result_digest, sizeof(result.result_digest), "abc123");
    assert(qihse_federation_request_record(store, op, &result));

    /* Now it's seen. */
    assert(qihse_federation_request_seen(store, op, &req_id));

    /* Lookup returns the stored result. */
    qihse_federation_request_result_t fetched;
    assert(qihse_federation_request_lookup(store, op, &req_id, &fetched));
    assert(qihse_uuid_equal(&fetched.request_id, &req_id));
    assert(fetched.completed_generation == 42);
    assert(fetched.result_code == 0);
    assert(strcmp(fetched.result_digest, "abc123") == 0);

    /* AC5: duplicate record is rejected (idempotent — no overwrite). */
    qihse_federation_request_result_t dup;
    memset(&dup, 0, sizeof(dup));
    dup.request_id = req_id;
    dup.completed_generation = 999; /* different — must not overwrite */
    dup.result_code = 1;
    assert(!qihse_federation_request_record(store, op, &dup));

    /* Lookup still returns the original. */
    assert(qihse_federation_request_lookup(store, op, &req_id, &fetched));
    assert(fetched.completed_generation == 42);
    assert(fetched.result_code == 0);

    /* A different request_id is not seen. */
    qihse_uuid_t other_id;
    assert(qihse_uuid_generate(&other_id));
    assert(!qihse_federation_request_seen(store, op, &other_id));
    assert(!qihse_federation_request_lookup(store, op, &other_id, &fetched));

    qihse_kv_store_destroy(store);
    printf("PASS idempotency ledger: record/lookup/seen + duplicate rejection (AC5)\n");
}

/* ── Event journal ──────────────────────────────────────────────────────── */

static int replay_count;
static char replay_types[16][64];
static char replay_resources[16][64];

static bool replay_cb(const qihse_federation_event_t* event,
                     const uint8_t* payload, size_t payload_len, void* user_data) {
    (void)payload; (void)payload_len; (void)user_data;
    if (replay_count < 16) {
        snprintf(replay_types[replay_count], 64, "%s", event->event_type);
        snprintf(replay_resources[replay_count], 64, "%s", event->resource_id);
    }
    replay_count++;
    return true;
}

static void test_event_journal(void) {
    char log_root[] = "build/fed_f2_journal_XXXXXX";
    assert(mkdtemp(log_root));

    qihse_federation_journal_t* journal = qihse_federation_journal_open(
        log_root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(journal);

    qihse_uuid_t origin, principal;
    assert(qihse_uuid_from_seed("f2-origin", strlen("f2-origin"), &origin));
    assert(qihse_uuid_from_seed("f2-principal", strlen("f2-principal"), &principal));

    /* Append three events. */
    qihse_federation_mutation_t m1;
    memset(&m1, 0, sizeof(m1));
    m1.origin_node = origin;
    m1.principal_id = principal;
    m1.consistency = QIHSE_CONSISTENCY_LOCAL;
    qihse_federation_event_t ev1;
    uint64_t off1 = qihse_federation_journal_append(journal, &m1,
        "workload.observed.running", "vm/web-01", (const uint8_t*)"payload1", 8, &ev1);
    assert(off1 > 0);
    assert(strcmp(ev1.event_type, "workload.observed.running") == 0);
    assert(strcmp(ev1.resource_id, "vm/web-01") == 0);
    assert(ev1.mutation.hlc.physical_ms > 0); /* HLC was ticked */

    qihse_federation_mutation_t m2;
    memset(&m2, 0, sizeof(m2));
    m2.origin_node = origin;
    m2.principal_id = principal;
    m2.consistency = QIHSE_CONSISTENCY_CAUSAL;
    m2.expected_generation = 5;
    qihse_federation_event_t ev2;
    uint64_t off2 = qihse_federation_journal_append(journal, &m2,
        "workload.desired.updated", "vm/web-01", (const uint8_t*)"payload2", 8, &ev2);
    assert(off2 > off1); /* monotonic offsets */

    qihse_federation_mutation_t m3;
    memset(&m3, 0, sizeof(m3));
    m3.origin_node = origin;
    m3.principal_id = principal;
    m3.consistency = QIHSE_CONSISTENCY_QUORUM;
    m3.fencing_epoch = 7;
    qihse_federation_event_t ev3;
    uint64_t off3 = qihse_federation_journal_append(journal, &m3,
        "lease.granted", "volume/data-01", (const uint8_t*)"payload3", 8, &ev3);
    assert(off3 > off2);

    /* HLC is monotonic across appends. */
    assert(qihse_hlc_compare(&ev2.mutation.hlc, &ev1.mutation.hlc) > 0);
    assert(qihse_hlc_compare(&ev3.mutation.hlc, &ev2.mutation.hlc) > 0);

    /* Hash chain: ev2.previous_hash should equal ev1.hash. */
    assert(memcmp(ev2.previous_hash, ev1.hash, 48) == 0);
    assert(memcmp(ev3.previous_hash, ev2.hash, 48) == 0);

    /* Replay all events from the beginning. */
    replay_count = 0;
    uint64_t n = qihse_federation_journal_replay(journal, 0, replay_cb, NULL);
    assert(n == 3);
    assert(replay_count == 3);
    assert(strcmp(replay_types[0], "workload.observed.running") == 0);
    assert(strcmp(replay_resources[0], "vm/web-01") == 0);
    assert(strcmp(replay_types[1], "workload.desired.updated") == 0);
    assert(strcmp(replay_resources[2], "volume/data-01") == 0);

    /* Journal length is non-zero. */
    assert(qihse_federation_journal_length(journal) > 0);

    qihse_federation_journal_destroy(journal);

    /* Reopen — the hash chain should continue across restarts. */
    qihse_federation_journal_t* journal2 = qihse_federation_journal_open(
        log_root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(journal2);
    replay_count = 0;
    n = qihse_federation_journal_replay(journal2, 0, replay_cb, NULL);
    assert(n == 3); /* all events survived */
    /* Append a 4th event — chain continues. */
    qihse_federation_mutation_t m4;
    memset(&m4, 0, sizeof(m4));
    m4.origin_node = origin;
    m4.principal_id = principal;
    m4.consistency = QIHSE_CONSISTENCY_LOCAL;
    qihse_federation_event_t ev4;
    uint64_t off4 = qihse_federation_journal_append(journal2, &m4,
        "workload.observed.stopped", "vm/web-01", NULL, 0, &ev4);
    assert(off4 > 0);
    /* ev4.previous_hash should be ev3.hash (the chain tip before reopen). */
    assert(memcmp(ev4.previous_hash, ev3.hash, 48) == 0);
    qihse_federation_journal_destroy(journal2);

    printf("PASS event journal: append + replay + hash chain + restart continuity\n");
}

typedef struct {
    qihse_federation_journal_t* journal;
    qihse_user_t* user;
    qihse_federation_mutation_t mutation;
    qihse_es_batch_result_t receipt;
    bool ok;
} concurrent_append_t;

static void* append_concurrently(void* arg) {
    concurrent_append_t* a = arg;
    a->ok = qihse_federation_journal_append_idempotent(
        a->journal, a->user, 4, 0, &a->mutation, "agent.observed",
        "agent/two", (const uint8_t*)"same", 4, &a->receipt);
    return NULL;
}

static void test_durable_idempotent_journal(void) {
    char root[] = "build/fed_f2_durable_XXXXXX";
    assert(mkdtemp(root));
    qihse_user_t* op = qihse_auth_get_user(0);
    assert(op);
    qihse_user_t* low = qihse_auth_create_user(op, 7833u, QIHSE_ROLE_ANALYST,
                                               2u, 0u, "F2LowAgentPass1!", false);
    assert(low);
    qihse_federation_mutation_t m = {0};
    assert(qihse_uuid_generate(&m.request_id));
    m.principal_id.bytes[0] = (uint8_t)qihse_user_get_id(op);
    qihse_es_batch_result_t first = {0}, again = {0};
    qihse_federation_journal_t* j = qihse_federation_journal_open(root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(j);
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &first));
    assert(!first.duplicate && first.stream_offset == 0);
    qihse_event_stream_t* reader = qihse_event_stream_open(root, QIHSE_ES_DURABILITY_FDATASYNC, true);
    assert(reader);
    qihse_es_scope_t scope = {"federation-idempotent", 4, 0};
    qihse_es_read_record_t record = {0};
    uint64_t cursor = 0;
    size_t count = 0;
    assert(!qihse_event_stream_read_batch(reader, low, &scope, &cursor,
                                          &record, 1, 4096, &count));
    assert(count == 0 && cursor == 0 && record.payload == NULL);
    assert(qihse_event_stream_read_batch(reader, op, &scope, &cursor,
                                         &record, 1, 4096, &count));
    assert(count == 1 && record.payload_size >= 4 &&
           memcmp(record.payload + record.payload_size - 4, "fact", 4) == 0);
    qihse_event_stream_batch_free(&record, count);
    qihse_event_stream_destroy(reader);
    assert(!qihse_federation_journal_append_idempotent(j, low, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &again));
    qihse_user_t* read_only = qihse_auth_create_user(op, 7834u, QIHSE_ROLE_ANALYST,
                                                     4u, 0u, "F2ReadOnlyPass1!", false);
    assert(read_only && qihse_auth_can_access(read_only, 4u, 0u));
    qihse_federation_mutation_t read_only_m = m;
    memset(read_only_m.principal_id.bytes, 0, sizeof read_only_m.principal_id.bytes);
    uint32_t read_only_id = qihse_user_get_id(read_only);
    for (size_t i = 0; i < 4; ++i)
        read_only_m.principal_id.bytes[i] = (uint8_t)(read_only_id >> (8u * i));
    assert(!qihse_federation_journal_append_idempotent(j, read_only, 4, 0, &read_only_m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &again));
    assert(qihse_uuid_generate(&read_only_m.request_id));
    char hax_id[QIHSE_UUID_STR_LEN + 1u], hax_resource[64];
    assert(qihse_uuid_format(&read_only_m.request_id, hax_id));
    assert(snprintf(hax_resource, sizeof(hax_resource), "hax/atr/%s", hax_id) < (int)sizeof(hax_resource));
    const char* hax_type = "hax.routing.decision.v1";
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(qihse_auth_grant_object(op, read_only, QIHSE_HAX_APPEND_ACL_NAMESPACE,
                                   QIHSE_HAX_APPEND_ACL_RESOURCE, QIHSE_ACL_WRITE));
    qihse_user_t* foreign_hax = qihse_auth_create_tenant_user(op, 17u, 7836u,
        QIHSE_ROLE_ANALYST, 4u, 0u, "F2ForeignHaxPass1!", false);
    assert(foreign_hax && qihse_auth_grant_object(op, foreign_hax,
        QIHSE_HAX_APPEND_ACL_NAMESPACE, QIHSE_HAX_APPEND_ACL_RESOURCE, QIHSE_ACL_WRITE));
    qihse_federation_mutation_t foreign_m = read_only_m;
    memset(foreign_m.principal_id.bytes, 0, sizeof foreign_m.principal_id.bytes);
    for (size_t i = 0; i < 4; ++i)
        foreign_m.principal_id.bytes[i] = (uint8_t)(7836u >> (8u * i));
    assert(!qihse_federation_journal_append_hax_idempotent(j, foreign_hax, 4, 0, &foreign_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(!qihse_federation_journal_append_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        "agent.observed", hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, "hax/atr/other", (const uint8_t*)"fact", 4, &again));
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 1, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    qihse_es_batch_result_t hax_first = {0};
    assert(qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &hax_first));
    assert(!hax_first.duplicate);
    assert(qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(again.duplicate && again.stream_offset == hax_first.stream_offset);
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"evil", 4, &again));
    assert(qihse_auth_revoke_object(op, read_only, QIHSE_HAX_APPEND_ACL_NAMESPACE,
                                    QIHSE_HAX_APPEND_ACL_RESOURCE));
    assert(!qihse_federation_journal_append_hax_idempotent(j, read_only, 4, 0, &read_only_m,
        hax_type, hax_resource, (const uint8_t*)"fact", 4, &again));
    assert(!qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"evil", 4, &again));
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &again));
    assert(again.duplicate && again.stream_offset == first.stream_offset);
    qihse_federation_journal_destroy(j);
    j = qihse_federation_journal_open(root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(j);
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &again));
    assert(again.duplicate && again.stream_offset == first.stream_offset);
    reader = qihse_event_stream_open(root, QIHSE_ES_DURABILITY_FDATASYNC, true);
    assert(reader);
    qihse_es_read_record_t records[2] = {0};
    cursor = 0;
    count = 0;
    assert(qihse_event_stream_read_batch(reader, op, &scope, &cursor,
                                         records, 2, 4096, &count));
    assert(count == 2 && records[0].header.stream_offset == first.stream_offset &&
           records[1].header.stream_offset == hax_first.stream_offset);
    qihse_event_stream_batch_free(records, count);
    qihse_event_stream_destroy(reader);
    qihse_federation_mutation_t short_m = m;
    char short_type[2] = "x", short_resource[2] = "r";
    assert(qihse_uuid_generate(&short_m.request_id));
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &short_m,
        short_type, short_resource, (const uint8_t*)"a", 1, &again));
    assert(!again.duplicate && again.stream_offset > first.stream_offset);
    qihse_federation_journal_t* second = qihse_federation_journal_open(root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(second);
    concurrent_append_t writers[2] = {{.journal = j, .user = op, .mutation = m},
                                       {.journal = second, .user = op, .mutation = m}};
    assert(qihse_uuid_generate(&writers[0].mutation.request_id));
    writers[1].mutation.request_id = writers[0].mutation.request_id;
    pthread_t threads[2];
    for (size_t i = 0; i < 2; i++)
        assert(pthread_create(&threads[i], NULL, append_concurrently, &writers[i]) == 0);
    for (size_t i = 0; i < 2; i++) assert(pthread_join(threads[i], NULL) == 0);
    assert(writers[0].ok && writers[1].ok);
    assert(writers[0].receipt.stream_offset == writers[1].receipt.stream_offset);
    assert(writers[0].receipt.duplicate != writers[1].receipt.duplicate);
    qihse_federation_journal_destroy(second);
    qihse_federation_journal_destroy(j);
    j = qihse_federation_journal_open(root, QIHSE_ES_DURABILITY_NONE);
    assert(j);
    assert(!qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/one", (const uint8_t*)"fact", 4, &again));
    qihse_federation_journal_destroy(j);
    printf("PASS scoped journal durable duplicate/conflict/restart and low-clearance denial\n");
}

static void test_idempotent_journal_read(void) {
    char root[] = "build/fed_f2_read_XXXXXX";
    assert(mkdtemp(root));
    qihse_user_t* op = qihse_auth_get_user(0);
    assert(op);
    qihse_user_t* low = qihse_auth_create_user(op, 7840u, QIHSE_ROLE_ANALYST,
                                               2u, 0u, "F2ReadLowPass1!", false);
    qihse_user_t* sci = qihse_auth_create_user(op, 7841u, QIHSE_ROLE_ANALYST,
                                               4u, 0u, "F2ReadSciPass1!", false);
    qihse_user_t* guest = qihse_auth_create_user(op, 7842u, QIHSE_ROLE_GUEST,
                                                 0u, 0u, "F2ReadGuestPass1!", false);
    qihse_user_t* tenant = qihse_auth_create_tenant_user(op, 7u, 7843u,
        QIHSE_ROLE_ANALYST, 4u, 0u, "F2ReadTenantPass1!", false);
    assert(low && sci && guest && tenant);
    assert(qihse_infra_scope_check(low, QIHSE_SCOPE_FEDERATION_READ));
    assert(qihse_infra_scope_check(tenant, QIHSE_SCOPE_FEDERATION_READ));
    assert(!qihse_infra_scope_check(guest, QIHSE_SCOPE_FEDERATION_READ));

    qihse_federation_journal_t* j = qihse_federation_journal_open(
        root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(j);
    qihse_federation_mutation_t m = {0};
    qihse_es_batch_result_t receipt = {0};
    assert(qihse_uuid_generate(&m.request_id));
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/first", (const uint8_t*)"one", 3, &receipt));
    assert(!receipt.duplicate && receipt.stream_offset == 0);
    assert(qihse_uuid_generate(&m.request_id));
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 0, &m,
        "agent.observed", "agent/second", (const uint8_t*)"two", 3, &receipt));
    assert(!receipt.duplicate && receipt.stream_offset > 0);
    assert(qihse_uuid_generate(&m.request_id));
    assert(qihse_federation_journal_append_idempotent(j, op, 4, 1, &m,
        "agent.observed", "agent/sci", (const uint8_t*)"sci", 3, &receipt));
    assert(qihse_uuid_generate(&m.request_id));
    assert(qihse_federation_journal_append_idempotent(j, op, 0, 0, &m,
        "agent.observed", "agent/guest", (const uint8_t*)"pub", 3, &receipt));

    qihse_es_read_record_t record = {0};
    uint64_t cursor = 0;
    size_t count = 0;
    assert(qihse_federation_journal_read_idempotent(j, op, 4, 0,
        &cursor, &record, 1, 4096, &count));
    assert(count == 1 && cursor > 0 && record.header.stream_offset == 0);
    assert(record.payload_size >= 3 &&
           memcmp(record.payload + record.payload_size - 3, "one", 3) == 0);
    qihse_event_stream_batch_free(&record, count);
    uint64_t first_cursor = cursor;
    assert(qihse_federation_journal_read_idempotent(j, op, 4, 0,
        &cursor, &record, 1, 4096, &count));
    assert(count == 1 && cursor > first_cursor &&
           record.header.stream_offset == first_cursor);
    assert(record.payload_size >= 3 &&
           memcmp(record.payload + record.payload_size - 3, "two", 3) == 0);
    qihse_event_stream_batch_free(&record, count);
    uint64_t end_cursor = cursor;
    assert(qihse_federation_journal_read_idempotent(j, op, 4, 0,
        &cursor, &record, 1, 4096, &count));
    assert(count == 0 && cursor == end_cursor && record.payload == NULL);

    struct {
        const qihse_user_t* user;
        uint16_t classification, sci;
    } denied[] = {
        {low, 4, 0}, {guest, 0, 0}, {sci, 4, 1},
        {tenant, 4, 0}, {NULL, 4, 0}
    };
    for (size_t i = 0; i < sizeof denied / sizeof denied[0]; ++i) {
        cursor = 0;
        count = 0;
        memset(&record, 0, sizeof record);
        assert(!qihse_federation_journal_read_idempotent(j, denied[i].user,
            denied[i].classification, denied[i].sci,
            &cursor, &record, 1, 4096, &count));
        assert(cursor == 0 && count == 0 && record.payload == NULL);
    }
    qihse_federation_journal_destroy(j);
    printf("PASS idempotent journal read: zero-offset pagination and authorization boundaries\n");
}

/* ── Resumable watches ──────────────────────────────────────────────────── */

static void test_watches(void) {
    char log_root[] = "build/fed_f2_watch_XXXXXX";
    assert(mkdtemp(log_root));

    qihse_federation_journal_t* journal = qihse_federation_journal_open(
        log_root, QIHSE_ES_DURABILITY_FDATASYNC);
    assert(journal);

    qihse_uuid_t origin, principal;
    assert(qihse_uuid_from_seed("f2-watch-origin", strlen("f2-watch-origin"), &origin));
    assert(qihse_uuid_from_seed("f2-watch-principal", strlen("f2-watch-principal"), &principal));

    /* Append events for two resource prefixes. */
    qihse_federation_mutation_t m;
    memset(&m, 0, sizeof(m));
    m.origin_node = origin;
    m.principal_id = principal;
    m.consistency = QIHSE_CONSISTENCY_LOCAL;
    qihse_federation_event_t ev;
    qihse_federation_journal_append(journal, &m, "obs", "vm/web-01", (const uint8_t*)"a", 1, &ev);
    qihse_federation_journal_append(journal, &m, "obs", "vm/web-02", (const uint8_t*)"b", 1, &ev);
    qihse_federation_journal_append(journal, &m, "obs", "volume/data-01", (const uint8_t*)"c", 1, &ev);
    qihse_federation_journal_append(journal, &m, "obs", "vm/web-03", (const uint8_t*)"d", 1, &ev);

    /* Watch with prefix "vm/" — should see 3 events, skip the volume. */
    qihse_federation_watch_config_t wcfg;
    memset(&wcfg, 0, sizeof(wcfg));
    snprintf(wcfg.prefix, sizeof(wcfg.prefix), "vm/");
    wcfg.cursor = 0;
    wcfg.backlog_limit = 64;
    qihse_federation_watch_t* watch = qihse_federation_watch_open(journal, &wcfg);
    assert(watch);

    int vm_count = 0;
    char seen_resources[8][64];
    qihse_federation_event_t wev;
    uint8_t* wpayload = NULL;
    size_t wplen = 0;
    while (qihse_federation_watch_next(watch, &wev, &wpayload, &wplen)) {
        if (vm_count < 8) snprintf(seen_resources[vm_count], 64, "%s", wev.resource_id);
        vm_count++;
        if (wpayload) { free(wpayload); wpayload = NULL; }
    }
    assert(vm_count == 3);
    assert(strcmp(seen_resources[0], "vm/web-01") == 0);
    assert(strcmp(seen_resources[1], "vm/web-02") == 0);
    assert(strcmp(seen_resources[2], "vm/web-03") == 0);

    /* Ack up to the second event. */
    assert(qihse_federation_watch_ack(watch, 1));
    assert(qihse_federation_watch_last_ack(watch) >= 1);

    /* Resume from the beginning — at-least-once: unacked events re-deliver. */
    assert(qihse_federation_watch_resume(watch, 0));
    int round2 = 0;
    while (qihse_federation_watch_next(watch, &wev, &wpayload, &wplen)) {
        round2++;
        if (wpayload) { free(wpayload); wpayload = NULL; }
    }
    assert(round2 == 3); /* all 3 vm/ events re-delivered */

    /* Watch with no prefix sees everything. */
    qihse_federation_watch_config_t wcfg2;
    memset(&wcfg2, 0, sizeof(wcfg2));
    wcfg2.cursor = 0;
    qihse_federation_watch_t* watch2 = qihse_federation_watch_open(journal, &wcfg2);
    assert(watch2);
    int all_count = 0;
    while (qihse_federation_watch_next(watch2, &wev, &wpayload, &wplen)) {
        all_count++;
        if (wpayload) { free(wpayload); wpayload = NULL; }
    }
    assert(all_count == 4);
    qihse_federation_watch_destroy(watch2);

    qihse_federation_watch_destroy(watch);
    qihse_federation_journal_destroy(journal);
    printf("PASS watches: prefix filter + ack + resume (at-least-once)\n");
}

/* ── RESP-level FEDERATION.EVENT/WATCH ─────────────────────────────────── */

static uint16_t f2_free_tcp_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr; memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    socklen_t len = sizeof addr;
    assert(getsockname(fd, (struct sockaddr*)&addr, &len) == 0);
    uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

typedef struct { int fd; char buf[65536]; size_t fill; } f2_client_t;

static bool f2_read_line(f2_client_t* c, char* out, size_t cap) {
    for (;;) {
        for (size_t i = 0; i < c->fill; i++) {
            if (c->buf[i] == '\n') {
                size_t len = i;
                if (len && c->buf[len - 1u] == '\r') len--;
                if (len >= cap) len = cap - 1u;
                memcpy(out, c->buf, len); out[len] = '\0';
                memmove(c->buf, c->buf + i + 1u, c->fill - i - 1u);
                c->fill -= i + 1u;
                return true;
            }
        }
        ssize_t n = recv(c->fd, c->buf + c->fill, sizeof(c->buf) - c->fill, 0);
        if (n <= 0) return false;
        c->fill += (size_t)n;
    }
}

static bool f2_read_exact(f2_client_t* c, char* out, size_t len) {
    while (c->fill < len) {
        ssize_t n = recv(c->fd, c->buf + c->fill, sizeof(c->buf) - c->fill, 0);
        if (n <= 0) return false;
        c->fill += (size_t)n;
    }
    memcpy(out, c->buf, len);
    memmove(c->buf, c->buf + len, c->fill - len);
    c->fill -= len;
    return true;
}

static bool f2_read_reply(f2_client_t* c, char* out, size_t cap, size_t* used) {
    char line[512];
    if (!f2_read_line(c, line, sizeof(line))) return false;
    char type = line[0];
    const char* rest = line + 1;
    if (type == '+' || type == '-' || type == ':') {
        int n = snprintf(out + *used, cap - *used, "%s", rest);
        *used += (size_t)(n > 0 ? n : 0);
        return true;
    }
    if (type == '$') {
        int len = atoi(rest);
        if (len < 0) return true;
        char data[8192];
        if ((size_t)len >= sizeof(data)) return false;
        if (!f2_read_exact(c, data, (size_t)len + 2u)) return false;
        data[len] = '\0';
        int n = snprintf(out + *used, cap - *used, "%s", data);
        *used += (size_t)(n > 0 ? n : 0);
        return true;
    }
    if (type == '*') {
        int count = atoi(rest);
        for (int i = 0; i < count; i++) {
            if (i && *used + 1u < cap) out[(*used)++] = '|';
            if (!f2_read_reply(c, out, cap, used)) return false;
        }
        return true;
    }
    return false;
}

static void f2_send_args(f2_client_t* c, const char* const* args, size_t argc) {
    char out[2048]; size_t off = 0;
    int n = snprintf(out, sizeof(out), "*%zu\r\n", argc);
    assert(n > 0 && (size_t)n < sizeof(out));
    off = (size_t)n;
    for (size_t i = 0; i < argc; i++) {
        n = snprintf(out + off, sizeof(out) - off, "$%zu\r\n%s\r\n", strlen(args[i]), args[i]);
        assert(n > 0 && (size_t)n < sizeof(out) - off);
        off += (size_t)n;
    }
    assert(send(c->fd, out, off, 0) == (ssize_t)off);
}

static void f2_send_cmd(f2_client_t* c, const char* a, const char* b, const char* d, const char* e) {
    const char* args[4] = { a, b, d, e };
    size_t argc = 0;
    for (size_t i = 0; i < 4u; i++) if (args[i]) argc++;
    f2_send_args(c, args, argc);
}

static void f2_send_scoped_read(f2_client_t* c, const char* label,
                                const char* sci, const char* cursor, const char* limit) {
    const char* args[] = {"FEDERATION", "EVENT.REPLAY.DURABLE", label, sci, cursor, limit};
    f2_send_args(c, args, 6);
}

static void f2_send_durable_verb(f2_client_t* c, const char* verb,
                                 const char* id, const char* digest,
                                 const char* label, const char* sci, const char* type,
                                 size_t type_len, const char* resource, size_t resource_len,
                                 const void* payload, size_t payload_len) {
    const char* args[] = {"FEDERATION", verb, id, digest,
                          label, sci, type, resource};
    char header[256];
    int n = snprintf(header, sizeof(header), "*9\r\n");
    assert(n > 0 && send(c->fd, header, (size_t)n, 0) == n);
    for (size_t i = 0; i < 8; i++) {
        size_t len = i == 6u ? type_len : i == 7u ? resource_len : strlen(args[i]);
        n = snprintf(header, sizeof(header), "$%zu\r\n", len);
        assert(n > 0 && send(c->fd, header, (size_t)n, 0) == n);
        assert(send(c->fd, args[i], len, 0) == (ssize_t)len);
        assert(send(c->fd, "\r\n", 2, 0) == 2);
    }
    n = snprintf(header, sizeof(header), "$%zu\r\n", payload_len);
    assert(n > 0 && send(c->fd, header, (size_t)n, 0) == n);
    if (payload_len) assert(send(c->fd, payload, payload_len, 0) == (ssize_t)payload_len);
    assert(send(c->fd, "\r\n", 2, 0) == 2);
}

static void f2_send_durable(f2_client_t* c, const char* id, const char* digest,
                            const char* label, const char* sci, const char* type,
                            size_t type_len, const char* resource, size_t resource_len,
                            const void* payload, size_t payload_len) {
    f2_send_durable_verb(c, "EVENT.APPEND.DURABLE", id, digest, label, sci,
                         type, type_len, resource, resource_len, payload, payload_len);
}

static uint64_t f2_expect_scoped_page(f2_client_t* c, const char* suffix, size_t expected) {
    char line[512], bytes[8192];
    assert(f2_read_line(c, line, sizeof(line)) && strcmp(line, "*2") == 0);
    assert(f2_read_line(c, line, sizeof(line)) && line[0] == '$');
    size_t len = (size_t)strtoull(line + 1, NULL, 10);
    assert(len < sizeof(bytes) - 2u && f2_read_exact(c, bytes, len + 2u));
    bytes[len] = '\0';
    char* end = NULL;
    uint64_t next = strtoull(bytes, &end, 10);
    assert(end && !*end);
    assert(f2_read_line(c, line, sizeof(line)) && line[0] == '*' &&
           strtoull(line + 1, NULL, 10) == expected);
    for (size_t i = 0; i < expected; ++i) {
        assert(f2_read_line(c, line, sizeof(line)) && line[0] == '$');
        len = (size_t)strtoull(line + 1, NULL, 10);
        assert(len < sizeof(bytes) - 2u && f2_read_exact(c, bytes, len + 2u));
        size_t suffix_len = strlen(suffix);
        assert(len >= suffix_len && memcmp(bytes + len - suffix_len, suffix, suffix_len) == 0);
    }
    return next;
}

static void f2_send_durable_normal(f2_client_t* c, const char* id, const char* digest,
                                   const char* label, const char* payload) {
    f2_send_durable(c, id, digest, label, "0", "agent.observed", 14,
                    "agent/one", 9, payload, strlen(payload));
}

static void test_resp_federation_f2(void) {
    char data_root[] = "build/fed_f2_resp_XXXXXX";
    assert(mkdtemp(data_root));
    char journal_root[256];
    snprintf(journal_root, sizeof(journal_root), "%s/journal", data_root);
    mkdir(journal_root, 0700);
    setenv("QIHSE_DATA_DIR", data_root, 1);

    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("F2RespOpPass1!"));

    uint16_t port = f2_free_tcp_port();
    qihse_kv_store_t* store = qihse_kv_store_create();
    assert(store);
    char node_id[QIHSE_CLUSTER_NODE_ID_LEN + 1u];
    qihse_cluster_node_id_from_seed("f2-resp-test-node", strlen("f2-resp-test-node"), node_id);
    qihse_resp_server_config_t scfg;
    qihse_resp_server_config_init(&scfg);
    scfg.node_id = node_id;
    scfg.bind_address = "127.0.0.1";
    scfg.advertise_address = "127.0.0.1";
    scfg.port = port;
    scfg.bus_port = f2_free_tcp_port();
    scfg.store = store;
    scfg.enable_bus = false;
    scfg.enable_failover = false;
    scfg.auth_required = true;
    scfg.federation_journal_directory = journal_root;
    scfg.federation_journal_durability = QIHSE_ES_DURABILITY_FDATASYNC;
    qihse_resp_server_t* server = qihse_resp_server_create(&scfg);
    if (!server) {
        fprintf(stderr, "server create failed: errno=%d (%s)\n", errno, strerror(errno));
    }
    assert(server);
    assert(qihse_resp_server_start(server));

    f2_client_t c; memset(&c, 0, sizeof c);
    struct sockaddr_in addr; memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    c.fd = socket(AF_INET, SOCK_STREAM, 0); assert(c.fd >= 0);
    assert(connect(c.fd, (struct sockaddr*)&addr, sizeof addr) == 0);

    char reply[8192]; size_t used;
    f2_send_cmd(&c, "AUTH", "GODMODE_OP", "F2RespOpPass1!", NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);

    /* Append three events. */
    f2_send_cmd(&c, "FEDERATION", "EVENT.APPEND", "workload.observed", "vm/web-01");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(atoi(reply) > 0); /* offset */
    f2_send_cmd(&c, "FEDERATION", "EVENT.APPEND", "workload.desired", "vm/web-01");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(atoi(reply) > 0);
    f2_send_cmd(&c, "FEDERATION", "EVENT.APPEND", "lease.granted", "volume/data-01");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(atoi(reply) > 0);

    /* EVENT.LENGTH reports non-zero. */
    f2_send_cmd(&c, "FEDERATION", "EVENT.LENGTH", NULL, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(atoi(reply) > 0);

    /* EVENT.REPLAY returns 3 events (each as 3 fields = 9 array elements). */
    f2_send_cmd(&c, "FEDERATION", "EVENT.REPLAY", NULL, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    /* reply contains offset|type|resource|offset|type|resource|... */
    assert(strstr(reply, "workload.observed") != NULL);
    assert(strstr(reply, "workload.desired") != NULL);
    assert(strstr(reply, "lease.granted") != NULL);
    assert(strstr(reply, "vm/web-01") != NULL);
    assert(strstr(reply, "volume/data-01") != NULL);

    /* WATCH.OPEN with prefix "vm/" — should see 2 events. */
    f2_send_cmd(&c, "FEDERATION", "WATCH.OPEN", "vm/", NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    int wid = atoi(reply);
    assert(wid >= 0);
    char wid_str[16]; snprintf(wid_str, sizeof(wid_str), "%d", wid);

    /* WATCH.NEXT returns the first vm/ event. */
    f2_send_cmd(&c, "FEDERATION", "WATCH.NEXT", wid_str, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "workload.observed") != NULL);
    assert(strstr(reply, "vm/web-01") != NULL);

    /* Second WATCH.NEXT returns the second vm/ event. */
    f2_send_cmd(&c, "FEDERATION", "WATCH.NEXT", wid_str, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "workload.desired") != NULL);

    /* Third WATCH.NEXT returns 0 (end of journal for this prefix). */
    f2_send_cmd(&c, "FEDERATION", "WATCH.NEXT", wid_str, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "0") == 0);

    /* WATCH.RESUME from 0 — re-deliver (at-least-once). */
    f2_send_cmd(&c, "FEDERATION", "WATCH.RESUME", wid_str, "0");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);
    f2_send_cmd(&c, "FEDERATION", "WATCH.NEXT", wid_str, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "workload.observed") != NULL);

    /* WATCH.ACK advances last_ack. */
    f2_send_cmd(&c, "FEDERATION", "WATCH.ACK", wid_str, "1");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);

    /* New scoped append: client binding, durable replay and explicit principal. */
    const char* durable_id = "781f8051-9254-4aa8-9b17-8361fa736a01";
    unsigned char hash[SHA384_DIGEST_LENGTH];
    assert(SHA384((const unsigned char*)"fact", 4, hash));
    char digest[SHA384_DIGEST_LENGTH * 2u + 1u];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(hash); i++) {
        digest[2u * i] = digits[hash[i] >> 4u];
        digest[2u * i + 1u] = digits[hash[i] & 15u];
    }
    digest[sizeof(digest) - 1u] = '\0';
    f2_send_durable_normal(&c, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "0") == 0); /* a valid durable offset may be zero */
    f2_send_durable_normal(&c, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "0") == 0);
    f2_send_scoped_read(&c, "4", "0", "0", "1");
    uint64_t next = f2_expect_scoped_page(&c, "fact", 1);
    assert(next > 0);
    char next_text[32];
    snprintf(next_text, sizeof(next_text), "%llu", (unsigned long long)next);
    f2_send_scoped_read(&c, "4", "0", next_text, "1");
    assert(f2_expect_scoped_page(&c, "", 0) == next);
    f2_send_scoped_read(&c, "4", "0", "1", "1");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid cursor"));
    const char* bad_reads[][4] = {
        {"4", "0", "-1", "1"},
        {"4", "0", "18446744073709551616", "1"},
        {"4", "0", "1garbage", "1"},
        {"-1", "0", "0", "1"},
        {"65536", "0", "0", "1"},
        {"4", "65536", "0", "1"},
        {"4", "0", "0", "0"},
        {"4", "0", "0", "17"},
        {"4", "0", "0", "bogus"},
    };
    for (size_t i = 0; i < sizeof bad_reads / sizeof bad_reads[0]; ++i) {
        f2_send_scoped_read(&c, bad_reads[i][0], bad_reads[i][1],
                            bad_reads[i][2], bad_reads[i][3]);
        used = 0; reply[0] = '\0';
        assert(f2_read_reply(&c, reply, sizeof reply, &used));
        assert(strstr(reply, "invalid scoped cursor or limit") && !strstr(reply, "fact"));
    }
    f2_send_durable_normal(&c, durable_id, digest, "4", "evil");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "binding mismatch"));
    f2_send_durable(&c, durable_id, digest, "4", "0", "agent.observed", 14,
                    "agent/two", 9, "fact", 4);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "conflicts"));
    f2_send_durable_normal(&c, "not-a-uuid", digest, "4", "fact");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid request UUID"));
    f2_send_durable(&c, durable_id, digest, "4", "0", "bad\0type", 8,
                    "agent/one", 9, "fact", 4);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid event type"));
    f2_send_durable(&c, durable_id, digest, "4", "0", "agent.observed", 14,
                    "bad\0resource", 12, "fact", 4);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid resource id"));
    char oversized[65]; memset(oversized, 'x', sizeof oversized);
    f2_send_durable(&c, durable_id, digest, "4", "0", oversized, 64,
                    "agent/one", 9, "fact", 4);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid event type"));
    f2_send_durable(&c, durable_id, digest, "4", "0", "agent.observed", 14,
                    oversized, 64, "fact", 4);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid resource id"));
    f2_send_durable_normal(&c, "00000000-0000-0000-0000-000000000000", digest, "4", "fact");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid request UUID"));
    f2_send_durable_normal(&c, durable_id, digest, "65536", "fact");
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strstr(reply, "invalid security label"));
    /* The legacy journal remains unchanged by the scoped durable stream. */
    f2_send_cmd(&c, "FEDERATION", "EVENT.REPLAY", NULL, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(!strstr(reply, "agent.observed"));

    /* Only the operator's object ACL grant authorizes this analyst to emit
     * HAX-labelled telemetry; another analyst and the general verb stay denied. */
    qihse_user_t* op_hax = qihse_auth_get_user(0);
    qihse_user_t* hax_user = qihse_auth_create_user(op_hax, 7855u, QIHSE_ROLE_ANALYST,
        4u, 0u, "F2HaxRespPass1!", false);
    qihse_user_t* hax_peer = qihse_auth_create_user(op_hax, 7856u, QIHSE_ROLE_ANALYST,
        4u, 0u, "F2HaxPeerPass1!", false);
    assert(hax_user && hax_peer);
    f2_client_t h = {0}, p = {0};
    h.fd = socket(AF_INET, SOCK_STREAM, 0); assert(h.fd >= 0);
    p.fd = socket(AF_INET, SOCK_STREAM, 0); assert(p.fd >= 0);
    assert(connect(h.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(connect(p.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    f2_send_cmd(&h, "AUTH", "User_7855", "F2HaxRespPass1!", NULL);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strcmp(reply, "OK") == 0);
    f2_send_cmd(&p, "AUTH", "User_7856", "F2HaxPeerPass1!", NULL);
    used = 0; assert(f2_read_reply(&p, reply, sizeof reply, &used) && strcmp(reply, "OK") == 0);
    const char* hax_uuid = "12345678-1234-4234-8234-123456789abc";
    const char* hax_resource = "hax/atr/12345678-1234-4234-8234-123456789abc";
    const char* hax_type = "hax.routing.decision.v1";
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "NOPERM"));
    assert(qihse_auth_grant_object(op_hax, hax_user, QIHSE_HAX_APPEND_ACL_NAMESPACE,
                                   QIHSE_HAX_APPEND_ACL_RESOURCE, QIHSE_ACL_WRITE));
    f2_send_durable_verb(&p, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&p, reply, sizeof reply, &used) && strstr(reply, "NOPERM"));
    f2_send_durable_verb(&h, "EVENT.APPEND.DURABLE", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "NOPERM"));
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        "agent.observed", 14, hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "ERR"));
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), "hax/atr/other", 13, "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "ERR"));
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "1",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "NOPERM"));
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used));
    int hax_offset = atoi(reply); assert(hax_offset > 0);
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && atoi(reply) == hax_offset);
    assert(qihse_auth_revoke_object(op_hax, hax_user, QIHSE_HAX_APPEND_ACL_NAMESPACE,
                                    QIHSE_HAX_APPEND_ACL_RESOURCE));
    f2_send_durable_verb(&h, "EVENT.APPEND.HAX", hax_uuid, digest, "4", "0",
        hax_type, strlen(hax_type), hax_resource, strlen(hax_resource), "fact", 4);
    used = 0; assert(f2_read_reply(&h, reply, sizeof reply, &used) && strstr(reply, "NOPERM"));
    close(h.fd); close(p.fd);

    /* Tenant guest is denied (AGENTS.md invariant 3). */
    qihse_user_t* tenant = qihse_auth_create_tenant_user(qihse_auth_get_user(0),
        42u, 101u, QIHSE_ROLE_GUEST, 0, 0, "F2TenantGuestP1!", false);
    assert(tenant);
    f2_client_t g; memset(&g, 0, sizeof g);
    g.fd = socket(AF_INET, SOCK_STREAM, 0); assert(g.fd >= 0);
    assert(connect(g.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    f2_send_durable_normal(&g, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOAUTH") || strstr(reply, "NOPERM"));
    f2_send_cmd(&g, "AUTH", "User_101", "F2TenantGuestP1!", NULL);
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);
    f2_send_cmd(&g, "FEDERATION", "EVENT.APPEND", "evil", "vm/evil");
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") != NULL);
    f2_send_durable_normal(&g, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "fact"));
    f2_send_cmd(&g, "FEDERATION", "EVENT.REPLAY", NULL, NULL);
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") != NULL);
    f2_send_cmd(&g, "FEDERATION", "WATCH.OPEN", NULL, NULL);
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") != NULL);
    f2_send_scoped_read(&g, "4", "0", "0", "1");
    used = 0; assert(f2_read_reply(&g, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "fact"));
    close(g.fd);

    /* Real high-class data exists; a low-clearance system principal cannot
     * read it via RESP GET or use the new durable adapter on that label. */
    qihse_user_t* op = qihse_auth_get_user(0);
    qihse_user_t* low = qihse_auth_create_user(op, 102u, QIHSE_ROLE_ANALYST,
                                               0u, 0u, "F2SystemLowPass1!", false);
    assert(low);
    assert(qihse_kv_set_user(store, "fed-durable:high", "HIGH-DURABLE-SENTINEL",
                             4u, 0u, op));
    f2_send_cmd(&c, "GET", "fed-durable:high", NULL, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "HIGH-DURABLE-SENTINEL") == 0);
    f2_client_t l = {0};
    l.fd = socket(AF_INET, SOCK_STREAM, 0); assert(l.fd >= 0);
    assert(connect(l.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    f2_send_cmd(&l, "AUTH", "User_102", "F2SystemLowPass1!", NULL);
    used = 0; assert(f2_read_reply(&l, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);
    f2_send_cmd(&l, "GET", "fed-durable:high", NULL, NULL);
    used = 0; reply[0] = '\0';
    assert(f2_read_reply(&l, reply, sizeof reply, &used));
    assert(used == 0 && !strstr(reply, "HIGH-DURABLE-SENTINEL"));
    f2_send_durable_normal(&l, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&l, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "HIGH-DURABLE-SENTINEL"));
    f2_send_scoped_read(&l, "4", "0", "0", "1");
    used = 0; assert(f2_read_reply(&l, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "fact"));
    close(l.fd);

    qihse_user_t* no_sci = qihse_auth_create_user(op, 103u, QIHSE_ROLE_ANALYST,
                                                  4u, 0u, "F2NoSciPass1!", false);
    assert(no_sci);
    assert(qihse_kv_set_user(store, "fed-durable:sci", "SCI-DURABLE-SENTINEL",
                             2u, 4u, op));
    f2_send_cmd(&c, "GET", "fed-durable:sci", NULL, NULL);
    used = 0; assert(f2_read_reply(&c, reply, sizeof reply, &used));
    assert(strcmp(reply, "SCI-DURABLE-SENTINEL") == 0);
    f2_client_t s = {0};
    s.fd = socket(AF_INET, SOCK_STREAM, 0); assert(s.fd >= 0);
    assert(connect(s.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    f2_send_cmd(&s, "AUTH", "User_103", "F2NoSciPass1!", NULL);
    used = 0; assert(f2_read_reply(&s, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);
    f2_send_cmd(&s, "GET", "fed-durable:sci", NULL, NULL);
    used = 0; reply[0] = '\0';
    assert(f2_read_reply(&s, reply, sizeof reply, &used));
    assert(used == 0 && !strstr(reply, "SCI-DURABLE-SENTINEL"));
    f2_send_durable(&s, durable_id, digest, "2", "4", "agent.observed", 14,
                    "agent/one", 9, "fact", 4);
    used = 0; assert(f2_read_reply(&s, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "SCI-DURABLE-SENTINEL"));
    assert(qihse_auth_can_access(no_sci, 4u, 0u));
    f2_send_durable_normal(&s, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&s, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "fact"));
    f2_send_scoped_read(&s, "2", "4", "0", "1");
    used = 0; assert(f2_read_reply(&s, reply, sizeof reply, &used));
    assert(strstr(reply, "NOPERM") && !strstr(reply, "fact"));
    close(s.fd);

    close(c.fd);
    qihse_resp_server_stop(server);
    qihse_resp_server_destroy(server);
    server = qihse_resp_server_create(&scfg);
    assert(server && qihse_resp_server_start(server));
    f2_client_t resumed = {0};
    resumed.fd = socket(AF_INET, SOCK_STREAM, 0); assert(resumed.fd >= 0);
    assert(connect(resumed.fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    f2_send_cmd(&resumed, "AUTH", "GODMODE_OP", "F2RespOpPass1!", NULL);
    used = 0; assert(f2_read_reply(&resumed, reply, sizeof reply, &used));
    assert(strcmp(reply, "OK") == 0);
    f2_send_scoped_read(&resumed, "4", "0", "0", "1");
    assert(f2_expect_scoped_page(&resumed, "fact", 1) == next);
    f2_send_scoped_read(&resumed, "4", "0", next_text, "1");
    uint64_t after_hax = f2_expect_scoped_page(&resumed, "fact", 1);
    assert(after_hax > next);
    char after_hax_text[32];
    snprintf(after_hax_text, sizeof(after_hax_text), "%llu", (unsigned long long)after_hax);
    f2_send_scoped_read(&resumed, "4", "0", after_hax_text, "1");
    assert(f2_expect_scoped_page(&resumed, "", 0) == after_hax);
    f2_send_durable_normal(&resumed, durable_id, digest, "4", "fact");
    used = 0; assert(f2_read_reply(&resumed, reply, sizeof reply, &used));
    assert(strcmp(reply, "0") == 0);
    close(resumed.fd);
    qihse_resp_server_stop(server);
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    printf("PASS RESP federation durable replay/conflict/restart/auth/clearance + legacy EVENT/WATCH\n");
}

extern char** environ;

static void run_isolated(const char* program, const char* mode) {
    pid_t child = -1;
    char* args[] = {(char*)program, (char*)mode, NULL};
    assert(posix_spawn(&child, program, NULL, NULL, args, environ) == 0);
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char** argv) {
    if (argc == 2 && strcmp(argv[1], "--journal") == 0) {
        test_idempotency_ledger();
        test_event_journal();
        test_durable_idempotent_journal();
        test_idempotent_journal_read();
        test_watches();
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--resp") == 0) {
        test_resp_federation_f2();
        return 0;
    }
    assert(argc == 1);
    run_isolated(argv[0], "--journal");
    run_isolated(argv[0], "--resp");
    printf("federation F2 tests passed\n");
    return 0;
}

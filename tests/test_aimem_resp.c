/* Authenticated RESP surface for native QIHSE AI memory. */
#include "aimem_fixture_cleanup.h"
#include "qihse_ai_memory.h"
#include "qihse_auth.h"
#include "qihse_kv_store.h"
#include "qihse_resp_wire.h"
#include "qihse_federation.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static qihse_resp_server_t* server;

static size_t run(qihse_user_t* user, size_t argc, const char* const* argv,
                  uint8_t** out) {
    qihse_resp_arg_t args[64];
    assert(argc <= 64u);
    for (size_t i = 0; i < argc; i++) {
        args[i].data = (const uint8_t*)argv[i];
        args[i].len = strlen(argv[i]);
    }
    size_t len = 0;
    assert(qihse_resp_server_execute(server, user, argc, args, out, &len));
    return len;
}

static void expect_contains(qihse_user_t* user, size_t argc,
                            const char* const* argv, const char* needle) {
    uint8_t* reply = NULL;
    size_t len = run(user, argc, argv, &reply);
    assert(len < 16384u);
    char* text = calloc(len + 1u, 1u);
    assert(text);
    memcpy(text, reply, len);
    if (!strstr(text, needle)) {
        fprintf(stderr, "expected response containing [%s], got [%s]; command:", needle, text);
        for (size_t i = 0; i < argc; i++) fprintf(stderr, " [%s]", argv[i]);
        fputc('\n', stderr);
    }
    assert(strstr(text, needle) != NULL);
    free(text);
    free(reply);
}

static char* extract_bulk_id(const uint8_t* reply, size_t len) {
    /* STORE returns one RESP bulk string. */
    const char* p = (const char*)reply;
    const char* body = strstr(p, "\r\n");
    if (!body || p[0] != '$') fprintf(stderr, "expected bulk id, got [%.*s]\n", (int)len, p);
    assert(body && body + 2 < p + len);
    body += 2;
    const char* end = strstr(body, "\r\n");
    assert(end && (size_t)(end - body) == QIHSE_AIMEM_ID_LEN);
    return strndup(body, QIHSE_AIMEM_ID_LEN);
}

static char* extract_array_bulk(const uint8_t* reply, size_t len, size_t wanted) {
    const char* p = (const char*)reply;
    const char* end = p + len;
    assert(p < end && *p == '*');
    p = strstr(p, "\r\n");
    assert(p); p += 2;
    for (size_t item = 0; item <= wanted; item++) {
        assert(p < end && *p == '$');
        char* length_end = NULL;
        long n = strtol(p + 1, &length_end, 10);
        assert(n >= 0 && length_end && length_end + 2 <= end &&
               length_end[0] == '\r' && length_end[1] == '\n');
        const char* body = length_end + 2;
        assert(body + n + 2 <= end && body[n] == '\r' && body[n + 1] == '\n');
        if (item == wanted) return strndup(body, (size_t)n);
        p = body + n + 2;
    }
    return NULL;
}

#define EVENT_REPLAY_THREADS 10u
#define EVENT_REPLAY_OPS_PER_THREAD 1000u
#define EVENT_REPLAY_DISTINCT 100u
typedef struct {
    qihse_user_t* user;
    uint64_t* latency_us;
    char project[32];
    bool ok;
} event_replay_worker_t;

#define HANDOFF_CLAIM_THREADS 100u
typedef struct {
    qihse_user_t* user;
    const char* id;
    bool expected_winner;
    size_t accepted;
    size_t denied;
} handoff_claim_worker_t;

static uint64_t monotonic_us(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void* event_replay_worker(void* opaque) {
    event_replay_worker_t* w = (event_replay_worker_t*)opaque;
    w->ok = true;
    for (size_t i = 0; i < EVENT_REPLAY_OPS_PER_THREAD; i++) {
        unsigned event_no = (unsigned)(i % EVENT_REPLAY_DISTINCT);
        char event_id[32], summary[64];
        snprintf(event_id, sizeof event_id, "load-%03u", event_no);
        snprintf(summary, sizeof summary, "load event summary %03u", event_no);
        const char* args[] = { "AIMEM", "EVENT", "APPEND", w->project,
            "load-tree", "load-stream", "load-session", "load-test", event_id,
            "checkpoint", "1792500000000", summary };
        uint8_t* reply = NULL;
        uint64_t start = monotonic_us();
        size_t len = run(w->user, 12u, args, &reply);
        w->latency_us[i] = monotonic_us() - start;
        if (!reply || len < 5u || reply[0] != '$') w->ok = false;
        else {
            char* id = extract_bulk_id(reply, len);
            free(id);
        }
        free(reply);
        if (!w->ok) break;
    }
    return NULL;
}

static int compare_u64(const void* a, const void* b) {
    uint64_t x = *(const uint64_t*)a, y = *(const uint64_t*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void* handoff_claim_worker(void* opaque) {
    handoff_claim_worker_t* w = (handoff_claim_worker_t*)opaque;
    const char* args[] = { "AIMEM", "HANDOFF", "ACCEPT", w->id, "1" };
    uint8_t* reply = NULL;
    size_t len = run(w->user, 5u, args, &reply);
    if (w->expected_winner && len >= 8u && strstr((const char*)reply, "ACCEPTED"))
        w->accepted++;
    else if (!w->expected_winner && reply &&
             (strstr((const char*)reply, "CONFLICT") || strstr((const char*)reply, "$-1")))
        w->denied++;
    free(reply);
    return NULL;
}

typedef struct {
    qihse_user_t* user;
    const char* cursor;
    uint8_t* reply;
    size_t reply_len;
} query_cursor_worker_t;

static void* query_cursor_next_worker(void* opaque) {
    query_cursor_worker_t* w = opaque;
    const char* args[] = { "AIMEM", "QUERY", "V1", "NEXT", w->cursor, "1" };
    w->reply_len = run(w->user, 6u, args, &w->reply);
    return NULL;
}

static bool fd_write_all(int fd, const void* buffer, size_t length) {
    const char* p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n <= 0) return false;
        p += n; length -= (size_t)n;
    }
    return true;
}

static bool fd_read_line(int fd, char* out, size_t cap) {
    size_t used = 0;
    while (used + 1u < cap) {
        char c;
        if (read(fd, &c, 1u) != 1) return false;
        out[used++] = c;
        if (used >= 2u && out[used - 2u] == '\r' && out[used - 1u] == '\n') {
            out[used] = '\0'; return true;
        }
    }
    return false;
}

static bool fd_send3(int fd, const char* a, const char* b, const char* c) {
    const char* values[] = { a, b, c };
    char line[64];
    if (!fd_write_all(fd, "*3\r\n", 4u)) return false;
    for (size_t i = 0; i < 3u; i++) {
        int n = snprintf(line, sizeof line, "$%zu\r\n", strlen(values[i]));
        if (n <= 0 || !fd_write_all(fd, line, (size_t)n) ||
            !fd_write_all(fd, values[i], strlen(values[i])) ||
            !fd_write_all(fd, "\r\n", 2u)) return false;
    }
    return true;
}

static bool fd_send_args(int fd, size_t count, const char* const* values) {
    char line[64];
    int n = snprintf(line, sizeof line, "*%zu\r\n", count);
    if (n <= 0 || !fd_write_all(fd, line, (size_t)n)) return false;
    for (size_t i = 0; i < count; i++) {
        n = snprintf(line, sizeof line, "$%zu\r\n", strlen(values[i]));
        if (n <= 0 || !fd_write_all(fd, line, (size_t)n) ||
            !fd_write_all(fd, values[i], strlen(values[i])) ||
            !fd_write_all(fd, "\r\n", 2u)) return false;
    }
    return true;
}

static char* fd_read_bulk_id(int fd) {
    char line[64];
    if (!fd_read_line(fd, line, sizeof line) ||
        strcmp(line, "$36\r\n") != 0) return NULL;
    char id[QIHSE_AIMEM_ID_LEN + 3u];
    for (size_t i = 0; i < sizeof id - 1u; i++)
        if (read(fd, &id[i], 1u) != 1) return NULL;
    id[sizeof id - 1u] = '\0';
    if (id[QIHSE_AIMEM_ID_LEN] != '\r' ||
        id[QIHSE_AIMEM_ID_LEN + 1u] != '\n') return NULL;
    id[QIHSE_AIMEM_ID_LEN] = '\0';
    return strdup(id);
}

/* Exercise the persistent authenticated SCAN path, including >4096 keys. */
static void scan_read_bulk(int fd, char* out, size_t capacity) {
    char line[64];
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '$');
    size_t len = 0;
    assert(sscanf(line + 1, "%zu", &len) == 1 && len + 1u < capacity);
    for (size_t i = 0; i < len; i++) assert(read(fd, &out[i], 1u) == 1);
    out[len] = '\0';
    char crlf[2];
    assert(read(fd, crlf, 2u) == 2 && memcmp(crlf, "\r\n", 2u) == 0);
}

static void scan_read_page(int fd, char* cursor, size_t* offset, size_t total) {
    char line[64], key[128], expected[128];
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, 64u);
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '*');
    size_t count = 0u;
    assert(sscanf(line + 1, "%zu", &count) == 1 && count <= 4096u);
    for (size_t i = 0; i < count; i++) {
        scan_read_bulk(fd, key, sizeof(key));
        snprintf(expected, sizeof(expected), "scan-page:%04zu", *offset);
        assert(strcmp(key, expected) == 0);
        (*offset)++;
    }
    assert(*offset <= total);
    assert((strcmp(cursor, "0") == 0) == (*offset == total));
}

static void test_scan_pagination(qihse_kv_store_t* store, qihse_user_t* op,
                                 qihse_user_t* low, uint16_t port) {
    char key[64];
    for (size_t i = 0; i < 4100u; i++) {
        snprintf(key, sizeof(key), "scan-page:%04zu", i);
        assert(qihse_kv_set_user(store, key, "public", 0u, 0u, op));
    }
    assert(qihse_kv_set_user(store, "scan-page:secret", "classified", 2u, 0u, op));
    assert(qihse_kv_set_user(store, "scan-page:sci", "compartmented", 0u, 2u, op));
    assert(qihse_kv_get_user(store, "scan-page:secret", low) == NULL);
    assert(qihse_kv_get_user(store, "scan-page:sci", low) == NULL);
    const char* direct[] = { "GET", "scan-page:secret" };
    const char* keys[] = { "KEYS", "scan-page:secret" };
    expect_contains(low, 2u, direct, "$-1\r\n");
    expect_contains(low, 2u, keys, "*0\r\n");
    const char* sci_direct[] = { "GET", "scan-page:sci" };
    const char* sci_keys[] = { "KEYS", "scan-page:sci" };
    expect_contains(low, 2u, sci_direct, "$-1\r\n");
    expect_contains(low, 2u, sci_keys, "*0\r\n");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    const char* authctx[] = {"CLIENT", "AUTHCTX"};
    assert(fd_send_args(fd, 2u, authctx));
    char line[128];
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "NOAUTH"));
    const char* auth[] = {"AUTH", qihse_user_get_username(low), "SystemLowReader123!"};
    assert(fd_send_args(fd, 3u, auth));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    /* Protected class/SCI records above exist; AUTHCTX may reveal only the
     * principal on this socket, never the operator or another user's context. */
    assert(fd_send_args(fd, 2u, authctx));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*6\r\n") == 0);
    unsigned long long ctx[6];
    for (size_t i = 0; i < 6u; i++) {
        assert(fd_read_line(fd, line, sizeof line) && line[0] == ':');
        assert(sscanf(line + 1, "%llu", &ctx[i]) == 1);
    }
    assert(ctx[0] == qihse_user_get_id(low) && ctx[0] != qihse_user_get_id(op));
    assert(ctx[1] == qihse_user_get_tenant_id(low));
    assert(ctx[2] == qihse_user_get_role(low));
    assert(ctx[3] == qihse_user_get_classification(low) && ctx[3] < 2u);
    assert(ctx[4] == qihse_user_get_sci(low) && (ctx[4] & 2u) == 0u);
    assert(ctx[5] != 0u);
    const char* duplicate_count[] = {"SCAN", "0", "COUNT", "1", "COUNT", "2"};
    assert(fd_send_args(fd, 6u, duplicate_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "duplicate SCAN option"));
    const char* duplicate_match[] = {"SCAN", "0", "MATCH", "scan-page:*", "MATCH", "sec:*"};
    assert(fd_send_args(fd, 6u, duplicate_match));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "duplicate SCAN option"));
    const char* begin[] = {"SCAN", "0", "MATCH", "scan-page:*", "COUNT", "4096"};
    assert(fd_send_args(fd, 6u, begin));
    char cursor[64]; size_t offset = 0u;
    scan_read_page(fd, cursor, &offset, 4100u);
    assert(offset == 4096u && strcmp(cursor, "0") != 0);
    char first[64]; strcpy(first, cursor);
    int other = socket(AF_INET, SOCK_STREAM, 0);
    assert(other >= 0 && connect(other, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    assert(fd_send_args(other, 3u, auth));
    assert(fd_read_line(other, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    const char* next[] = {"SCAN", cursor};
    assert(fd_send_args(other, 2u, next));
    assert(fd_read_line(other, line, sizeof line) && strstr(line, "cursor invalid"));
    close(other);
    assert(fd_send_args(fd, 2u, next));
    scan_read_page(fd, cursor, &offset, 4100u);
    assert(offset == 4100u && strcmp(cursor, "0") == 0);
    next[1] = first;
    assert(fd_send_args(fd, 2u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    const char* smaller[] = {"SCAN", "0", "MATCH", "scan-page:*", "COUNT", "128"};
    assert(fd_send_args(fd, 6u, smaller));
    size_t smaller_offset = 0u;
    scan_read_page(fd, cursor, &smaller_offset, 4100u);
    assert(smaller_offset == 128u && strcmp(cursor, "0") != 0);
    const char* wrong_count[] = {"SCAN", cursor, "COUNT", "4096"};
    assert(fd_send_args(fd, 4u, wrong_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 6u, begin));
    size_t restart_offset = 0u;
    scan_read_page(fd, cursor, &restart_offset, 4100u);
    assert(qihse_kv_set_user(store, "scan-page:mutation", "public", 0u, 0u, op));
    next[1] = cursor;
    assert(fd_send_args(fd, 2u, next));
    assert(fd_read_line(fd, line, sizeof line));
    if (!strstr(line, "invalidated")) fprintf(stderr, "SCAN mutation reply: %s", line);
    assert(strstr(line, "invalidated"));
    close(fd);
}

/* Native list page: whole-list authorization precedes any bounded value copy. */
static void list_read_page(int fd, char* cursor, size_t* offset, size_t total) {
    char line[128], element[128], expected[128];
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, 64u);
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '*');
    size_t count = 0u;
    assert(sscanf(line + 1, "%zu", &count) == 1 && count <= 64u);
    for (size_t i = 0; i < count; i++) {
        scan_read_bulk(fd, element, sizeof element);
        snprintf(expected, sizeof expected, "item%03zu", *offset);
        assert(strcmp(element, expected) == 0);
        (*offset)++;
    }
    assert(*offset <= total);
    assert((strcmp(cursor, "0") == 0) == (*offset == total));
}

static void test_list_pagination(qihse_kv_store_t* store, qihse_user_t* op,
    qihse_user_t* low, qihse_user_t* tenant7, uint16_t port) {
    char value[700] = {0}, item[16], line[256], cursor[64], first[64];
    for (size_t i = 0; i < 70u; i++) {
        snprintf(item, sizeof item, "item%03zu", i);
        if (i) strcat(value, "\x01");
        strcat(value, item);
    }
    assert(qihse_kv_set_user(store, "__list__:list-page", value, 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__list__:list-hidden", "HIGH-LIST-SENTINEL", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__list__:list-sci", "SCI-LIST-SENTINEL", 0u, 4u, op));
    assert(qihse_kv_set_user(store, "__list__:t:8/foreign", "FOREIGN-LIST-SENTINEL", 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__list__:t:7/own", "visible", 0u, 0u, op));
    const char* high[] = {"LSCAN", "list-hidden", "0"};
    const char* sci[] = {"LSCAN", "list-sci", "0"};
    const char* foreign[] = {"LSCAN", "t:8/foreign", "0"};
    const char* own[] = {"LSCAN", "t:7/own", "0"};
    expect_contains(low, 3u, high, "*0\r\n");
    expect_contains(low, 3u, sci, "*0\r\n");
    expect_contains(tenant7, 3u, foreign, "NOPERM");
    expect_contains(tenant7, 3u, own, "visible");
    int fd = socket(AF_INET, SOCK_STREAM, 0), other = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && other >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(connect(other, (struct sockaddr*)&addr, sizeof addr) == 0);
    const char* auth[] = {"AUTH", qihse_user_get_username(low), "SystemLowReader123!"};
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(other, 3u, auth) && fd_read_line(other, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, high) && fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor); assert(strcmp(cursor, "0") == 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*0\r\n") == 0);
    assert(fd_send_args(fd, 3u, sci) && fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor); assert(strcmp(cursor, "0") == 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*0\r\n") == 0);
    const char* bad_count[] = {"LSCAN", "list-page", "0", "COUNT", "0"};
    assert(fd_send_args(fd, 5u, bad_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "invalid LSCAN COUNT"));
    const char* start[] = {"LSCAN", "list-page", "0", "COUNT", "64"};
    const char* next[] = {"LSCAN", "list-page", cursor};
    assert(fd_send_args(fd, 5u, start));
    size_t offset = 0u;
    list_read_page(fd, cursor, &offset, 70u);
    assert(offset == 64u && strcmp(cursor, "0") != 0);
    strcpy(first, cursor); next[2] = first;
    assert(fd_send_args(other, 3u, next));
    assert(fd_read_line(other, line, sizeof line) && strstr(line, "cursor invalid"));
    const char* cross_op[] = {"SSCAN", "list-page", first};
    assert(fd_send_args(fd, 3u, cross_op));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    const char* wrong_key[] = {"LSCAN", "list-hidden", cursor};
    assert(fd_send_args(fd, 3u, wrong_key));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    const char* wrong_count[] = {"LSCAN", "list-page", cursor, "COUNT", "1"};
    assert(fd_send_args(fd, 5u, wrong_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    list_read_page(fd, cursor, &offset, 70u);
    assert(offset == 70u && strcmp(cursor, "0") == 0);
    next[2] = first;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    const char* tenant_auth[] = {"AUTH", qihse_user_get_username(tenant7), "Tenant7Pass123!"};
    assert(fd_send_args(fd, 3u, tenant_auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, foreign));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "NOPERM") && !strstr(line, "FOREIGN-LIST"));
    assert(fd_send_args(fd, 3u, own));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, first, sizeof first); assert(strcmp(first, "0") == 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*1\r\n") == 0);
    scan_read_bulk(fd, first, sizeof first); assert(strcmp(first, "visible") == 0);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "NOPERM"));
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    assert(qihse_kv_set_user(store, "__list__:list-page", "modified", 0u, 0u, op));
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "unavailable"));
    assert(!strstr(line, "HIGH-LIST") && !strstr(line, "SCI-LIST"));
    assert(qihse_kv_set_user(store, "__list__:list-expiring", value, 0u, 0u, op));
    assert(qihse_kv_expire(store, "__list__:list-expiring", 1500u, op));
    const char* expiring[] = {"LSCAN", "list-expiring", "0"};
    assert(fd_send_args(fd, 3u, expiring));
    offset = 0u; list_read_page(fd, cursor, &offset, 70u);
    struct timespec elapsed = {.tv_sec = 1, .tv_nsec = 600000000};
    assert(nanosleep(&elapsed, NULL) == 0);
    const char* expired[] = {"LSCAN", "list-expiring", cursor};
    assert(fd_send_args(fd, 3u, expired));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "unavailable"));
    close(other); close(fd);
    char* huge = malloc(1024u * 1024u + 2u);
    assert(huge);
    memset(huge, 'x', 1024u * 1024u + 1u);
    huge[1024u * 1024u + 1u] = '\0';
    assert(qihse_kv_set_user(store, "__list__:list-huge", huge, 0u, 0u, op));
    free(huge);
    const char* too_big[] = {"LSCAN", "list-huge", "0"};
    expect_contains(low, 3u, too_big, "-ERR LSCAN list too large\r\n");
    char* many = malloc(2050u);
    assert(many);
    for (size_t i = 0; i < 1025u; i++) {
        many[2u * i] = 'a';
        if (i < 1024u) many[2u * i + 1u] = '\x01';
    }
    many[2049u] = '\0';
    assert(qihse_kv_set_user(store, "__list__:list-many", many, 0u, 0u, op));
    free(many);
    const char* too_many[] = {"LSCAN", "list-many", "0"};
    expect_contains(low, 3u, too_many, "-ERR LSCAN list too large\r\n");
    char* giant = malloc(65540u);
    assert(giant);
    memcpy(giant, "visible\x01", 8u);
    memset(giant + 8u, 'x', 65530u);
    giant[65538u] = '\0';
    assert(qihse_kv_set_user(store, "__list__:list-element", giant, 0u, 0u, op));
    free(giant);
    const char* too_long[] = {"LSCAN", "list-element", "0"};
    expect_contains(low, 3u, too_long, "-ERR LSCAN element too large\r\n");
    fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, too_big));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "-ERR LSCAN list too large\r\n") == 0);
    assert(fd_send_args(fd, 3u, too_many));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "-ERR LSCAN list too large\r\n") == 0);
    assert(fd_send_args(fd, 3u, too_long));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "-ERR LSCAN element too large\r\n") == 0);
    const char* ping[] = {"PING"};
    assert(fd_send_args(fd, 1u, ping));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+PONG\r\n") == 0);
    char* two = malloc(66002u);
    assert(two);
    memset(two, 'a', 33000u); two[33000u] = '\x01';
    memset(two + 33001u, 'b', 33000u); two[66001u] = '\0';
    assert(qihse_kv_set_user(store, "__list__:list-bytes", two, 0u, 0u, op));
    free(two);
    const char* bytes_start[] = {"LSCAN", "list-bytes", "0"};
    assert(fd_send_args(fd, 3u, bytes_start));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor); assert(strcmp(cursor, "0") != 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*1\r\n") == 0);
    char* payload = malloc(33002u);
    assert(payload);
    scan_read_bulk(fd, payload, 33002u); assert(strlen(payload) == 33000u && payload[0] == 'a');
    const char* bytes_next[] = {"LSCAN", "list-bytes", cursor};
    assert(fd_send_args(fd, 3u, bytes_next));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor); assert(strcmp(cursor, "0") == 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*1\r\n") == 0);
    scan_read_bulk(fd, payload, 33002u); assert(strlen(payload) == 33000u && payload[0] == 'b');
    free(payload); close(fd);
}

/* Real RESP socket: per-field authorization, bounded pages and one-use tokens. */
static void hash_read_page(int fd, char* cursor, size_t* offset, size_t total) {
    char line[128], field[128], value[128], expected[128];
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, 64u);
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '*');
    size_t elements = 0u;
    assert(sscanf(line + 1, "%zu", &elements) == 1 && elements <= 128u && elements % 2u == 0u);
    for (size_t i = 0; i < elements / 2u; i++) {
        scan_read_bulk(fd, field, sizeof field);
        scan_read_bulk(fd, value, sizeof value);
        snprintf(expected, sizeof expected, "item%03zu", *offset);
        assert(strcmp(field, expected) == 0 && strcmp(value, "v") == 0);
        (*offset)++;
    }
    assert(*offset <= total);
    assert((strcmp(cursor, "0") == 0) == (*offset == total));
}

static void test_hash_pagination(qihse_kv_store_t* store, qihse_user_t* op,
    qihse_user_t* low, qihse_user_t* tenant7, uint16_t port) {
    char key[128], line[256];
    for (size_t i = 0; i < 68u; i++) {
        snprintf(key, sizeof key, "__h__:hash-page:item%03zu", i);
        assert(qihse_kv_set_user(store, key, "v", 0u, 0u, op));
    }
    assert(qihse_kv_set_user(store, "__h__:hash-page:classified-field", "CLASSIFIED-PAGE-SENTINEL", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__h__:hash-page:sci-field", "SCI-PAGE-SENTINEL", 0u, 4u, op));
    assert(qihse_kv_set_user(store, "__h__:classified-only:hidden", "CLASSIFIED-PAGE-SENTINEL", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__h__:t:8/foreign:secret", "FOREIGN-PAGE-SENTINEL", 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__h__:t:7/own:visible", "v", 0u, 0u, op));
    const char* hidden[] = {"HSCAN", "classified-only", "0"};
    const char* foreign[] = {"HSCAN", "t:8/foreign", "0"};
    const char* own[] = {"HSCAN", "t:7/own", "0"};
    expect_contains(low, 3u, hidden, "*0\r\n");
    expect_contains(tenant7, 3u, foreign, "NOPERM");
    expect_contains(tenant7, 3u, own, "visible");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int other = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && other >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(connect(other, (struct sockaddr*)&addr, sizeof addr) == 0);
    const char* auth[] = {"AUTH", qihse_user_get_username(low), "SystemLowReader123!"};
    assert(fd_send_args(fd, 3u, auth));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(other, 3u, auth));
    assert(fd_read_line(other, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    const char* start[] = {"HSCAN", "hash-page", "0", "COUNT", "64"};
    assert(fd_send_args(fd, 5u, start));
    char cursor[64], first[64]; size_t offset = 0u;
    hash_read_page(fd, cursor, &offset, 68u);
    assert(offset == 64u && strcmp(cursor, "0") != 0);
    strcpy(first, cursor);
    const char* next[] = {"HSCAN", "hash-page", first};
    assert(fd_send_args(other, 3u, next));
    assert(fd_read_line(other, line, sizeof line) && strstr(line, "cursor invalid"));
    const char* wrong_hash[] = {"HSCAN", "classified-only", first};
    assert(fd_send_args(fd, 3u, wrong_hash));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; hash_read_page(fd, cursor, &offset, 68u);
    const char* wrong_count[] = {"HSCAN", "hash-page", cursor, "COUNT", "1"};
    assert(fd_send_args(fd, 5u, wrong_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; hash_read_page(fd, cursor, &offset, 68u);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    hash_read_page(fd, cursor, &offset, 68u);
    assert(offset == 68u && strcmp(cursor, "0") == 0);
    next[2] = first;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; hash_read_page(fd, cursor, &offset, 68u);
    const char* tenant_auth[] = {"AUTH", qihse_user_get_username(tenant7), "Tenant7Pass123!"};
    assert(fd_send_args(fd, 3u, tenant_auth));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "NOPERM"));
    assert(fd_send_args(fd, 3u, auth));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; hash_read_page(fd, cursor, &offset, 68u);
    assert(qihse_kv_set_user(store, "__h__:hash-page:item003", "changed", 0u, 0u, op));
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "unavailable"));
    assert(!strstr(line, "CLASSIFIED") && !strstr(line, "SCI"));
    close(other); close(fd);
    char* oversize = malloc(65538u);
    assert(oversize);
    memset(oversize, 'x', 65537u); oversize[65537u] = '\0';
    assert(qihse_kv_set_user(store, "__h__:big-hash:field", oversize, 0u, 0u, op));
    free(oversize);
    const char* big[] = {"HSCAN", "big-hash", "0"};
    expect_contains(low, 3u, big, "ERR HSCAN field too large");
    char* half = malloc(33001u);
    assert(half);
    memset(half, 'a', 33000u); half[33000u] = '\0';
    assert(qihse_kv_set_user(store, "__h__:bytes-page:one", half, 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__h__:bytes-page:two", half, 0u, 0u, op));
    free(half);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(fd_send_args(fd, 3u, auth));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    const char* bytes_start[] = {"HSCAN", "bytes-page", "0"};
    assert(fd_send_args(fd, 3u, bytes_start));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor);
    assert(strcmp(cursor, "0") != 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, key, sizeof key); assert(strcmp(key, "one") == 0);
    char* payload = malloc(33002u);
    assert(payload);
    scan_read_bulk(fd, payload, 33002u); assert(strlen(payload) == 33000u);
    const char* bytes_next[] = {"HSCAN", "bytes-page", cursor};
    assert(fd_send_args(fd, 3u, bytes_next));
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, sizeof cursor); assert(strcmp(cursor, "0") == 0);
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, key, sizeof key); assert(strcmp(key, "two") == 0);
    scan_read_bulk(fd, payload, 33002u); assert(strlen(payload) == 33000u);
    free(payload); close(fd);
}

/* SSCAN is a key-only authenticated page, not a materialized SMEMBERS reply. */
static void set_read_page(int fd, char* cursor, size_t* offset, size_t total) {
    char line[128], member[128], expected[128];
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, 64u);
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '*');
    size_t count = 0u;
    assert(sscanf(line + 1, "%zu", &count) == 1 && count <= 64u);
    for (size_t i = 0u; i < count; i++) {
        scan_read_bulk(fd, member, sizeof member);
        snprintf(expected, sizeof expected, "item%03zu", *offset);
        assert(strcmp(member, expected) == 0);
        (*offset)++;
    }
    assert(*offset <= total);
    assert((strcmp(cursor, "0") == 0) == (*offset == total));
}

static void test_set_pagination(qihse_kv_store_t* store, qihse_user_t* op,
    qihse_user_t* low, qihse_user_t* tenant7, uint16_t port) {
    char key[128], line[256];
    for (size_t i = 0u; i < 68u; i++) {
        snprintf(key, sizeof key, "__s__:set-page:item%03zu", i);
        assert(qihse_kv_set_user(store, key, "1", 0u, 0u, op));
    }
    assert(qihse_kv_set_user(store, "__s__:set-page:classified", "CLASSIFIED-SET-SENTINEL", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__s__:set-page:sci", "SCI-SET-SENTINEL", 0u, 4u, op));
    assert(qihse_kv_set_user(store, "__s__:classified-set:hidden", "CLASSIFIED-SET-SENTINEL", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__s__:t:8/foreign:hidden", "FOREIGN-SET-SENTINEL", 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__s__:t:7/own:visible", "1", 0u, 0u, op));
    const char* hidden[] = {"SSCAN", "classified-set", "0"};
    const char* foreign[] = {"SSCAN", "t:8/foreign", "0"};
    const char* own[] = {"SSCAN", "t:7/own", "0"};
    expect_contains(low, 3u, hidden, "*0\r\n");
    expect_contains(tenant7, 3u, foreign, "NOPERM");
    expect_contains(tenant7, 3u, own, "visible");
    int fd = socket(AF_INET, SOCK_STREAM, 0), other = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && other >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(connect(other, (struct sockaddr*)&addr, sizeof addr) == 0);
    const char* auth[] = {"AUTH", qihse_user_get_username(low), "SystemLowReader123!"};
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(other, 3u, auth) && fd_read_line(other, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    const char* start[] = {"SSCAN", "set-page", "0", "COUNT", "64"};
    const char* bad_count[] = {"SSCAN", "set-page", "0", "COUNT", "0"};
    assert(fd_send_args(fd, 5u, bad_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "invalid SSCAN COUNT"));
    assert(fd_send_args(fd, 5u, start));
    char cursor[64], first[64]; size_t offset = 0u;
    set_read_page(fd, cursor, &offset, 68u);
    assert(offset == 64u && strcmp(cursor, "0") != 0);
    strcpy(first, cursor);
    const char* next[] = {"SSCAN", "set-page", first};
    assert(fd_send_args(other, 3u, next));
    assert(fd_read_line(other, line, sizeof line) && strstr(line, "cursor invalid"));
    const char* cross_hash[] = {"HSCAN", "set-page", first};
    assert(fd_send_args(fd, 3u, cross_hash));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; set_read_page(fd, cursor, &offset, 68u);
    const char* wrong_key[] = {"SSCAN", "classified-set", cursor};
    assert(fd_send_args(fd, 3u, wrong_key));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; set_read_page(fd, cursor, &offset, 68u);
    const char* wrong_count[] = {"SSCAN", "set-page", cursor, "COUNT", "1"};
    assert(fd_send_args(fd, 5u, wrong_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; set_read_page(fd, cursor, &offset, 68u);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    set_read_page(fd, cursor, &offset, 68u);
    assert(offset == 68u && strcmp(cursor, "0") == 0);
    next[2] = first;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; set_read_page(fd, cursor, &offset, 68u);
    const char* tenant_auth[] = {"AUTH", qihse_user_get_username(tenant7), "Tenant7Pass123!"};
    assert(fd_send_args(fd, 3u, tenant_auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "NOPERM"));
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; set_read_page(fd, cursor, &offset, 68u);
    assert(qihse_kv_set_user(store, "__s__:set-page:item003", "changed", 0u, 0u, op));
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "unavailable"));
    assert(!strstr(line, "CLASSIFIED") && !strstr(line, "SCI") && !strstr(line, "FOREIGN"));
    close(other); close(fd);
    char* oversize = malloc(1026u);
    assert(oversize);
    memset(oversize, 'x', 1025u); oversize[1025u] = '\0';
    snprintf(key, sizeof key, "__s__:big-set:");
    char* big_key = malloc(strlen(key) + strlen(oversize) + 1u);
    assert(big_key);
    sprintf(big_key, "%s%s", key, oversize);
    assert(qihse_kv_set_user(store, big_key, "1", 0u, 0u, op));
    free(big_key); free(oversize);
    const char* big[] = {"SSCAN", "big-set", "0"};
    expect_contains(low, 3u, big, "ERR SSCAN member too large");
}

/* ZSCAN pages by member name, never by score rank or unguarded value scan. */
static void zset_read_page(int fd, char* cursor, size_t* offset, size_t total) {
    char line[128], member[128], score[128], expected[128];
    assert(fd_read_line(fd, line, sizeof line) && strcmp(line, "*2\r\n") == 0);
    scan_read_bulk(fd, cursor, 64u);
    assert(fd_read_line(fd, line, sizeof line) && line[0] == '*');
    size_t elements = 0u;
    assert(sscanf(line + 1, "%zu", &elements) == 1 && elements <= 128u && elements % 2u == 0u);
    for (size_t i = 0u; i < elements / 2u; i++) {
        scan_read_bulk(fd, member, sizeof member);
        scan_read_bulk(fd, score, sizeof score);
        snprintf(expected, sizeof expected, "item%03zu", *offset);
        assert(strcmp(member, expected) == 0);
        snprintf(expected, sizeof expected, "%zu", total - *offset);
        assert(strcmp(score, expected) == 0);
        (*offset)++;
    }
    assert(*offset <= total);
    assert((strcmp(cursor, "0") == 0) == (*offset == total));
}

static void test_zset_pagination(qihse_kv_store_t* store, qihse_user_t* op,
    qihse_user_t* low, qihse_user_t* tenant7, uint16_t port) {
    char key[128], score[64], line[256];
    for (size_t i = 0u; i < 70u; i++) {
        snprintf(key, sizeof key, "__z__:zset-page:item%03zu", i);
        snprintf(score, sizeof score, "%zu", 70u - i);
        assert(qihse_kv_set_user(store, key, score, 0u, 0u, op));
    }
    assert(qihse_kv_set_user(store, "__z__:zset-page:classified", "9174", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__z__:zset-page:sci", "6248", 0u, 4u, op));
    assert(qihse_kv_set_user(store, "__z__:classified-zset:hidden", "9174", 4u, 0u, op));
    assert(qihse_kv_set_user(store, "__z__:t:8/foreign:hidden", "6248", 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__z__:t:7/own:visible", "1", 0u, 0u, op));
    char* protected_score = qihse_kv_get_user(store, "__z__:zset-page:classified", op);
    assert(protected_score && strcmp(protected_score, "9174") == 0);
    free(protected_score);
    protected_score = qihse_kv_get_user(store, "__z__:zset-page:sci", op);
    assert(protected_score && strcmp(protected_score, "6248") == 0);
    free(protected_score);
    assert(qihse_kv_get_user(store, "__z__:zset-page:classified", low) == NULL);
    assert(qihse_kv_get_user(store, "__z__:zset-page:sci", low) == NULL);
    const char* hidden[] = {"ZSCAN", "classified-zset", "0"};
    const char* foreign[] = {"ZSCAN", "t:8/foreign", "0"};
    const char* own[] = {"ZSCAN", "t:7/own", "0"};
    expect_contains(low, 3u, hidden, "*0\r\n");
    expect_contains(tenant7, 3u, foreign, "NOPERM");
    expect_contains(tenant7, 3u, own, "visible");
    int fd = socket(AF_INET, SOCK_STREAM, 0), other = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && other >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr*)&addr, sizeof addr) == 0);
    assert(connect(other, (struct sockaddr*)&addr, sizeof addr) == 0);
    const char* auth[] = {"AUTH", qihse_user_get_username(low), "SystemLowReader123!"};
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    assert(fd_send_args(other, 3u, auth) && fd_read_line(other, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    const char* start[] = {"ZSCAN", "zset-page", "0", "COUNT", "64"};
    const char* bad_count[] = {"ZSCAN", "zset-page", "0", "COUNT", "0"};
    assert(fd_send_args(fd, 5u, bad_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "invalid ZSCAN COUNT"));
    assert(fd_send_args(fd, 5u, start));
    char cursor[64], first[64]; size_t offset = 0u;
    zset_read_page(fd, cursor, &offset, 70u);
    assert(offset == 64u && strcmp(cursor, "0") != 0);
    strcpy(first, cursor);
    const char* next[] = {"ZSCAN", "zset-page", first};
    assert(fd_send_args(other, 3u, next));
    assert(fd_read_line(other, line, sizeof line) && strstr(line, "cursor invalid"));
    const char* cross_set[] = {"SSCAN", "zset-page", first};
    assert(fd_send_args(fd, 3u, cross_set));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; zset_read_page(fd, cursor, &offset, 70u);
    const char* wrong_key[] = {"ZSCAN", "classified-zset", cursor};
    assert(fd_send_args(fd, 3u, wrong_key));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; zset_read_page(fd, cursor, &offset, 70u);
    const char* wrong_count[] = {"ZSCAN", "zset-page", cursor, "COUNT", "1"};
    assert(fd_send_args(fd, 5u, wrong_count));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; zset_read_page(fd, cursor, &offset, 70u);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    zset_read_page(fd, cursor, &offset, 70u);
    assert(offset == 70u && strcmp(cursor, "0") == 0);
    next[2] = first;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; zset_read_page(fd, cursor, &offset, 70u);
    assert(fd_send_args(fd, 3u, auth) && fd_read_line(fd, line, sizeof line) && strcmp(line, "+OK\r\n") == 0);
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "cursor invalid"));
    assert(fd_send_args(fd, 5u, start));
    offset = 0u; zset_read_page(fd, cursor, &offset, 70u);
    assert(qihse_kv_set_user(store, "__z__:zset-page:item003", "changed", 0u, 0u, op));
    next[2] = cursor;
    assert(fd_send_args(fd, 3u, next));
    assert(fd_read_line(fd, line, sizeof line) && strstr(line, "unavailable"));
    assert(!strstr(line, "9174") && !strstr(line, "6248"));
    close(other); close(fd);
    char* oversized = malloc(1026u);
    assert(oversized);
    memset(oversized, 'x', 1025u); oversized[1025u] = '\0';
    char* big_key = malloc(strlen("__z__:big-zset:") + strlen(oversized) + 1u);
    assert(big_key);
    sprintf(big_key, "__z__:big-zset:%s", oversized);
    assert(qihse_kv_set_user(store, big_key, "1", 0u, 0u, op));
    free(big_key); free(oversized);
    const char* big[] = {"ZSCAN", "big-zset", "0"};
    expect_contains(low, 3u, big, "ERR ZSCAN member or score too large");
    assert(qihse_kv_set_user(store, "__z__:big-score:first", "12345678901234567890123456789012345678901234567890123456789012345", 0u, 0u, op));
    const char* big_score[] = {"ZSCAN", "big-score", "0"};
    expect_contains(low, 3u, big_score, "ERR ZSCAN member or score too large");
    assert(qihse_kv_set_user(store, "__z__:bad-score:first", "1", 0u, 0u, op));
    assert(qihse_kv_set_user(store, "__z__:bad-score:second", "NaN", 0u, 0u, op));
    const char* bad_score[] = {"ZSCAN", "bad-score", "0"};
    uint8_t* reply = NULL;
    size_t len = run(low, 3u, bad_score, &reply);
    assert(len == strlen("-ERR ZSCAN invalid score\r\n") &&
           memcmp(reply, "-ERR ZSCAN invalid score\r\n", len) == 0);
    free(reply);
}

static int network_claim_child(uint16_t port, const char* username,
        const char* password, const char* handoff_id, bool recipient) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 10;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr); addr.sin_family = AF_INET;
    addr.sin_port = htons(port); addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&addr, sizeof addr) != 0 ||
        !fd_send3(fd, "AUTH", username, password)) { close(fd); return 11; }
    char line[256];
    if (!fd_read_line(fd, line, sizeof line) || strncmp(line, "+OK", 3u) != 0) {
        close(fd); return 12;
    }
    char accepts[128];
    snprintf(accepts, sizeof accepts, "AIMEM HANDOFF ACCEPT %s 1", handoff_id);
    /* Build the five-element command directly. */
    const char* args[] = { "AIMEM", "HANDOFF", "ACCEPT", handoff_id, "1" };
    for (size_t attempt = 0; attempt < 4u; attempt++) {
        char header[32];
        if (!fd_write_all(fd, "*5\r\n", 4u)) { close(fd); return 13; }
        for (size_t i = 0; i < 5u; i++) {
            int n = snprintf(header, sizeof header, "$%zu\r\n", strlen(args[i]));
            if (n <= 0 || !fd_write_all(fd, header, (size_t)n) ||
                !fd_write_all(fd, args[i], strlen(args[i])) || !fd_write_all(fd, "\r\n", 2u)) {
                close(fd); return 14;
            }
        }
        if (!fd_read_line(fd, line, sizeof line)) { close(fd); return 15; }
        bool accepted = strncmp(line, "$8\r\n", 4u) == 0;
        if (accepted) {
            char body[32];
            if (!fd_read_line(fd, body, sizeof body) || strcmp(body, "ACCEPTED\r\n") != 0) {
                close(fd); return 16;
            }
        }
        if (accepted != recipient) { close(fd); return 17; }
        (void)accepts;
    }
    close(fd); return 0;
}

int main(void) {
    char data_root[] = "./aimem_resp_XXXXXX";
    assert(mkdtemp(data_root));
    setenv("QIHSE_DATA_DIR", data_root, 1);
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("OperatorPass123!"));
    qihse_user_t* op = qihse_auth_get_user(0u);
    assert(op);
    qihse_user_t* guest = qihse_auth_create_user(op, 9041u, QIHSE_ROLE_GUEST,
                                                  0u, 0u, "GuestPass123!", false);
    qihse_user_t* system_low_reader = qihse_auth_create_user(op, 9046u,
        QIHSE_ROLE_GUEST, 0u, 0u, "SystemLowReader123!", false);
    assert(system_low_reader);
    assert(guest);
    qihse_user_t* tenant7 = qihse_auth_create_tenant_user(op, 7u, 9042u,
        QIHSE_ROLE_GUEST, 0u, 0u, "Tenant7Pass123!", false);
    qihse_user_t* tenant8 = qihse_auth_create_tenant_user(op, 8u, 9043u,
        QIHSE_ROLE_GUEST, 0u, 0u, "Tenant8Pass123!", false);
    qihse_user_t* tenant7_reader = qihse_auth_create_tenant_user(op, 7u, 9044u,
        QIHSE_ROLE_GUEST, 0u, 0u, "Tenant7Reader123!", false);
    qihse_user_t* aimem_service = qihse_auth_create_tenant_user(op, 77u, 9047u,
        QIHSE_ROLE_ANALYST, UINT16_MAX, UINT16_MAX,
        "AimemServicePass123!", false);
    qihse_user_t* low_migration_target = qihse_auth_create_tenant_user(op, 78u,
        9048u, QIHSE_ROLE_GUEST, 0u, 0u, "AimemLowTarget123!", false);
    qihse_user_t* foreign_full = qihse_auth_create_tenant_user(op, 79u, 9049u,
        QIHSE_ROLE_ANALYST, UINT16_MAX, UINT16_MAX,
        "AimemForeignFull123!", false);
    assert(tenant7 && tenant8 && tenant7_reader && aimem_service &&
           low_migration_target && foreign_full);

    qihse_kv_store_t* store = qihse_kv_store_create();
    assert(store);
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.store = store;
    cfg.auth_required = true;
    cfg.aimem_service_user_id = qihse_user_get_id(aimem_service);
    cfg.enable_uwp_bridge = true;
    cfg.port = 0;
    qihse_resp_server_config_t invalid_service_cfg = cfg;
    invalid_service_cfg.aimem_service_user_id = qihse_user_get_id(op);
    assert(qihse_resp_server_create(&invalid_service_cfg) == NULL);
    invalid_service_cfg = cfg;
    invalid_service_cfg.auth_required = false;
    assert(qihse_resp_server_create(&invalid_service_cfg) == NULL);
    server = qihse_resp_server_create(&cfg);
    assert(server);

    /* The in-process execution API requires an explicit principal.  Network
     * sessions enforce the unauthenticated NOAUTH path before dispatch; here
     * verify that callers cannot bypass that contract with a NULL principal. */
    const char* unauth[] = { "AIMEM", "COUNT" };
    uint8_t* unauth_reply = NULL;
    size_t unauth_len = 0;
    assert(!qihse_resp_server_execute(server, NULL, 2u,
                                      (const qihse_resp_arg_t[]) {
                                          { (const uint8_t*)unauth[0], strlen(unauth[0]) },
                                          { (const uint8_t*)unauth[1], strlen(unauth[1]) }
                                      }, &unauth_reply, &unauth_len));
    const char* version[] = { "AIMEM", "VERSION" };
    assert(!qihse_resp_server_execute(server, NULL, 2u,
                                      (const qihse_resp_arg_t[]) {
                                          { (const uint8_t*)version[0], strlen(version[0]) },
                                          { (const uint8_t*)version[1], strlen(version[1]) }
                                      }, &unauth_reply, &unauth_len));
    expect_contains(tenant7, 2u, version, "$1\r\n1\r\n");
    const char* capabilities[] = { "AIMEM", "CAPABILITIES" };
    expect_contains(tenant7, 2u, capabilities, "query-cursors-v1");
    expect_contains(tenant7, 2u, capabilities, "query-source-event-v2");
    expect_contains(tenant7, 2u, capabilities, "knowledge-walk-v1");
    const char* source_filter_capability[] = { "AIMEM", "CAPABILITIES", "query-source-event-v2" };
    expect_contains(tenant7, 3u, source_filter_capability, ":1\r\n");
    const char* walk_capability[] = { "AIMEM", "CAPABILITIES", "knowledge-walk-v1" };
    expect_contains(tenant7, 3u, walk_capability, ":1\r\n");
    const char* walk_v2_capability[] = { "AIMEM", "CAPABILITIES", "knowledge-walk-v2" };
    expect_contains(tenant7, 3u, walk_v2_capability, ":1\r\n");
    const char* walk_in_capability[] = { "AIMEM", "CAPABILITIES", "knowledge-walk-in-v2" };
    expect_contains(tenant7, 3u, walk_in_capability, ":1\r\n");
    const char* source_capability[] = { "AIMEM", "CAPABILITIES", "knowledge-source-v1" };
    expect_contains(tenant7, 3u, source_capability, ":1\r\n");
    const char* url_capability[] = { "AIMEM", "CAPABILITIES", "knowledge-url-source-v1" };
    expect_contains(tenant7, 3u, url_capability, ":1\r\n");
    const char* query_source_capability[] = { "AIMEM", "CAPABILITIES", "query-source-v3" };
    expect_contains(tenant7, 3u, query_source_capability, ":1\r\n");
    const char* supported[] = { "AIMEM", "CAPABILITIES", "events-v1" };
    expect_contains(tenant7, 3u, supported, ":1\r\n");
    const char* scoped_receipt_feature[] = { "AIMEM", "CAPABILITIES",
        "scoped-local-fsync-receipts-v1" };
    expect_contains(tenant7, 3u, scoped_receipt_feature, ":1\r\n");
    const char* unsupported[] = { "AIMEM", "CAPABILITIES", "raw-storage-v1" };
    expect_contains(tenant7, 3u, unsupported, "ERR UNSUPPORTED AIMEM capability");
    const char* invalid_version[] = { "AIMEM", "VERSION", "extra" };
    expect_contains(tenant7, 3u, invalid_version, "wrong number of arguments");

    const char* store_public[] = { "AIMEM", "STORE", "1", "public memory", "public-1" };
    uint8_t* reply = NULL;
    size_t reply_len = run(guest, 5u, store_public, &reply);
    char* public_id = extract_bulk_id(reply, reply_len);
    free(reply);
    assert(strlen(public_id) == QIHSE_AIMEM_ID_LEN);

    /* Same principal + idempotency key returns the stable original id. */
    reply = NULL;
    reply_len = run(guest, 5u, store_public, &reply);
    char* public_id_again = extract_bulk_id(reply, reply_len);
    assert(strcmp(public_id, public_id_again) == 0);
    free(public_id_again);
    free(reply);

    const char* store_secret[] = { "AIMEM", "STORE", "2", "classified memory", "secret-1" };
    reply = NULL;
    reply_len = run(op, 5u, store_secret, &reply);
    char* secret_id = extract_bulk_id(reply, reply_len);
    free(reply);
    reply = NULL;
    reply_len = run(tenant7, 2u, capabilities, &reply);
    assert(!memmem(reply, reply_len, "classified memory", strlen("classified memory")));
    assert(!memmem(reply, reply_len, secret_id, strlen(secret_id)));
    free(reply);

    const char* count[] = { "AIMEM", "COUNT" };
    expect_contains(guest, 2u, count, ":1\r\n");
    const char* recall_public[] = { "AIMEM", "RECALL", "public", "8", "hybrid" };
    expect_contains(guest, 5u, recall_public, public_id);
    const char* recall_secret[] = { "AIMEM", "RECALL", "classified", "8", "hybrid" };
    expect_contains(guest, 5u, recall_secret, "*1\r\n");

    const char* get_public[] = { "AIMEM", "GET", "placeholder" };
    get_public[2] = public_id;
    expect_contains(guest, 3u, get_public, "public memory");
    const char* get_secret[] = { "AIMEM", "GET", "placeholder" };
    get_secret[2] = secret_id;
    expect_contains(guest, 3u, get_secret, "$-1\r\n");

    /* QH-01 migration is explicit, system-Operator-only, label preserving and
     * retryable. The low-clearance adapter call must disclose no payload. */
    const char* migrate_secret[] = { "AIMEM", "MIGRATE-LEGACY", "placeholder",
        "project-migrated", "tree-a", "stream-a", "session-a" };
    migrate_secret[2] = secret_id;
    expect_contains(guest, 7u, migrate_secret,
                    "NOPERM AIMEM legacy migration requires a system Operator");
    reply = NULL;
    reply_len = run(op, 7u, migrate_secret, &reply);
    char* migrated_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(migrated_id, secret_id) == 0);
    free(migrated_id); free(reply);
    expect_contains(op, 3u, get_secret, "$-1\r\n");
    const char* migrated_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-migrated", "tree-a", "stream-a", "session-a" };
    migrated_get[2] = secret_id;
    expect_contains(op, 7u, migrated_get, "classified memory");
    expect_contains(guest, 7u, migrated_get, "$-1\r\n");
    reply = NULL;
    reply_len = run(op, 7u, migrate_secret, &reply);
    migrated_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(migrated_id, secret_id) == 0);
    free(migrated_id); free(reply);
    /* The historical unscoped idempotency mapping is deliberately not
     * redirected across scopes; replay fails closed after migration. */
    expect_contains(op, 5u, store_secret, "ERR CONFLICT");

    /* Dedicated-principal migration derives the destination tenant from the
     * target and binds owner metadata to that target. A low-clearance target
     * cannot receive the Operator-labelled source, and the refusal leaves the
     * legacy row intact. */
    const char* target_store[] = { "AIMEM", "STORE", "2",
        "target principal classified memory", "target-secret-1" };
    reply = NULL;
    reply_len = run(op, 5u, target_store, &reply);
    char* target_secret_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* migrate_low_target[] = { "AIMEM", "MIGRATE-LEGACY-TO",
        "placeholder", "9048", "project-service", "tree-a", "stream-a",
        "session-a" };
    migrate_low_target[2] = target_secret_id;
    expect_contains(op, 8u, migrate_low_target,
                    "ERR AIMEM legacy migration failed");
    const char* target_legacy_get[] = { "AIMEM", "GET", "placeholder" };
    target_legacy_get[2] = target_secret_id;
    expect_contains(op, 3u, target_legacy_get,
                    "target principal classified memory");
    expect_contains(guest, 8u, migrate_low_target,
                    "NOPERM AIMEM legacy migration requires a system Operator");

    const char* migrate_to_service[] = { "AIMEM", "MIGRATE-LEGACY-TO",
        "placeholder", "9047", "project-service", "tree-a", "stream-a",
        "session-a" };
    migrate_to_service[2] = target_secret_id;
    reply = NULL;
    reply_len = run(op, 8u, migrate_to_service, &reply);
    migrated_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(migrated_id, target_secret_id) == 0);
    free(migrated_id); free(reply);
    expect_contains(op, 3u, target_legacy_get, "$-1\r\n");
    const char* target_scoped_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-service", "tree-a", "stream-a", "session-a" };
    target_scoped_get[2] = target_secret_id;
    expect_contains(aimem_service, 7u, target_scoped_get,
                    "target principal classified memory");
    expect_contains(tenant8, 7u, target_scoped_get, "$-1\r\n");
    expect_contains(foreign_full, 7u, target_scoped_get, "$-1\r\n");
    reply = NULL;
    reply_len = run(op, 8u, migrate_to_service, &reply);
    migrated_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(migrated_id, target_secret_id) == 0);
    free(migrated_id); free(reply);
    const char* mismatched_target_scope[] = { "AIMEM", "MIGRATE-LEGACY-TO",
        "placeholder", "9047", "project-service-other", "", "", "" };
    mismatched_target_scope[2] = target_secret_id;
    expect_contains(op, 8u, mismatched_target_scope, "ERR CONFLICT");

    /* The target has labels broad enough to read this raw row at the KV
     * layer. The centralized command allowlist must still deny both payload
     * materialization and mutation through generic RESP commands. */
    assert(qihse_kv_set_user(store, "raw-high-secret",
        "AIMEM_RAW_HIGH_MARKER", UINT16_MAX, UINT16_MAX, op));
    const char* raw_get[] = { "GET", "raw-high-secret" };
    const char* raw_set[] = { "SET", "raw-high-secret", "overwritten" };
    const char* machineauth[] = { "MACHINEAUTH", "spoofed-claim" };
    expect_contains(aimem_service, 2u, raw_get,
        "NOPERM the AIMEM service identity may only execute AIMEM");
    expect_contains(aimem_service, 3u, raw_set,
        "NOPERM the AIMEM service identity may only execute AIMEM");
    expect_contains(aimem_service, 2u, machineauth,
        "NOPERM the AIMEM service identity may only execute AIMEM");
    char* raw_value = qihse_kv_get_user(store, "raw-high-secret", op);
    assert(raw_value && strcmp(raw_value, "AIMEM_RAW_HIGH_MARKER") == 0);
    free(raw_value);
    const char* service_inventory[] = { "AIMEM", "LEGACY", "SCAN", "0", "10" };
    expect_contains(aimem_service, 5u, service_inventory,
        "ERR tenant AIMEM access requires explicit project scope");

    const char* forget[] = { "AIMEM", "FORGET", "placeholder" };
    forget[2] = public_id;
    expect_contains(guest, 3u, forget, ":1\r\n");
    expect_contains(guest, 2u, count, ":0\r\n");

    /* QH-01: explicit project scope is enforced by the server for search,
     * counts and direct-ID paths. Legacy global verbs never reveal scoped rows. */
    const char* scoped_store[] = { "AIMEM", "STORE-SCOPED", "1",
        "alpha scoped marker", "project-alpha", "", "", "", "scoped-key-1" };
    reply = NULL;
    reply_len = run(guest, 9u, scoped_store, &reply);
    char* scoped_id = extract_bulk_id(reply, reply_len);
    free(reply);
    reply = NULL;
    reply_len = run(guest, 9u, scoped_store, &reply);
    char* scoped_retry_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(scoped_id, scoped_retry_id) == 0);
    free(scoped_retry_id);
    free(reply);
    const char* scoped_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-alpha", "", "", "" };
    scoped_get[2] = scoped_id;
    expect_contains(guest, 7u, scoped_get, "alpha scoped marker");
    /* Raw KV access cannot bypass typed AIMEM ownership or mutate its control
     * namespace. Enumeration also omits canonical rows and receipts. */
    char raw_aimem_key[96];
    char raw_doc_id[17];
    uint32_t guest_tenant = qihse_user_get_tenant_id(guest);
    snprintf(raw_doc_id, sizeof raw_doc_id, "%.*s%.*s%.*s",
        8, scoped_id, 4, scoped_id + 9u, 4, scoped_id + 14u);
    snprintf(raw_aimem_key, sizeof raw_aimem_key, "t:%u/aimem:%s",
        (unsigned)guest_tenant, raw_doc_id);
    const char* raw_aimem_get[] = { "GET", raw_aimem_key };
    const char* raw_aimem_set[] = { "SET", raw_aimem_key, "forged" };
    char forged_grant_key[160];
    snprintf(forged_grant_key, sizeof forged_grant_key,
        "t:%u/aimem-grant:project-alpha:9044:9045", (unsigned)guest_tenant);
    const char* raw_aimem_grant[] = { "SET", forged_grant_key, "read:v1" };
    char forget_seed[128], forged_receipt_key[160];
    const char* forget_retry = "forged-receipt-key";
    int forget_seed_len = snprintf(forget_seed, sizeof forget_seed,
        "QH-HAX:forget-key:v1:%u:%u:%s", (unsigned)guest_tenant,
        (unsigned)qihse_user_get_id(guest), forget_retry);
    qihse_uuid_t forged_receipt_uuid;
    char forged_receipt_id[QIHSE_UUID_STR_LEN + 1u];
    assert(forget_seed_len > 0 && (size_t)forget_seed_len < sizeof forget_seed &&
        qihse_uuid_from_seed(forget_seed, (size_t)forget_seed_len, &forged_receipt_uuid) &&
        qihse_uuid_format(&forged_receipt_uuid, forged_receipt_id));
    snprintf(forged_receipt_key, sizeof forged_receipt_key,
        "t:%u/aimem-forget:%u:%s", (unsigned)guest_tenant,
        (unsigned)qihse_user_get_id(guest), forged_receipt_id);
    const char* raw_forged_receipt[] = { "SET", forged_receipt_key,
        "D|forged-completed-forget-receipt" };
    const char* raw_aimem_keys[] = { "KEYS", "t:*/*aimem*" };
    const char* raw_aimem_scan[] = { "SCAN", "0", "MATCH", "t:*/*aimem*" };
    expect_contains(guest, 2u, raw_aimem_get, "NOPERM AIMEM records");
    expect_contains(guest, 3u, raw_aimem_set, "NOPERM AIMEM records");
    expect_contains(guest, 3u, raw_aimem_grant, "NOPERM AIMEM records");
    expect_contains(guest, 3u, raw_forged_receipt, "NOPERM AIMEM records");
    expect_contains(guest, 2u, raw_aimem_keys, "*0\r\n");
    expect_contains(guest, 4u, raw_aimem_scan, "*0\r\n");
    expect_contains(op, 2u, raw_aimem_get, "alpha scoped marker");
    const char* scoped_wrong_project[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-beta", "", "", "" };
    scoped_wrong_project[2] = scoped_id;
    expect_contains(guest, 7u, scoped_wrong_project, "$-1\r\n");
    const char* scoped_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha", "", "", "" };
    expect_contains(guest, 6u, scoped_count, ":1\r\n");
    const char* wrong_count[] = { "AIMEM", "COUNT-SCOPED", "project-beta", "", "", "" };
    expect_contains(guest, 6u, wrong_count, ":0\r\n");
    const char* scoped_recall[] = { "AIMEM", "RECALL-SCOPED", "alpha scoped", "8",
        "bm25", "0", "project-alpha", "", "", "" };
    expect_contains(guest, 10u, scoped_recall, scoped_id);
    const char* scoped_semantic[] = { "AIMEM", "RECALL-SCOPED", "alpha scoped", "8",
        "semantic", "0", "project-alpha", "", "", "" };
    expect_contains(guest, 10u, scoped_semantic, "ERR AIMEM semantic projection unavailable or stale");
    const char* scoped_hybrid[] = { "AIMEM", "RECALL-SCOPED", "alpha scoped", "8",
        "hybrid", "0", "project-alpha", "", "", "" };
    expect_contains(guest, 10u, scoped_hybrid, "ERR AIMEM semantic projection unavailable or stale");
    const char* wrong_recall[] = { "AIMEM", "RECALL-SCOPED", "alpha scoped", "8",
        "bm25", "0", "project-beta", "", "", "" };
    expect_contains(guest, 10u, wrong_recall, "*0\r\n");
    const char* scoped_other_project[] = { "AIMEM", "STORE-SCOPED", "1",
        "beta scoped marker", "project-beta", "", "", "", "scoped-key-1" };
    reply = NULL;
    reply_len = run(guest, 9u, scoped_other_project, &reply);
    char* other_project_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(scoped_id, other_project_id) != 0);
    free(other_project_id);
    free(reply);
    const char* legacy_scoped_get[] = { "AIMEM", "GET", "placeholder" };
    legacy_scoped_get[2] = scoped_id;
    expect_contains(guest, 3u, legacy_scoped_get, "$-1\r\n");
    const char* legacy_recall[] = { "AIMEM", "RECALL", "alpha scoped", "8", "bm25" };
    expect_contains(guest, 5u, legacy_recall, "*0\r\n");

    /* A protected record in the requested project remains hidden on every
     * scoped access path for a low-clearance actor. */
    const char* high_store[] = { "AIMEM", "STORE-SCOPED", "2",
        "QH01_HIGH_SCOPE_MARKER", "project-high", "", "", "" };
    reply = NULL;
    reply_len = run(op, 8u, high_store, &reply);
    char* high_scoped_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* high_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-high", "", "", "" };
    high_get[2] = high_scoped_id;
    expect_contains(guest, 7u, high_get, "$-1\r\n");
    const char* high_count[] = { "AIMEM", "COUNT-SCOPED", "project-high", "", "", "" };
    expect_contains(guest, 6u, high_count, ":0\r\n");
    const char* high_recall[] = { "AIMEM", "RECALL-SCOPED", "QH01_HIGH_SCOPE_MARKER",
        "8", "bm25", "0", "project-high", "", "", "" };
    expect_contains(guest, 10u, high_recall, "*0\r\n");

    /* QH-HAX scoped receipt: discard the first durable reply, then recover
     * the same principal-bound UUID and receipt by exact retry. */
    const char* receipt_store[] = { "AIMEM", "STORE-SCOPED-RECEIPT", "2",
        "QHHAX_HIGH_RECEIPT_MARKER", "project-receipt", "", "", "", "receipt-key-1" };
    const char* receipt_missing_key[] = { "AIMEM", "STORE-SCOPED-RECEIPT", "2",
        "QHHAX_HIGH_RECEIPT_MARKER", "project-receipt", "", "", "" };
    expect_contains(op, 8u, receipt_missing_key, "requires an idempotency-key");
    reply = NULL;
    reply_len = run(op, 9u, receipt_store, &reply);
    assert(reply_len > 0u && reply[0] == '*');
    free(reply); /* simulated lost reply after the durable write */
    reply = NULL;
    reply_len = run(op, 9u, receipt_store, &reply);
    char* receipt_operation = extract_array_bulk(reply, reply_len, 0u);
    char* receipt_id = extract_array_bulk(reply, reply_len, 1u);
    char* receipt_token = extract_array_bulk(reply, reply_len, 2u);
    char* receipt_durability = extract_array_bulk(reply, reply_len, 3u);
    assert(strcmp(receipt_operation, "STORE-SCOPED") == 0);
    assert(strcmp(receipt_durability, "local-fsync") == 0);
    assert(strlen(receipt_id) == QIHSE_AIMEM_ID_LEN &&
           strlen(receipt_token) == QIHSE_AIMEM_ID_LEN);
    free(receipt_operation); free(receipt_durability); free(reply);
    reply = NULL;
    reply_len = run(op, 9u, receipt_store, &reply);
    char* receipt_retry_id = extract_array_bulk(reply, reply_len, 1u);
    char* receipt_retry_token = extract_array_bulk(reply, reply_len, 2u);
    assert(strcmp(receipt_id, receipt_retry_id) == 0 &&
           strcmp(receipt_token, receipt_retry_token) == 0);
    free(receipt_retry_id); free(receipt_retry_token); free(reply);
    const char* receipt_conflict[] = { "AIMEM", "STORE-SCOPED-RECEIPT", "2",
        "changed protected bytes", "project-receipt", "", "", "", "receipt-key-1" };
    expect_contains(op, 9u, receipt_conflict, "ERR CONFLICT");
    const char* receipt_high_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-receipt", "", "", "" };
    receipt_high_get[2] = receipt_id;
    expect_contains(guest, 7u, receipt_high_get, "$-1\r\n");
    const char* low_same_receipt_key[] = { "AIMEM", "STORE-SCOPED-RECEIPT", "1",
        "low receipt row", "project-receipt", "", "", "", "receipt-key-1" };
    reply = NULL;
    reply_len = run(guest, 9u, low_same_receipt_key, &reply);
    char* low_receipt_id = extract_array_bulk(reply, reply_len, 1u);
    char* low_receipt_token = extract_array_bulk(reply, reply_len, 2u);
    assert(strcmp(receipt_id, low_receipt_id) != 0 &&
           strcmp(receipt_token, low_receipt_token) != 0);
    assert(!memmem(reply, reply_len, receipt_id, strlen(receipt_id)));
    assert(!memmem(reply, reply_len, "QHHAX_HIGH_RECEIPT_MARKER", 25u));
    free(low_receipt_id); free(low_receipt_token); free(reply);
    free(receipt_id); free(receipt_token);
    const char* high_forget[] = { "AIMEM", "FORGET-SCOPED", "placeholder",
        "project-high", "", "", "" };
    high_forget[2] = high_scoped_id;
    expect_contains(guest, 7u, high_forget, ":0\r\n");

    /* Durable scoped forget: every ACK fences the store, including the
     * absent/retried result, so a lost reply cannot leave the current
     * deletion state unacknowledged as durable. Denials keep the integer
     * grammar and disclose no payload. The retry must fence even when it
     * removes nothing: the probe row is written without a sync, so only
     * the absent ACK's fence can carry it into a new SSTable. */
    const char* high_forget_durable[] = { "AIMEM", "FORGET-SCOPED-DURABLE",
        "placeholder", "project-high", "", "", "" };
    high_forget_durable[2] = high_scoped_id;
    expect_contains(guest, 7u, high_forget_durable, ":0\r\n");
    expect_contains(op, 6u, high_count, ":1\r\n");
    expect_contains(op, 7u, high_forget_durable, ":1\r\n");
    expect_contains(op, 7u, high_get, "$-1\r\n");
    qihse_kv_sstable_stats_t fence_before, fence_after;
    assert(qihse_kv_sstable_stats(store, &fence_before));
    assert(qihse_kv_set_user(store, "durable-forget-fence-probe",
                             "unflushed probe row", 0u, 0u, op));
    expect_contains(op, 7u, high_forget_durable, ":0\r\n");
    assert(qihse_kv_sstable_stats(store, &fence_after));
    assert(fence_after.sstable_counter == fence_before.sstable_counter + 1u);
    expect_contains(op, 6u, high_count, ":0\r\n");

    const char* worktree_store[] = { "AIMEM", "STORE-SCOPED", "1",
        "checkout boundary marker", "project-alpha", "checkout-a", "stream-a", "session-a" };
    reply = NULL;
    reply_len = run(guest, 8u, worktree_store, &reply);
    char* worktree_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* worktree_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "", "" };
    expect_contains(guest, 6u, worktree_count, ":1\r\n");
    const char* workstream_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "stream-a", "" };
    expect_contains(guest, 6u, workstream_count, ":1\r\n");
    const char* session_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "stream-a", "session-a" };
    expect_contains(guest, 6u, session_count, ":1\r\n");
    const char* sibling_stream_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "stream-b", "" };
    expect_contains(guest, 6u, sibling_stream_count, ":0\r\n");
    const char* sibling_session_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "stream-a", "session-b" };
    expect_contains(guest, 6u, sibling_session_count, ":0\r\n");
    const char* orphan_stream_store[] = { "AIMEM", "STORE-SCOPED", "1",
        "invalid orphan stream", "project-alpha", "", "stream-a", "" };
    expect_contains(guest, 8u, orphan_stream_store,
                    "ERR invalid or incomplete AIMEM project scope");
    const char* orphan_session_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha",
        "checkout-a", "", "session-a" };
    expect_contains(guest, 6u, orphan_session_count, "ERR invalid AIMEM scope");
    const char* wrong_worktree_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "project-alpha", "checkout-b", "", "" };
    wrong_worktree_get[2] = worktree_id;
    expect_contains(guest, 7u, wrong_worktree_get, "$-1\r\n");
    const char* project_count[] = { "AIMEM", "COUNT-SCOPED", "project-alpha", "", "", "" };
    expect_contains(guest, 6u, project_count, ":2\r\n");
    const char* wrong_worktree_recall[] = { "AIMEM", "RECALL-SCOPED",
        "checkout boundary", "8", "bm25", "0", "project-alpha",
        "checkout-b", "", "" };
    expect_contains(guest, 10u, wrong_worktree_recall, "*0\r\n");

    /* Same numeric principal and project in separate tenants must remain
     * isolated at the native AIMEM key namespace, including direct ID reads. */
    const char* tenant7_store[] = { "AIMEM", "STORE-SCOPED", "1",
        "tenant seven marker", "shared-project", "", "", "" };
    reply = NULL;
    reply_len = run(tenant7, 8u, tenant7_store, &reply);
    char* tenant7_id = extract_bulk_id(reply, reply_len);
    free(reply);
    qihse_ai_memory_hit_t native_hit;
    memset(&native_hit, 0, sizeof native_hit);
    assert(!qihse_ai_memory_get(server, tenant8, tenant7_id, &native_hit));
    assert(!qihse_ai_memory_store(server, tenant7, "unscoped tenant memory",
                                  QIHSE_AIMEM_EPISODIC, NULL));
    assert(!qihse_ai_memory_forget(server, tenant8, tenant7_id));
    assert(qihse_ai_memory_count(server, tenant8) == 0u);
    qihse_ai_memory_hit_t native_hits[2];
    assert(qihse_ai_memory_recall(server, tenant8, "tenant seven", 2u,
                                  native_hits, 2u) == 0u);
    const char* tenant8_get[] = { "AIMEM", "GET-SCOPED", "placeholder",
        "shared-project", "", "", "" };
    tenant8_get[2] = tenant7_id;
    expect_contains(tenant8, 7u, tenant8_get, "$-1\r\n");
    const char* tenant8_count[] = { "AIMEM", "COUNT-SCOPED", "shared-project", "", "", "" };
    expect_contains(tenant8, 6u, tenant8_count, ":0\r\n");
    const char* tenant8_recall[] = { "AIMEM", "RECALL-SCOPED", "tenant seven marker",
        "8", "bm25", "0", "shared-project", "", "", "" };
    expect_contains(tenant8, 10u, tenant8_recall, "*0\r\n");
    const char* tenant8_store[] = { "AIMEM", "STORE-SCOPED", "1",
        "tenant eight marker", "shared-project", "", "", "" };
    reply = NULL;
    reply_len = run(tenant8, 8u, tenant8_store, &reply);
    char* tenant8_id = extract_bulk_id(reply, reply_len);
    free(reply);
    assert(strcmp(tenant7_id, tenant8_id) != 0);

    const char* evidence_store[] = { "AIMEM", "STORE-SCOPED", "1", "evidence source",
        "project-events", "checkout-a", "stream-a", "session-1" };
    reply = NULL;
    reply_len = run(tenant7, 8u, evidence_store, &reply);
    char* evidence_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* event_append[] = { "AIMEM", "EVENT", "APPEND", "project-events",
        "checkout-a", "stream-a", "session-1", "hax", "evt-0001",
        "task_completed", "1792500000000", "completed typed event", "placeholder" };
    event_append[12] = evidence_id;
    reply = NULL;
    reply_len = run(tenant7, 13u, event_append, &reply);
    char* event_doc_id = extract_bulk_id(reply, reply_len);
    free(reply);
    reply = NULL;
    reply_len = run(tenant7, 13u, event_append, &reply);
    char* event_retry_id = extract_bulk_id(reply, reply_len);
    assert(strcmp(event_doc_id, event_retry_id) == 0);
    free(event_retry_id);
    free(reply);
    const char* event_read[] = { "AIMEM", "EVENT", "READ", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1" };
    event_read[3] = event_doc_id;
    expect_contains(tenant7, 8u, event_read, "QHEV2|hax|evt-0001|task_completed|");
    expect_contains(tenant8, 8u, event_read, "$-1\r\n");
    const char* project_grant[] = { "AIMEM", "PROJECT", "GRANT", "project-events", "9044" };
    expect_contains(tenant7, 5u, project_grant, "+OK\r\n");
    expect_contains(tenant7_reader, 8u, event_read, "QHEV2|hax|evt-0001|task_completed|");
    const char* grantee_forget[] = { "AIMEM", "FORGET-SCOPED", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1" };
    grantee_forget[2] = event_doc_id;
    expect_contains(tenant7_reader, 7u, grantee_forget, ":0\r\n");
    const char* foreign_grant[] = { "AIMEM", "PROJECT", "GRANT", "project-events", "9043" };
    expect_contains(tenant7, 5u, foreign_grant, "NOPERM");
    const char* project_revoke[] = { "AIMEM", "PROJECT", "REVOKE", "project-events", "9044" };
    expect_contains(tenant7, 5u, project_revoke, "+OK\r\n");
    expect_contains(tenant7_reader, 8u, event_read, "$-1\r\n");
    free(evidence_id);

    qihse_user_t* tenant7_competitor = qihse_auth_create_tenant_user(op, 7u, 9045u,
        QIHSE_ROLE_GUEST, 0u, 0u, "Tenant7Competitor123!", false);
    assert(tenant7_competitor);
    expect_contains(tenant7, 5u, project_grant, "+OK\r\n");
    const char* competitor_grant[] = { "AIMEM", "PROJECT", "GRANT", "project-events", "9045" };
    expect_contains(tenant7, 5u, competitor_grant, "+OK\r\n");
    const char* bad_evidence_offer[] = { "AIMEM", "HANDOFF", "OFFER", "9044", "60000",
        "project-events", "checkout-a", "stream-a", "session-1", "bad pointer", "placeholder" };
    bad_evidence_offer[10] = tenant8_id;
    expect_contains(tenant7, 11u, bad_evidence_offer, "NOPERM");
    const char* handoff_offer[] = { "AIMEM", "HANDOFF", "OFFER", "9044", "60000",
        "project-events", "checkout-a", "stream-a", "session-1", "review durable handoff", "placeholder" };
    handoff_offer[10] = event_doc_id;
    reply = NULL;
    reply_len = run(tenant7, 11u, handoff_offer, &reply);
    char* handoff_id = extract_bulk_id(reply, reply_len);
    free(reply);
    pthread_t handoff_threads[HANDOFF_CLAIM_THREADS];
    handoff_claim_worker_t claimers[HANDOFF_CLAIM_THREADS];
    for (size_t i = 0; i < HANDOFF_CLAIM_THREADS; i++) {
        claimers[i] = (handoff_claim_worker_t) {
            .user = i % 2u ? tenant7_reader : tenant7_competitor,
            .id = handoff_id,
            .expected_winner = i % 2u != 0u,
            .accepted = 0u, .denied = 0u
        };
        assert(pthread_create(&handoff_threads[i], NULL, handoff_claim_worker,
                              &claimers[i]) == 0);
    }
    size_t accepted = 0u, denied = 0u;
    for (size_t i = 0; i < HANDOFF_CLAIM_THREADS; i++) {
        assert(pthread_join(handoff_threads[i], NULL) == 0);
        accepted += claimers[i].accepted;
        denied += claimers[i].denied;
    }
    fprintf(stderr, "AIMEM handoff claim race: accepted=%zu denied=%zu\n", accepted, denied);
    assert(accepted == HANDOFF_CLAIM_THREADS / 2u);
    assert(denied == HANDOFF_CLAIM_THREADS / 2u);
    const char* handoff_get[] = { "AIMEM", "HANDOFF", "GET", "placeholder" };
    handoff_get[3] = handoff_id;
    expect_contains(tenant7, 4u, handoff_get, "ACCEPTED");
    expect_contains(tenant7, 4u, handoff_get, "$1\r\n2\r\n");
    const char* handoff_cancel[] = { "AIMEM", "HANDOFF", "CANCEL", "placeholder", "1" };
    handoff_cancel[3] = handoff_id;
    expect_contains(tenant7, 5u, handoff_cancel, "ERR CONFLICT");
    free(handoff_id);

    const char* expiry_offer[] = { "AIMEM", "HANDOFF", "OFFER", "9044", "1",
        "project-events", "checkout-a", "stream-a", "session-1", "expires soon" };
    reply = NULL;
    reply_len = run(tenant7, 10u, expiry_offer, &reply);
    char* expiry_id = extract_bulk_id(reply, reply_len);
    free(reply);
    usleep(5000u);
    const char* expiry_get[] = { "AIMEM", "HANDOFF", "GET", "placeholder" };
    expiry_get[3] = expiry_id;
    expect_contains(tenant7, 4u, expiry_get, "EXPIRED");
    expect_contains(tenant7, 4u, expiry_get, "$1\r\n2\r\n");
    free(expiry_id);

    /* QH-04 wire adapter: durable create/revise, exact/history/latest, and
     * the mandatory low-clearance/high-data direct-ID denial. */
    const char* knowledge_create[] = { "AIMEM", "KNOWLEDGE", "CREATE", "1", "1",
        "curated lineage v1", "project-events", "checkout-a", "stream-a", "session-1" };
    reply = NULL;
    reply_len = run(tenant7, 10u, knowledge_create, &reply);
    char* knowledge_id = extract_array_bulk(reply, reply_len, 0u);
    char* knowledge_v1 = extract_array_bulk(reply, reply_len, 1u);
    char* knowledge_content = extract_array_bulk(reply, reply_len, 14u);
    assert(strcmp(knowledge_content, "curated lineage v1") == 0);
    free(knowledge_content);
    free(reply);
    const char* knowledge_get[] = { "AIMEM", "KNOWLEDGE", "GET", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1" };
    knowledge_get[3] = knowledge_v1;
    expect_contains(tenant7_reader, 8u, knowledge_get, "curated lineage v1");
    const char* knowledge_revise[] = { "AIMEM", "KNOWLEDGE", "REVISE", "placeholder",
        "placeholder", "1", "1", "curated lineage v2" };
    knowledge_revise[3] = knowledge_id; knowledge_revise[4] = knowledge_v1;
    expect_contains(tenant7, 8u, knowledge_revise, "curated lineage v2");
    expect_contains(tenant7, 8u, knowledge_revise, "ERR CONFLICT");
    const char* knowledge_latest[] = { "AIMEM", "KNOWLEDGE", "LATEST", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1" };
    knowledge_latest[3] = knowledge_id;
    expect_contains(tenant7_reader, 8u, knowledge_latest, "curated lineage v2");
    const char* doc_create[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX-SOURCE",
        "4", "1", "document-backed candidate", "project-events", "checkout-a",
        "stream-a", "session-1", "900000", "doc-source-create-1", "0", "0",
        "hax-file", "src/example.c", "sha384-revision-a", "10", "20" };
    reply = NULL;
    reply_len = run(tenant7, 19u, doc_create, &reply);
    assert(reply_len > 0u && reply[0] == '*');
    const char* doc_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* doc_knowledge = extract_array_bulk((const uint8_t*)doc_inner,
        reply_len - (size_t)(doc_inner - (const char*)reply), 0u);
    char* doc_version = extract_array_bulk((const uint8_t*)doc_inner,
        reply_len - (size_t)(doc_inner - (const char*)reply), 1u);
    free(reply);
    const char* doc_get[] = { "AIMEM", "KNOWLEDGE", "GET-SOURCE", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1" };
    doc_get[3] = doc_version;
    expect_contains(tenant7_reader, 8u, doc_get, "sha384-revision-a");
    doc_get[3] = knowledge_v1;
    expect_contains(tenant7_reader, 8u, doc_get, "$-1\r\n");
    doc_get[3] = doc_version;
    const char* doc_query[] = { "AIMEM", "QUERY", "V3", "BEGIN",
        "project-events", "checkout-a", "stream-a", "session-1", "0", "0",
        "0", "0", "0", "0", "0", "bm25", "", "8",
        "hax-file", "src/example.c", "sha384-revision-a", "10", "20" };
    reply = NULL;
    reply_len = run(tenant7_reader, 23u, doc_query, &reply);
    char* doc_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* doc_next[] = { "AIMEM", "QUERY", "V3", "NEXT", "placeholder", "8" };
    doc_next[4] = doc_cursor;
    expect_contains(tenant7_reader, 6u, doc_next, "document-backed candidate");
    const char* doc_end[] = { "AIMEM", "QUERY", "V3", "END", "placeholder" };
    doc_end[4] = doc_cursor;
    expect_contains(tenant7_reader, 5u, doc_end, "+OK");
    free(doc_cursor);
    const char* url_create[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX-SOURCE",
        "4", "1", "URL_WIRE_LOW_MARKER", "project-events", "checkout-a",
        "stream-a", "session-1", "900000", "url-source-create-1", "0", "0",
        "https-url", "https://example.com/guide?edition=2",
        "sha256:20044dfdde9c2681fcde44a4cb3350920fb3a7ace75284626addfeec460a0755",
        "1", "2" };
    reply = NULL;
    reply_len = run(tenant7, 19u, url_create, &reply);
    assert(reply_len > 0u && reply[0] == '*');
    const char* url_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* url_version = extract_array_bulk((const uint8_t*)url_inner,
        reply_len - (size_t)(url_inner - (const char*)reply), 1u);
    free(reply);
    doc_get[3] = url_version;
    expect_contains(tenant7_reader, 8u, doc_get,
        "https://example.com/guide?edition=2");
    const char* url_query[] = { "AIMEM", "QUERY", "V3", "BEGIN",
        "project-events", "checkout-a", "stream-a", "session-1", "0", "0",
        "0", "0", "0", "0", "0", "bm25", "", "8",
        "https-url", "https://example.com/guide?edition=2",
        "sha256:20044dfdde9c2681fcde44a4cb3350920fb3a7ace75284626addfeec460a0755",
        "1", "2" };
    reply = NULL;
    reply_len = run(tenant7_reader, 23u, url_query, &reply);
    char* url_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* url_next[] = { "AIMEM", "QUERY", "V3", "NEXT", "placeholder", "8" };
    url_next[4] = url_cursor;
    expect_contains(tenant7_reader, 6u, url_next, "URL_WIRE_LOW_MARKER");
    doc_end[4] = url_cursor;
    expect_contains(tenant7_reader, 5u, doc_end, "+OK");
    free(url_cursor);
    url_query[20] = "sha256:20044dfdde9c2681fcde44a4cb3350920fb3a7ace75284626addfeec460a0750";
    reply = NULL;
    reply_len = run(tenant7_reader, 23u, url_query, &reply);
    url_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    url_next[4] = url_cursor;
    expect_contains(tenant7_reader, 6u, url_next, "*0\r\n");
    doc_end[4] = url_cursor;
    expect_contains(tenant7_reader, 5u, doc_end, "+OK");
    free(url_cursor);
    url_query[20] = url_create[16];
    url_query[19] = "HTTPS://Example.com/guide";
    expect_contains(tenant7_reader, 23u, url_query, "ERR invalid source identity");
    const char* url_bad_create[19];
    memcpy(url_bad_create, url_create, sizeof url_bad_create);
    url_bad_create[11] = "url-source-invalid-1";
    url_bad_create[15] = "https://example.com/guide/../x";
    expect_contains(tenant7, 19u, url_bad_create, "ERR invalid AIMEM knowledge provenance fields");
    doc_get[3] = doc_version;
    free(url_version);
    doc_query[20] = "sha384-stale";
    reply = NULL;
    reply_len = run(tenant7_reader, 23u, doc_query, &reply);
    doc_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    doc_next[4] = doc_cursor;
    expect_contains(tenant7_reader, 6u, doc_next, "*0\r\n");
    doc_end[4] = doc_cursor;
    expect_contains(tenant7_reader, 5u, doc_end, "+OK");
    free(doc_cursor);
    const char* doc_revise[] = { "AIMEM", "KNOWLEDGE", "REVISE-EX-SOURCE",
        "placeholder", "placeholder", "1", "1", "document-backed revision",
        "910000", "doc-source-revise-1", "0", "0", "hax-file",
        "src/example.c", "sha384-revision-b", "10", "20" };
    doc_revise[3] = doc_knowledge;
    doc_revise[4] = doc_version;
    reply = NULL;
    reply_len = run(tenant7, 17u, doc_revise, &reply);
    assert(reply_len > 0u && reply[0] == '*');
    const char* revised_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* revised_version = extract_array_bulk((const uint8_t*)revised_inner,
        reply_len - (size_t)(revised_inner - (const char*)reply), 1u);
    free(reply);
    doc_get[3] = revised_version;
    expect_contains(tenant7_reader, 8u, doc_get, "sha384-revision-b");
    free(revised_version); free(doc_knowledge);
    free(doc_version);

    const char* knowledge_create_ex[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX",
        "1", "1", "evidence-linked candidate", "project-events", "checkout-a",
        "stream-a", "session-1", "870000", "wire-create-ex-1", "1",
        "placeholder", "1", "1", "placeholder", "project-events",
        "checkout-a", "stream-a", "session-1" };
    knowledge_create_ex[13] = event_doc_id;
    knowledge_create_ex[16] = knowledge_v1;
    reply = NULL;
    reply_len = run(tenant7, 21u, knowledge_create_ex, &reply);
    assert(reply_len > 0u && reply[0] == '*' &&
           memmem(reply, reply_len, "evidence-linked candidate", 25u) &&
           memmem(reply, reply_len, event_doc_id, strlen(event_doc_id)));
    const char* ex_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* ex_knowledge_id = extract_array_bulk((const uint8_t*)ex_inner,
        reply_len - (size_t)(ex_inner - (const char*)reply), 0u);
    char* ex_version_id = extract_array_bulk((const uint8_t*)ex_inner,
        reply_len - (size_t)(ex_inner - (const char*)reply), 1u);
    uint8_t* first_ex_reply = malloc(reply_len);
    assert(first_ex_reply);
    memcpy(first_ex_reply, reply, reply_len);
    size_t first_ex_len = reply_len;
    free(reply);
    const char* outbound_walk[] = { "AIMEM", "KNOWLEDGE", "WALK", "placeholder",
        "project-events", "checkout-a", "stream-a", "session-1", "1", "8" };
    outbound_walk[3] = ex_version_id;
    reply = NULL;
    reply_len = run(tenant7, 10u, outbound_walk, &reply);
    assert(reply_len > 0u && memmem(reply, reply_len, "*2\r\n", 4u) == reply &&
           !memmem(reply, reply_len, "*7\r\n", 4u));
    free(reply);
    const char* outbound_walk_v2[10];
    memcpy(outbound_walk_v2, outbound_walk, sizeof outbound_walk_v2);
    outbound_walk_v2[2] = "WALK-V2";
    reply = NULL;
    reply_len = run(tenant7, 10u, outbound_walk_v2, &reply);
    assert(reply_len > 0u && memmem(reply, reply_len, "*2\r\n", 4u) == reply &&
           memmem(reply, reply_len, "*3\r\n", 4u) &&
           memmem(reply, reply_len, "*0\r\n", 4u) &&
           memmem(reply, reply_len, "*7\r\n", 4u) &&
           memmem(reply, reply_len, ex_version_id, strlen(ex_version_id)) &&
           memmem(reply, reply_len, knowledge_v1, strlen(knowledge_v1)));
    free(reply);
    reply = NULL;
    reply_len = run(tenant7, 21u, knowledge_create_ex, &reply);
    assert(reply_len == first_ex_len && memcmp(reply, first_ex_reply, reply_len) == 0);
    free(first_ex_reply); free(reply);
    const char* knowledge_create_ex_changed[21];
    memcpy(knowledge_create_ex_changed, knowledge_create_ex, sizeof knowledge_create_ex_changed);
    knowledge_create_ex_changed[5] = "changed candidate bytes";
    expect_contains(tenant7, 21u, knowledge_create_ex_changed, "ERR CONFLICT");
    const char* knowledge_create_ex_bad[21];
    memcpy(knowledge_create_ex_bad, knowledge_create_ex, sizeof knowledge_create_ex_bad);
    knowledge_create_ex_bad[11] = "wire-create-ex-bad";
    knowledge_create_ex_bad[13] = "not-an-event-id";
    expect_contains(tenant7, 21u, knowledge_create_ex_bad,
                    "ERR invalid AIMEM knowledge provenance fields");
    knowledge_create_ex_bad[13] = tenant8_id;
    expect_contains(tenant7, 21u, knowledge_create_ex_bad,
                    "NOPERM AIMEM knowledge creation denied");

    const char* knowledge_revise_ex[] = { "AIMEM", "KNOWLEDGE", "REVISE-EX",
        "placeholder", "placeholder", "1", "1", "reviewed candidate revision",
        "920000", "wire-revise-ex-1", "1", "placeholder", "0" };
    knowledge_revise_ex[3] = ex_knowledge_id;
    knowledge_revise_ex[4] = ex_version_id;
    knowledge_revise_ex[11] = event_doc_id;
    reply = NULL;
    reply_len = run(tenant7, 13u, knowledge_revise_ex, &reply);
    assert(reply_len > 0u && reply[0] == '*' &&
           memmem(reply, reply_len, "reviewed candidate revision", 27u));
    uint8_t* first_revision_reply = malloc(reply_len);
    assert(first_revision_reply);
    memcpy(first_revision_reply, reply, reply_len);
    size_t first_revision_len = reply_len;
    free(reply);
    reply = NULL;
    reply_len = run(tenant7, 13u, knowledge_revise_ex, &reply);
    assert(reply_len == first_revision_len &&
           memcmp(reply, first_revision_reply, reply_len) == 0);
    free(first_revision_reply); free(reply);
    const char* knowledge_revise_ex_stale[13];
    memcpy(knowledge_revise_ex_stale, knowledge_revise_ex, sizeof knowledge_revise_ex_stale);
    knowledge_revise_ex_stale[9] = "wire-revise-ex-stale";
    expect_contains(tenant7, 13u, knowledge_revise_ex_stale, "ERR CONFLICT");
    free(ex_knowledge_id); free(ex_version_id);


    const char* high_knowledge_create[] = { "AIMEM", "KNOWLEDGE", "CREATE", "2", "1",
        "QH04_WIRE_HIGH_MARKER", "project-high", "", "", "" };
    const char* low_high_scope_seed[] = { "AIMEM", "STORE-SCOPED", "1",
        "low project membership seed", "project-high", "", "", "" };
    reply = NULL;
    reply_len = run(guest, 8u, low_high_scope_seed, &reply);
    char* low_high_seed_id = extract_bulk_id(reply, reply_len);
    free(low_high_seed_id); free(reply);
    const char* low_high_grant[] = { "AIMEM", "PROJECT", "GRANT", "project-high", "9046" };
    expect_contains(guest, 5u, low_high_grant, "+OK\r\n");
    reply = NULL;
    reply_len = run(op, 10u, high_knowledge_create, &reply);
    char* high_knowledge_v1 = extract_array_bulk(reply, reply_len, 1u);
    free(reply);
    const char* high_knowledge_get[] = { "AIMEM", "KNOWLEDGE", "GET", "placeholder",
        "project-high", "", "", "" };
    high_knowledge_get[3] = high_knowledge_v1;
    expect_contains(system_low_reader, 8u, high_knowledge_get, "$-1\r\n");
    const char* high_walk[] = { "AIMEM", "KNOWLEDGE", "WALK", "placeholder",
        "project-high", "", "", "", "2", "8" };
    high_walk[3] = high_knowledge_v1;
    expect_contains(system_low_reader, 10u, high_walk, "*0\r\n");
    expect_contains(op, 10u, high_walk, "QH04_WIRE_HIGH_MARKER");
    const char* high_walk_v2[10];
    memcpy(high_walk_v2, high_walk, sizeof high_walk_v2);
    high_walk_v2[2] = "WALK-V2";
    reply = NULL;
    reply_len = run(system_low_reader, 10u, high_walk_v2, &reply);
    assert(reply_len == 4u && memcmp(reply, "*0\r\n", 4u) == 0);
    free(reply);
    const char* high_doc_create[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX-SOURCE",
        "4", "1", "QH04_HIGH_DOCUMENT_SOURCE_MARKER", "project-high", "", "", "",
        "0", "high-doc-source-1", "0", "0",
        "hax-file", "src/high.c", "sha384-high-revision", "3", "7" };
    reply = NULL;
    reply_len = run(op, 19u, high_doc_create, &reply);
    const char* high_doc_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* high_doc_version = extract_array_bulk((const uint8_t*)high_doc_inner,
        reply_len - (size_t)(high_doc_inner - (const char*)reply), 1u);
    free(reply);
    const char* high_doc_get[] = { "AIMEM", "KNOWLEDGE", "GET-SOURCE", "placeholder",
        "project-high", "", "", "" };
    high_doc_get[3] = high_doc_version;
    expect_contains(system_low_reader, 8u, high_doc_get, "$-1\r\n");
    const char* high_url_create[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX-SOURCE",
        "4", "1", "URL_WIRE_HIGH_MARKER", "project-high", "", "", "",
        "0", "url-source-high-1", "0", "0", "https-url",
        "https://example.com/guide?edition=2",
        "sha256:20044dfdde9c2681fcde44a4cb3350920fb3a7ace75284626addfeec460a0755",
        "1", "2" };
    reply = NULL;
    reply_len = run(op, 19u, high_url_create, &reply);
    const char* high_url_inner = strstr((const char*)reply, "\r\n") + 2u;
    char* high_url_version = extract_array_bulk((const uint8_t*)high_url_inner,
        reply_len - (size_t)(high_url_inner - (const char*)reply), 1u);
    free(reply);
    high_doc_get[3] = high_url_version;
    expect_contains(system_low_reader, 8u, high_doc_get, "$-1\r\n");
    const char* high_url_query[] = { "AIMEM", "QUERY", "V3", "BEGIN",
        "project-high", "", "", "", "0", "0", "0", "0", "0", "0", "0",
        "bm25", "", "8", "https-url", "https://example.com/guide?edition=2",
        "sha256:20044dfdde9c2681fcde44a4cb3350920fb3a7ace75284626addfeec460a0755",
        "1", "2" };
    reply = NULL;
    reply_len = run(system_low_reader, 23u, high_url_query, &reply);
    char* high_url_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    url_next[4] = high_url_cursor;
    expect_contains(system_low_reader, 6u, url_next, "*0\r\n");
    doc_end[4] = high_url_cursor;
    expect_contains(system_low_reader, 5u, doc_end, "+OK");
    free(high_url_cursor);
    free(high_url_version);
    high_doc_get[3] = high_doc_version;
    expect_contains(op, 8u, high_doc_get, "sha384-high-revision");
    const char* high_doc_query[] = { "AIMEM", "QUERY", "V3", "BEGIN",
        "project-high", "", "", "", "0", "0", "0", "0", "0", "0", "0",
        "bm25", "", "8", "hax-file", "src/high.c", "sha384-high-revision", "3", "7" };
    reply = NULL;
    reply_len = run(system_low_reader, 23u, high_doc_query, &reply);
    char* high_doc_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* high_doc_next[] = { "AIMEM", "QUERY", "V3", "NEXT", "placeholder", "8" };
    high_doc_next[4] = high_doc_cursor;
    expect_contains(system_low_reader, 6u, high_doc_next, "*0\r\n");
    const char* high_doc_end[] = { "AIMEM", "QUERY", "V3", "END", "placeholder" };
    high_doc_end[4] = high_doc_cursor;
    expect_contains(system_low_reader, 5u, high_doc_end, "+OK");
    free(high_doc_cursor); free(high_doc_version);
    const char* low_root_create[] = { "AIMEM", "KNOWLEDGE", "CREATE",
        "1", "1", "LOW_INCOMING_ROOT", "project-high", "", "", "" };
    reply = NULL;
    reply_len = run(guest, 10u, low_root_create, &reply);
    char* low_root_version = extract_array_bulk(reply, reply_len, 1u);
    free(reply);
    const char* high_incoming_create[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX",
        "1", "1", "HIGH_INCOMING_WIRE_MARKER", "project-high", "", "", "",
        "0", "high-incoming-wire-1", "0", "1", "2", "placeholder",
        "project-high", "", "", "" };
    high_incoming_create[15] = low_root_version;
    expect_contains(op, 20u, high_incoming_create, "HIGH_INCOMING_WIRE_MARKER");
    const char* incoming_walk[] = { "AIMEM", "KNOWLEDGE", "WALK-IN", "placeholder",
        "project-high", "", "", "", "1", "8" };
    incoming_walk[3] = low_root_version;
    reply = NULL;
    reply_len = run(system_low_reader, 10u, incoming_walk, &reply);
    assert(reply_len > 0u && memmem(reply, reply_len, "*1\r\n", 4u) == reply);
    assert(memmem(reply, reply_len, "*3\r\n", 4u));
    assert(memmem(reply, reply_len, "*0\r\n", 4u));
    assert(!memmem(reply, reply_len, "*6\r\n", 4u));
    assert(!memmem(reply, reply_len, "HIGH_INCOMING_WIRE_MARKER", 25u));
    free(reply);
    reply = NULL;
    reply_len = run(op, 10u, incoming_walk, &reply);
    assert(reply_len > 0u && memmem(reply, reply_len, "*2\r\n", 4u) == reply);
    assert(memmem(reply, reply_len, "HIGH_INCOMING_WIRE_MARKER", 25u));
    assert(memmem(reply, reply_len, "*6\r\n$1\r\n2\r\n", strlen("*6\r\n$1\r\n2\r\n")));
    assert(memmem(reply, reply_len, low_root_version, strlen(low_root_version)));
    free(reply);
    incoming_walk[3] = high_knowledge_v1;
    reply = NULL;
    reply_len = run(system_low_reader, 10u, incoming_walk, &reply);
    assert(reply_len == 4u && memcmp(reply, "*0\r\n", 4u) == 0);
    free(reply);
    incoming_walk[3] = low_root_version;
    incoming_walk[8] = "5";
    expect_contains(system_low_reader, 10u, incoming_walk, "ERR invalid AIMEM KNOWLEDGE WALK fields");
    free(low_root_version);
    const char* low_relation_ex[] = { "AIMEM", "KNOWLEDGE", "CREATE-EX",
        "1", "1", "low candidate", "project-high", "", "", "",
        "100000", "wire-low-high-relation", "0", "1", "1", "placeholder",
        "project-high", "", "", "" };
    low_relation_ex[15] = high_knowledge_v1;
    reply = NULL;
    reply_len = run(guest, 20u, low_relation_ex, &reply);
    assert(memmem(reply, reply_len, "NOPERM", 6u));
    assert(!memmem(reply, reply_len, "QH04_WIRE_HIGH_MARKER", 21u));
    assert(!memmem(reply, reply_len, high_knowledge_v1, strlen(high_knowledge_v1)));
    free(reply);
    free(high_knowledge_v1); free(knowledge_v1); free(knowledge_id);

    const char* event_conflict[] = { "AIMEM", "EVENT", "APPEND", "project-events",
        "checkout-a", "stream-a", "session-1", "hax", "evt-0001",
        "task_completed", "1792500000000", "conflicting event bytes" };
    expect_contains(tenant7, 12u, event_conflict, "ERR CONFLICT");
    const char* invalid_event[] = { "AIMEM", "EVENT", "APPEND", "project-events",
        "checkout-a", "stream-a", "session-1", "hax", "evt-0002",
        "execute_command", "1792500000000", "must reject unregistered kind" };
    expect_contains(tenant7, 12u, invalid_event, "ERR invalid AIMEM event fields");

    /* Ten simulated agents share one authenticated principal across ten
     * projects. 10,000 at-least-once deliveries over 100 deterministic event
     * identities per project must converge to exactly 100 records each. */
    pthread_t replay_threads[EVENT_REPLAY_THREADS];
    event_replay_worker_t workers[EVENT_REPLAY_THREADS];
    uint64_t* latencies = calloc(EVENT_REPLAY_THREADS * EVENT_REPLAY_OPS_PER_THREAD,
                                  sizeof(*latencies));
    assert(latencies);
    uint64_t replay_started = monotonic_us();
    for (size_t i = 0; i < EVENT_REPLAY_THREADS; i++) {
        workers[i] = (event_replay_worker_t) {
            .user = tenant7,
            .latency_us = latencies + i * EVENT_REPLAY_OPS_PER_THREAD,
            .project = {0},
            .ok = false
        };
        snprintf(workers[i].project, sizeof workers[i].project,
                 "load-project-%zu", i);
        assert(pthread_create(&replay_threads[i], NULL, event_replay_worker,
                              &workers[i]) == 0);
    }
    for (size_t i = 0; i < EVENT_REPLAY_THREADS; i++) {
        assert(pthread_join(replay_threads[i], NULL) == 0);
        assert(workers[i].ok);
    }
    uint64_t elapsed_us = monotonic_us() - replay_started;
    qsort(latencies, EVENT_REPLAY_THREADS * EVENT_REPLAY_OPS_PER_THREAD,
          sizeof(*latencies), compare_u64);
    fprintf(stderr, "AIMEM durable event append: p50=%llu us p95=%llu us throughput=%.1f ops/s (%u calls, %u threads)\n",
            (unsigned long long)latencies[5000u],
            (unsigned long long)latencies[9500u],
            elapsed_us ? (double)(EVENT_REPLAY_THREADS * EVENT_REPLAY_OPS_PER_THREAD) * 1000000.0 / (double)elapsed_us : 0.0,
            (unsigned)(EVENT_REPLAY_THREADS * EVENT_REPLAY_OPS_PER_THREAD),
            (unsigned)EVENT_REPLAY_THREADS);
    free(latencies);
    for (size_t i = 0; i < EVENT_REPLAY_THREADS; i++) {
        char project[32];
        snprintf(project, sizeof project, "load-project-%zu", i);
        const char* load_count[] = { "AIMEM", "COUNT-SCOPED", project,
            "load-tree", "load-stream", "load-session", "3" };
        expect_contains(tenant7, 7u, load_count, ":100\r\n");
    }

    const char* high_event[] = { "AIMEM", "EVENT", "APPEND", "project-high-events",
        "", "", "", "operator", "evt-secret", "observation",
        "1792500000001", "QH02_HIGH_EVENT_MARKER" };
    reply = NULL;
    reply_len = run(op, 12u, high_event, &reply);
    char* high_event_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* source_query_v2[] = { "AIMEM", "QUERY", "V2", "BEGIN",
        "project-events", "checkout-a", "stream-a", "session-1",
        "0", "0", "0", "0", "0", "0", "0", "bm25", "", "8",
        "placeholder" };
    source_query_v2[18] = event_doc_id;
    reply = NULL;
    reply_len = run(tenant7, 19u, source_query_v2, &reply);
    char* source_cursor = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* source_query_end[] = { "AIMEM", "QUERY", "V2", "END", "placeholder" };
    source_query_end[4] = source_cursor;
    expect_contains(tenant7, 5u, source_query_end, "+OK");
    free(source_cursor);
    source_query_v2[4] = "project-high-events";
    source_query_v2[5] = ""; source_query_v2[6] = ""; source_query_v2[7] = "";
    source_query_v2[18] = high_event_id;
    expect_contains(guest, 19u, source_query_v2, "ERR AIMEM query unavailable or invalid");
    const char* low_event_read[] = { "AIMEM", "EVENT", "READ", "placeholder",
        "project-high-events", "", "", "" };
    low_event_read[3] = high_event_id;
    expect_contains(guest, 8u, low_event_read, "$-1\r\n");
    free(high_event_id);
    free(tenant7_id);
    free(tenant8_id);

    free(public_id);
    free(secret_id);
    free(target_secret_id);
    free(scoped_id);
    free(high_scoped_id);
    free(worktree_id);
    assert(qihse_resp_server_start(server));
    uint16_t listener_port = qihse_resp_server_port(server);
    assert(listener_port != 0u);
    test_scan_pagination(store, op, system_low_reader, listener_port);
    test_hash_pagination(store, op, system_low_reader, tenant7, listener_port);
    test_set_pagination(store, op, system_low_reader, tenant7, listener_port);
    test_zset_pagination(store, op, system_low_reader, tenant7, listener_port);
    test_list_pagination(store, op, system_low_reader, tenant7, listener_port);
    const char* process_offer[] = { "AIMEM", "HANDOFF", "OFFER", "9044", "60000",
        "project-events", "checkout-a", "stream-a", "session-1", "fork race evidence", "placeholder" };
    process_offer[10] = event_doc_id;
    reply = NULL;
    reply_len = run(tenant7, 11u, process_offer, &reply);
    char* process_handoff_id = extract_bulk_id(reply, reply_len);
    free(reply);
    free(event_doc_id);
    pid_t recipient_child = fork();
    assert(recipient_child >= 0);
    if (recipient_child == 0) _exit(network_claim_child(listener_port,
        qihse_user_get_username(tenant7_reader), "Tenant7Reader123!",
        process_handoff_id, true));
    pid_t competitor_child = fork();
    assert(competitor_child >= 0);
    if (competitor_child == 0) _exit(network_claim_child(listener_port,
        qihse_user_get_username(tenant7_competitor), "Tenant7Competitor123!",
        process_handoff_id, false));
    int recipient_status = 0, competitor_status = 0;
    assert(waitpid(recipient_child, &recipient_status, 0) == recipient_child);
    assert(waitpid(competitor_child, &competitor_status, 0) == competitor_child);
    assert(WIFEXITED(recipient_status) && WEXITSTATUS(recipient_status) == 0);
    assert(WIFEXITED(competitor_status) && WEXITSTATUS(competitor_status) == 0);
    free(process_handoff_id);

    const char* query_begin[] = { "AIMEM", "QUERY", "V1", "BEGIN", "project-events",
        "checkout-a", "stream-a", "session-1", "0", "0", "0", "0", "0", "0",
        "0", "bm25", "curated", "16" };
    reply = NULL;
    reply_len = run(tenant7_reader, 18u, query_begin, &reply);
    char* cursor_id = extract_bulk_id(reply, reply_len);
    free(reply);
    const char* query_next[] = { "AIMEM", "QUERY", "V1", "NEXT", "placeholder", "1" };
    query_next[4] = cursor_id;
    expect_contains(tenant7, 6u, query_next, "cursor expired or unknown");
    query_cursor_worker_t page_a = { .user = tenant7_reader, .cursor = cursor_id };
    query_cursor_worker_t page_b = { .user = tenant7_reader, .cursor = cursor_id };
    pthread_t page_threads[2];
    assert(pthread_create(&page_threads[0], NULL, query_cursor_next_worker, &page_a) == 0);
    assert(pthread_create(&page_threads[1], NULL, query_cursor_next_worker, &page_b) == 0);
    assert(pthread_join(page_threads[0], NULL) == 0);
    assert(pthread_join(page_threads[1], NULL) == 0);
    assert(page_a.reply_len > 0u && page_a.reply[0] == '*');
    assert(page_b.reply_len > 0u && page_b.reply[0] == '*');
    bool saw_v1 = memmem(page_a.reply, page_a.reply_len, "curated lineage v1", 18u) ||
                  memmem(page_b.reply, page_b.reply_len, "curated lineage v1", 18u);
    bool saw_v2 = memmem(page_a.reply, page_a.reply_len, "curated lineage v2", 18u) ||
                  memmem(page_b.reply, page_b.reply_len, "curated lineage v2", 18u);
    assert(saw_v1 && saw_v2);
    free(page_a.reply); free(page_b.reply);
    const char* query_end[] = { "AIMEM", "QUERY", "V1", "END", "placeholder" };
    query_end[4] = cursor_id;
    expect_contains(tenant7_reader, 5u, query_end, "+OK");
    expect_contains(tenant7_reader, 6u, query_next, "cursor expired or unknown");
    free(cursor_id);

    /* A network cursor belongs to the connection and is released when that
     * client disconnects, even if its authenticated principal stays active. */
    int cursor_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(cursor_fd >= 0);
    struct sockaddr_in cursor_addr;
    memset(&cursor_addr, 0, sizeof cursor_addr);
    cursor_addr.sin_family = AF_INET;
    cursor_addr.sin_port = htons(listener_port);
    cursor_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(cursor_fd, (struct sockaddr*)&cursor_addr, sizeof cursor_addr) == 0);
    assert(fd_send_args(cursor_fd, 2u, version));
    char auth_line[64];
    assert(fd_read_line(cursor_fd, auth_line, sizeof auth_line));
    assert(strstr(auth_line, "NOAUTH") != NULL);
    assert(fd_send3(cursor_fd, "AUTH", qihse_user_get_username(tenant7_reader),
                    "Tenant7Reader123!"));
    assert(fd_read_line(cursor_fd, auth_line, sizeof auth_line));
    assert(strcmp(auth_line, "+OK\r\n") == 0);
    assert(fd_send_args(cursor_fd, 18u, query_begin));
    char* disconnected_cursor = fd_read_bulk_id(cursor_fd);
    assert(disconnected_cursor);
    close(cursor_fd);
    const char* disconnected_next[] = { "AIMEM", "QUERY", "V1", "NEXT",
                                        disconnected_cursor, "1" };
    bool cleaned = false;
    for (size_t attempt = 0; attempt < 100u; attempt++) {
        uint8_t* next_reply = NULL;
        size_t next_len = run(tenant7_reader, 6u, disconnected_next, &next_reply);
        cleaned = next_len > 0u &&
                  memmem(next_reply, next_len, "cursor expired or unknown", 25u) != NULL;
        free(next_reply);
        if (cleaned) break;
        usleep(10000u);
    }
    assert(cleaned);
    free(disconnected_cursor);
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    aimem_fixture_cleanup(data_root);
    puts("PASS authenticated AIMEM RESP protocol and principal enforcement");
    return 0;
}

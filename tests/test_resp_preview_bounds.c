/* Authenticated RESP key previews must refuse oversized replies before framing. */
#include "qihse_auth.h"
#include "qihse_audit.h"
#include "qihse_kv_store.h"
#include "qihse_resp_wire.h"
#include <assert.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static qihse_resp_server_t *server;

static int remove_fixture(const char *path, const struct stat *info, int type,
                          struct FTW *ftw) {
    (void)info;
    (void)type;
    (void)ftw;
    return remove(path);
}

static void expect(qihse_user_t *user, size_t argc, const char *const *words,
                   const char *prefix, const char *absent) {
    qihse_resp_arg_t args[5];
    assert(argc <= 5);
    for (size_t i = 0; i < argc; i++) {
        args[i].data = (const uint8_t *)words[i];
        args[i].len = strlen(words[i]);
    }
    uint8_t *reply = NULL;
    size_t len = 0;
    assert(qihse_resp_server_execute(server, user, argc, args, &reply, &len));
    assert(reply && len >= strlen(prefix));
    if (memcmp(reply, prefix, strlen(prefix)) != 0)
        fprintf(stderr, "%s expected %s; got %.*s\n", words[0], prefix,
                (int)(len < 96 ? len : 96), (const char *)reply);
    assert(memcmp(reply, prefix, strlen(prefix)) == 0);
    if (absent) {
        size_t needle = strlen(absent);
        for (size_t i = 0; i + needle <= len; i++)
            assert(memcmp(reply + i, absent, needle) != 0);
    }
    free(reply);
}

#ifdef QIHSE_AIMEM_DURABILITY_TEST
static bool count_record(const char *key, const char *value, void *count) {
    (void)key;
    (void)value;
    ++*(size_t *)count;
    return true;
}

static void test_stale_sst_index(qihse_user_t *op, qihse_user_t *low) {
    char dir[] = "build/resp-preview-stale-XXXXXX";
    assert(mkdtemp(dir));
    assert(setenv("QIHSE_DATA_DIR", dir, 1) == 0);
    qihse_audit_init();
    qihse_kv_store_t *store = qihse_kv_store_create();
    assert(store);
    const char *key = "__list__:stale";
    assert(qihse_kv_set_user(store, key, "public-old", 0, 0, op));
    char *trigger = malloc(600001u);
    assert(trigger);
    memset(trigger, 'x', 600000u);
    trigger[600000u] = '\0';
    assert(qihse_kv_set_user(store, "flush-old", trigger, 0, 0, op));
    char *old = qihse_kv_get_user(store, key, low);
    assert(old && strcmp(old, "public-old") == 0);
    free(old);
    assert(qihse_kv_set_user(store, key, "CLASSIFIED-NEW", 4, 4, op));
    assert(setenv("QIHSE_AIMEM_FAIL_AT", "sst-index-update", 1) == 0);
    assert(qihse_kv_set_user(store, "flush-new", trigger, 0, 0, op));
    assert(unsetenv("QIHSE_AIMEM_FAIL_AT") == 0);
    free(trigger);
    char *value = (char *)0x1;
    assert(qihse_kv_get_bounded_user(store, key, low, 1024u, &value) ==
           QIHSE_KV_BOUNDED_ERROR && !value);
    assert(qihse_kv_get_bounded_user(store, key, op, 1024u, &value) ==
           QIHSE_KV_BOUNDED_ERROR && !value);
    assert(qihse_kv_get_user(store, key, low) == NULL);
    assert(!qihse_kv_set_user(store, key, "overwrite", 0, 0, low));
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.auth_required = false;
    cfg.port = 0;
    cfg.store = store;
    cfg.enable_uwp_bridge = true;
    server = qihse_resp_server_create(&cfg);
    assert(server);
    const char *range[] = {"LRANGE", "stale", "0", "-1"};
    expect(low, 4, range, "-ERR read failed\r\n", "public-old");
    const char *get[] = {"GET", "__list__:stale"};
    expect(low, 2, get, "-TRYAGAIN key-value store read is temporarily unavailable", "public-old");
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    qihse_audit_shutdown();
    assert(nftw(dir, remove_fixture, 16, FTW_DEPTH | FTW_PHYS) == 0);
}
#endif

static void test_sst_read_error(qihse_user_t *op) {
    char dir[] = "build/resp-preview-io-XXXXXX";
    assert(mkdtemp(dir));
    assert(setenv("QIHSE_DATA_DIR", dir, 1) == 0);
    qihse_audit_init();
    qihse_kv_store_t *store = qihse_kv_store_create();
    assert(store);
    assert(qihse_kv_set_user(store, "__list__:io", "readable", 0, 0, op));
    char *flush_value = malloc(600001u);
    assert(flush_value);
    memset(flush_value, 'v', 600000u);
    flush_value[600000u] = '\0';
    assert(qihse_kv_set_user(store, "flush-trigger", flush_value, 0, 0, op));
    free(flush_value);
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.auth_required = false;
    cfg.port = 0;
    cfg.store = store;
    cfg.enable_uwp_bridge = true;
    server = qihse_resp_server_create(&cfg);
    assert(server);
    const char *range[] = {"LRANGE", "io", "0", "-1"};
    expect(op, 4, range, "*1\r\n$8\r\nreadable\r\n", NULL);
    char path[256];
    assert(snprintf(path, sizeof path, "%s/sstable_0.db", dir) < (int)sizeof path);
    FILE *sst = fopen(path, "wb");
    assert(sst && fclose(sst) == 0);
    char *value = (char *)0x1;
    assert(qihse_kv_get_bounded_user(store, "__list__:io", op, 1024u * 1024u,
                                     &value) == QIHSE_KV_BOUNDED_ERROR && !value);
    expect(op, 4, range, "-ERR read failed\r\n", "readable");
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    qihse_audit_shutdown();
    assert(nftw(dir, remove_fixture, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void) {
    char dir[] = "build/resp-preview-XXXXXX";
    assert(mkdtemp(dir));
    assert(setenv("QIHSE_DATA_DIR", dir, 1) == 0);
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("OperatorPass123!"));
    qihse_user_t *op = qihse_auth_get_user(0);
    assert(op);
    qihse_user_t *low = qihse_auth_create_user(op, 7810, QIHSE_ROLE_ANALYST,
                                               2, 0, "AnalystPass123!", false);
    assert(low);
    qihse_kv_store_t *store = qihse_kv_store_create();
    assert(store);
    const char *families[] = {"__h__:h:", "__s__:s:", "__z__:z:"};
    for (size_t i = 0; i < 3; i++) {
        char key[96];
        snprintf(key, sizeof key, "%spublic", families[i]);
        assert(qihse_kv_set_user(store, key, i == 2 ? "1" : "visible", 0, 0, op));
        snprintf(key, sizeof key, "%sclassified", families[i]);
        assert(qihse_kv_set_user(store, key, "CLASSIFIED-SENTINEL", 4, 0, op));
        snprintf(key, sizeof key, "%ssci-only", families[i]);
        assert(qihse_kv_set_user(store, key, "SCI-SENTINEL", 2, 4, op));
    }
    assert(qihse_kv_set_user(store, "__h__:guarded-only:secret", "CLASSIFIED-SENTINEL", 4, 0, op));
    assert(qihse_kv_set_user(store, "__list__:sst-small", "first\x01last", 0, 0, op));
    assert(qihse_kv_set_user(store, "__list__:sst-classified", "CLASSIFIED-SENTINEL", 4, 0, op));
    assert(qihse_kv_set_user(store, "__list__:sst-sci", "SCI-SENTINEL", 2, 4, op));
    qihse_kv_record_meta_t meta;
    assert(!qihse_kv_meta_user(store, "__h__:h:classified", low, &meta));
    assert(!qihse_kv_meta_user(store, "__h__:h:sci-only", low, &meta));
    assert(!qihse_kv_get_user(store, "__h__:h:classified", low));
    assert(qihse_kv_meta_user(store, "__h__:h:classified", op, &meta));
    assert(!qihse_kv_meta_user(store, "__h__:h:classified", NULL, &meta));
    assert(!qihse_kv_get_user(store, "__h__:h:classified", NULL));
    char *anonymous = qihse_kv_get_user(store, "__h__:h:public", NULL);
    assert(anonymous && strcmp(anonymous, "visible") == 0);
    free(anonymous);
    char *flush_value = malloc(600001u);
    assert(flush_value);
    memset(flush_value, 'v', 600000u);
    flush_value[600000u] = '\0';
    assert(qihse_kv_set_user(store, "flush-trigger", flush_value, 0, 0, op));
    free(flush_value);
    char sst_path[256];
    assert(snprintf(sst_path, sizeof sst_path, "%s/sstable_0.db", dir) < (int)sizeof sst_path);
    FILE *sst = fopen(sst_path, "rb");
    assert(sst);
    fclose(sst);
    assert(!qihse_kv_meta_user(store, "__h__:h:classified", low, &meta));
    assert(!qihse_kv_meta_user(store, "__h__:h:sci-only", low, &meta));
    assert(!qihse_kv_get_user(store, "__h__:h:classified", low));
    assert(qihse_kv_meta_user(store, "__h__:h:classified", op, &meta));
    assert(!qihse_kv_meta_user(store, "__h__:h:classified", NULL, &meta));
    assert(!qihse_kv_get_user(store, "__h__:h:classified", NULL));
    anonymous = qihse_kv_get_user(store, "__h__:h:public", NULL);
    assert(anonymous && strcmp(anonymous, "visible") == 0);
    free(anonymous);
    char *authorized = qihse_kv_get_user(store, "__h__:h:classified", op);
    assert(authorized && strcmp(authorized, "CLASSIFIED-SENTINEL") == 0);
    free(authorized);
    char *bounded = (char *)0x1;
    assert(qihse_kv_get_bounded_user(store, "__h__:h:classified", low, 1,
                                     &bounded) == QIHSE_KV_BOUNDED_MISS && !bounded);
    assert(qihse_kv_get_bounded_user(store, "__h__:h:sci-only", low, 1,
                                     &bounded) == QIHSE_KV_BOUNDED_MISS && !bounded);
    assert(qihse_kv_get_bounded_user(store, "__h__:h:public", NULL, 1,
                                     &bounded) == QIHSE_KV_BOUNDED_OVERSIZE && !bounded);
    assert(qihse_kv_get_bounded_user(store, "__h__:h:public", NULL, 7,
                                     &bounded) == QIHSE_KV_BOUNDED_OK);
    assert(bounded && strcmp(bounded, "visible") == 0);
    free(bounded);
    char *large_list = malloc(1024u * 1024u + 2u);
    assert(large_list);
    memset(large_list, 'x', 1024u * 1024u + 1u);
    large_list[1024u * 1024u + 1u] = '\0';
    assert(qihse_kv_set_user(store, "__list__:oversized", large_list, 0, 0, op));
    assert(qihse_kv_set_user(store, "__list__:secret-oversized", large_list, 4, 0, op));
    free(large_list);
    assert(qihse_kv_get_bounded_user(store, "__list__:oversized", op,
                                     1024u * 1024u, &bounded) == QIHSE_KV_BOUNDED_OVERSIZE && !bounded);
    assert(qihse_kv_get_bounded_user(store, "__list__:secret-oversized", low,
                                     1024u * 1024u, &bounded) == QIHSE_KV_BOUNDED_MISS && !bounded);
    assert(qihse_kv_get_bounded_user(store, "__list__:secret-oversized", op,
                                     1024u * 1024u, &bounded) == QIHSE_KV_BOUNDED_OVERSIZE && !bounded);
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.auth_required = false;
    cfg.port = 0;
    cfg.store = store;
    cfg.enable_uwp_bridge = true;
    server = qihse_resp_server_create(&cfg);
    assert(server);
    const char *sst_small_range[] = {"LRANGE", "sst-small", "0", "0"};
    const char *sst_classified_range[] = {"LRANGE", "sst-classified", "0", "0"};
    const char *sst_sci_range[] = {"LRANGE", "sst-sci", "0", "0"};
    expect(low, 4, sst_small_range, "*1\r\n$5\r\nfirst\r\n", "last");
    expect(low, 4, sst_classified_range, "*0\r\n", "CLASSIFIED-SENTINEL");
    expect(low, 4, sst_sci_range, "*0\r\n", "SCI-SENTINEL");
    expect(op, 4, sst_classified_range, "*1\r\n$19\r\nCLASSIFIED-SENTINEL\r\n", NULL);
    const char *oversized_range[] = {"LRANGE", "oversized", "0", "0"};
    const char *secret_range[] = {"LRANGE", "secret-oversized", "0", "0"};
    expect(op, 4, oversized_range, "-ERR preview too large", NULL);
    expect(low, 4, secret_range, "*0\r\n", "xxxx");
    expect(op, 4, secret_range, "-ERR preview too large", NULL);
    assert(qihse_kv_set_user(store, "__list__:small-range", "first\x01last", 0, 0, op));
    const char *small_range[] = {"LRANGE", "small-range", "0", "0"};
    expect(low, 4, small_range, "*1\r\n$5\r\nfirst\r\n", "last");
    const char *h[] = {"HGETALL", "h"};
    const char *s[] = {"SMEMBERS", "s"};
    const char *z[] = {"ZRANGE", "z", "0", "49", "WITHSCORES"};
#ifdef QIHSE_AIMEM_DURABILITY_TEST
    /* Denied SST payloads stay unread in both collection and full-store
     * enumeration; an authorized SST read must hit the injected failure. */
    const char *guarded[] = {"HGETALL", "guarded-only"};
    expect(low, 2, guarded, "*0\r\n", "CLASSIFIED-SENTINEL");
    expect(op, 2, guarded, "*2\r\n", NULL);
    assert(setenv("QIHSE_AIMEM_FAIL_AT", "directeye-search-payload", 1) == 0);
    size_t visited = 0;
    assert(!qihse_kv_foreach_user(store, op, count_record, &visited));
    assert(unsetenv("QIHSE_AIMEM_FAIL_AT") == 0);
    expect(low, 2, h, "*2\r\n", "SENTINEL");
#else
    expect(low, 2, h, "*2\r\n", "SENTINEL");
#endif
    const char *denied_hset[] = {"HSET", "h", "classified", "overwrite"};
    const char *denied_hmset[] = {"HMSET", "h", "sci-only", "overwrite"};
    const char *protected_hget[] = {"HGET", "h", "classified"};
    const char *sci_hget[] = {"HGET", "h", "sci-only"};
    expect(low, 4, denied_hset, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, denied_hmset, "-ERR write denied or failed", "SENTINEL");
    const char *denied_hsetnx[] = {"HSETNX", "h", "classified", "overwrite"};
    const char *denied_hincr[] = {"HINCRBY", "h", "classified", "1"};
    const char *denied_sadd[] = {"SADD", "s", "classified"};
    const char *denied_zadd[] = {"ZADD", "z", "2", "classified"};
    const char *bad_zadd[] = {"ZADD", "z", "not-a-score", "new"};
    expect(low, 4, denied_hsetnx, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, denied_hincr, "-ERR write denied or failed", "SENTINEL");
    expect(low, 3, denied_sadd, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, denied_zadd, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, bad_zadd, "-ERR value is not a valid float", NULL);
    const char *max_counter[] = {"HSET", "h", "counter", "9223372036854775807"};
    const char *overflow[] = {"HINCRBY", "h", "counter", "1"};
    const char *counter[] = {"HGET", "h", "counter"};
    expect(low, 4, max_counter, ":1\r\n", NULL);
    expect(low, 4, overflow, "-ERR increment or decrement would overflow", NULL);
    expect(low, 3, counter, "$19\r\n9223372036854775807\r\n", NULL);
    expect(op, 3, protected_hget, "$19\r\nCLASSIFIED-SENTINEL\r\n", NULL);
    expect(op, 3, sci_hget, "$12\r\nSCI-SENTINEL\r\n", NULL);
    char *set_protected = qihse_kv_get_user(store, "__s__:s:classified", op);
    char *zset_protected = qihse_kv_get_user(store, "__z__:z:classified", op);
    assert(set_protected && strcmp(set_protected, "CLASSIFIED-SENTINEL") == 0);
    assert(zset_protected && strcmp(zset_protected, "CLASSIFIED-SENTINEL") == 0);
    free(set_protected); free(zset_protected);
    expect(low, 2, s, "*1\r\n", "SENTINEL");
    expect(low, 5, z, "*2\r\n", "SENTINEL");
    assert(qihse_kv_set_user(store, "__list__:classified-list", "CLASSIFIED-SENTINEL", 4, 0, op));
    assert(qihse_kv_set_user(store, "__list__:sci-list", "SCI-SENTINEL", 2, 4, op));
    const char *lc[] = {"LRANGE", "classified-list", "0", "49"};
    const char *ls[] = {"LRANGE", "sci-list", "0", "49"};
    expect(low, 4, lc, "*0\r\n", "SENTINEL");
    expect(low, 4, ls, "*0\r\n", "SENTINEL");
    const char *denied_lpush[] = {"LPUSH", "classified-list", "overwrite"};
    const char *denied_rpush[] = {"RPUSH", "sci-list", "overwrite"};
    expect(low, 3, denied_lpush, "-ERR write denied or failed", "SENTINEL");
    expect(low, 3, denied_rpush, "-ERR write denied or failed", "SENTINEL");
    const char *hidden_pop[] = {"LPOP", "classified-list"};
    const char *hidden_trim[] = {"LTRIM", "sci-list", "1", "0"};
    expect(low, 2, hidden_pop, "$-1\r\n", "SENTINEL");
    expect(low, 4, hidden_trim, "+OK\r\n", "SENTINEL");
    char *list_protected = qihse_kv_get_user(store, "__list__:classified-list", op);
    char *list_sci = qihse_kv_get_user(store, "__list__:sci-list", op);
    assert(list_protected && strcmp(list_protected, "CLASSIFIED-SENTINEL") == 0);
    assert(list_sci && strcmp(list_sci, "SCI-SENTINEL") == 0);
    free(list_protected); free(list_sci);
    /* Visible source, protected destination: failed moves must not remove source. */
    assert(qihse_kv_set_user(store, "__list__:move-source", "first\x01last", 0, 0, op));
    const char *move_class[] = {"RPOPLPUSH", "move-source", "classified-list"};
    const char *move_sci[] = {"RPOPLPUSH", "move-source", "sci-list"};
    expect(low, 3, move_class, "-ERR write denied or failed", "SENTINEL");
    expect(low, 3, move_sci, "-ERR write denied or failed", "SENTINEL");
    const char *blocking_class[] = {"BRPOPLPUSH", "move-source", "classified-list", "0.01"};
    const char *blocking_sci[] = {"BRPOPLPUSH", "move-source", "sci-list", "0.01"};
    expect(low, 4, blocking_class, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, blocking_sci, "-ERR write denied or failed", "SENTINEL");
    char *source = qihse_kv_get_user(store, "__list__:move-source", op);
    assert(source && strcmp(source, "first\x01last") == 0);
    free(source);
    const char *blocking_ok[] = {"BRPOPLPUSH", "move-source", "bmove-target", "0.01"};
    expect(low, 4, blocking_ok, "$4\r\nlast\r\n", NULL);
    source = qihse_kv_get_user(store, "__list__:move-source", op);
    char *target = qihse_kv_get_user(store, "__list__:bmove-target", op);
    assert(source && strcmp(source, "first") == 0);
    assert(target && strcmp(target, "last") == 0);
    free(source); free(target);
    const char *blocking_same[] = {"BRPOPLPUSH", "move-source", "move-source", "0.01"};
    expect(low, 4, blocking_same, "$5\r\nfirst\r\n", NULL);
    const char *pop[] = {"LPOP", "move-source"};
    const char *trim[] = {"LTRIM", "move-source", "0", "0"};
    expect(low, 2, pop, "$5\r\nfirst\r\n", NULL);
    assert(qihse_kv_set_user(store, "__list__:move-source", "first\x01last", 0, 0, op));
    expect(low, 4, trim, "+OK\r\n", NULL);
    expect(low, 2, pop, "$5\r\nfirst\r\n", NULL);
    const char *empty_move[] = {"LRANGE", "move-source", "0", "2"};
    expect(low, 4, empty_move, "*0\r\n", NULL);
    assert(qihse_kv_set_user(store, "__s__:source:member", "1", 0, 0, op));
    assert(qihse_kv_set_user(store, "__s__:classified-dst:member", "CLASSIFIED-SENTINEL", 4, 0, op));
    assert(qihse_kv_set_user(store, "__s__:sci-dst:member", "SCI-SENTINEL", 2, 4, op));
    const char *smove_class[] = {"SMOVE", "source", "classified-dst", "member"};
    const char *smove_sci[] = {"SMOVE", "source", "sci-dst", "member"};
    expect(low, 4, smove_class, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, smove_sci, "-ERR write denied or failed", "SENTINEL");
    assert(qihse_kv_exists_user(store, "__s__:source:member", op));
    char *protected_dst = qihse_kv_get_user(store, "__s__:classified-dst:member", op);
    char *sci_dst = qihse_kv_get_user(store, "__s__:sci-dst:member", op);
    assert(protected_dst && strcmp(protected_dst, "CLASSIFIED-SENTINEL") == 0);
    assert(sci_dst && strcmp(sci_dst, "SCI-SENTINEL") == 0);
    free(protected_dst); free(sci_dst);
    const char *smove_ok[] = {"SMOVE", "source", "public-dst", "member"};
    expect(low, 4, smove_ok, ":1\r\n", NULL);
    assert(!qihse_kv_exists_user(store, "__s__:source:member", op));
    assert(qihse_kv_exists_user(store, "__s__:public-dst:member", op));
    const char *zincr_class[] = {"ZINCRBY", "z", "1", "classified"};
    const char *zincr_sci[] = {"ZINCRBY", "z", "1", "sci-only"};
    const char *zincr_ok[] = {"ZINCRBY", "z", "1", "public"};
    expect(low, 4, zincr_class, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, zincr_sci, "-ERR write denied or failed", "SENTINEL");
    expect(low, 4, zincr_ok, "$1\r\n2\r\n", NULL);
    char *score_class = qihse_kv_get_user(store, "__z__:z:classified", op);
    char *score_sci = qihse_kv_get_user(store, "__z__:z:sci-only", op);
    assert(score_class && strcmp(score_class, "CLASSIFIED-SENTINEL") == 0);
    assert(score_sci && strcmp(score_sci, "SCI-SENTINEL") == 0);
    free(score_class); free(score_sci);
    assert(qihse_kv_set_user(store, "__list__:move-source", "last", 0, 0, op));
    const char *move_ok[] = {"RPOPLPUSH", "move-source", "move-target"};
    expect(low, 3, move_ok, "$4\r\nlast\r\n", NULL);
    char *moved = qihse_kv_get_user(store, "__list__:move-target", op);
    assert(moved && strcmp(moved, "last") == 0);
    free(moved);
    const char *rotate[] = {"RPOPLPUSH", "sci-list", "sci-list"};
    expect(low, 3, rotate, "$-1\r\n", "SENTINEL");
    const char *trim_missing[] = {"LTRIM", "absent-list", "0", "0"};
    expect(low, 4, trim_missing, "+OK\r\n", NULL);
    assert(qihse_kv_set_user(store, "__list__:multi-source", "a\x01" "b\x01" "c", 0, 0, op));
    const char *pop_multi[] = {"RPOP", "multi-source", "2"};
    expect(low, 3, pop_multi, "*2\r\n$1\r\nc\r\n$1\r\nb\r\n", NULL);
    char *remaining = qihse_kv_get_user(store, "__list__:multi-source", op);
    assert(remaining && strcmp(remaining, "a") == 0);
    free(remaining);

    /* Each authorized collection exceeds the native preview ceiling. */
    for (unsigned i = 0; i < 1025; i++) {
        char key[96];
        for (size_t j = 0; j < 3; j++) {
            snprintf(key, sizeof key, "%sitem%04u", families[j], i);
            assert(qihse_kv_set_user(store, key, j == 2 ? "2" : "v", 0, 0, op));
        }
    }
    expect(op, 2, h, "-ERR preview too large", NULL);
    expect(op, 2, s, "-ERR preview too large", NULL);
    expect(op, 5, z, "-ERR preview too large", NULL);
    char *large = malloc(1024 * 1024 + 2);
    assert(large);
    memset(large, 'v', 1024 * 1024 + 1);
    large[1024 * 1024 + 1] = '\0';
    assert(qihse_kv_set_user(store, "__h__:big:field", large, 0, 0, op));
    free(large);
    const char *big[] = {"HGETALL", "big"};
    expect(op, 2, big, "-ERR preview too large", NULL);
    const char *l[] = {"LRANGE", "list", "0", "-1"};
    char list[4096];
    for (size_t i = 0; i < 1500; i++) {
        list[2 * i] = 'x';
        list[2 * i + 1] = '\x01';
    }
    list[2999] = '\0';
    assert(qihse_kv_set_user(store, "__list__:list", list, 0, 0, op));
    expect(op, 4, l, "-ERR preview too large", NULL);
    assert(qihse_kv_set_user(store, "__list__:small", "a\x01\x01" "c\x01" "d", 0, 0, op));
    const char *middle[] = {"LRANGE", "small", "1", "-2"};
    const char *last[] = {"LRANGE", "small", "-1", "-1"};
    const char *empty[] = {"LRANGE", "small", "2", "1"};
    expect(op, 4, middle, "*2\r\n$0\r\n\r\n$1\r\nc\r\n", NULL);
    expect(op, 4, last, "*1\r\n$1\r\nd\r\n", NULL);
    expect(op, 4, empty, "*0\r\n", NULL);
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    qihse_audit_shutdown();
    test_sst_read_error(op);
#ifdef QIHSE_AIMEM_DURABILITY_TEST
    test_stale_sst_index(op, low);
#endif
    assert(nftw(dir, remove_fixture, 16, FTW_DEPTH | FTW_PHYS) == 0);
    puts("PASS authorized collection ceilings and classified/SCI preview denial");
    return 0;
}

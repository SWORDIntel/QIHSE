#include "qihse_wal_checkpoint_journal.h"
#include "qihse_resp_wire.h"
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <sys/file.h>
#include <pthread.h>
#include <poll.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void number(uint8_t *p, uint64_t n) {
    for (int i = 7; i >= 0; --i) { p[i] = (uint8_t)n; n >>= 8; }
}
static void digest(const char *domain, const uint8_t *p, size_t n, uint8_t out[48]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); unsigned int len = 0;
    assert(ctx && EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) == 1);
    if (domain) assert(EVP_DigestUpdate(ctx, domain, strlen(domain)+1) == 1);
    if (n) assert(EVP_DigestUpdate(ctx, p, n) == 1);
    assert(EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 48);
    EVP_MD_CTX_free(ctx);
}
static void hex(const char *text, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned x; assert(sscanf(text + 2*i, "%2x", &x) == 1);
        assert(p[i] == x);
    }
}
static uint8_t genesis[544], advance[544], entries[2*81];
static size_t gn, an, id_len;
static void vectors(void) {
    const char *scope = "tenant-a", *machine = "machine-a";
    uint8_t id[274], root[48], sha[48], chain[48], bytes[48+274+81];
    size_t i = 0;
    id[i++] = 8; memcpy(id+i, scope, 8); i += 8;
    id[i++] = 9; memcpy(id+i, machine, 9); i += 9;
    memset(id+i, 7, 16); i += 16; id_len = i;
    digest("shrink/wal/genesis/v1", id, i, root);
    hex("4881c64feb80833e34a51a97c4bfda259ae26f860b0a7b837ed622c14aee757b46e505fd87cfefa124b6d94612d23bd5", root, 48);
    i = 0;
    memcpy(genesis+i, "SHRCP01\0\1\2\1", 11); i += 11;
    memcpy(genesis+i, id, id_len); i += id_len;
    memset(genesis+i, 0, 8+48+1); i += 8+48+1;
    memcpy(genesis+i, root, 48); i += 48;
    memset(genesis+i, 0, 8); i += 8;
    memcpy(genesis+i, root, 48); i += 48;
    memset(genesis+i, 0, 1+48+16); i += 1+48+16;
    number(genesis+i, 1); i += 8;
    genesis[i++] = 0; gn = i;
    digest("shrink/wal/head/v1", genesis, gn, sha);
    hex("a1ad886ec04157fc8d1b31ea5a1b7053a6ca79ce0e8b9d96363539256d55f8c07d576d8c94b3d1f0ba21295d8e15aea6", sha, 48);
    memset(entries, 0, sizeof(entries));
    entries[8] = 1; number(entries+25, 8);
    digest(NULL, (const uint8_t *)"SHRWAL02", 8, entries+33);
    entries[81+8] = 2; number(entries+81+17, 8); number(entries+81+25, 80);
    uint8_t frame[72] = {0}; frame[3] = 68; frame[19] = 8;
    digest(NULL, frame, sizeof(frame), entries+81+33);
    memcpy(bytes, root, 48); memcpy(bytes+48, id, id_len);
    memcpy(bytes+48+id_len, entries, 81);
    digest("shrink/wal/entry/v1", bytes, 48+id_len+81, chain);
    hex("d960712283fba3af0f3042d8663c3b3ed927f321835091ba15e4639501ced8ccd1f7da85c313ea287bc0ff9a36bbfbb3", chain, 48);
    memcpy(bytes, chain, 48); memcpy(bytes+48+id_len, entries+81, 81);
    digest("shrink/wal/entry/v1", bytes, 48+id_len+81, chain);
    hex("ad2ac16134f7755f029e9a6cb0b09b5cd3845d8673c30af2fa964afc4875e4af825ad6c4962d719c4117c4961f7080d5", chain, 48);
    memcpy(advance, genesis, gn); i = 11+id_len;
    number(advance+i, 1); i += 8;
    memcpy(advance+i, sha, 48); i += 48;
    advance[i++] = 1; number(advance+i, 0); number(advance+i+8, 0); number(advance+i+16, 80); i += 24;
    memcpy(advance+i, chain, 48); i += 48;
    memset(advance+i, 0, 8); i += 8;
    memcpy(advance+i, root, 48); i += 48;
    advance[i++] = 1; memset(advance+i, 0, 48); i += 48;
    memset(advance+i, 7, 16); i += 16;
    number(advance+i, 1); i += 8;
    advance[i++] = 0; an = i;
}
static void other_vectors(uint8_t other_genesis[544], uint8_t other_advance[544], uint8_t last_id_byte) {
    uint8_t root[48], sha[48], chain[48], bytes[48+274+81];
    memcpy(other_genesis, genesis, gn);
    other_genesis[11+id_len-1] = last_id_byte;
    digest("shrink/wal/genesis/v1", other_genesis+11, id_len, root);
    size_t prefix = 11+id_len+8+48+1;
    memcpy(other_genesis+prefix, root, 48);
    memcpy(other_genesis+prefix+48+8, root, 48);
    digest("shrink/wal/head/v1", other_genesis, gn, sha);
    memcpy(bytes, root, 48); memcpy(bytes+48, other_genesis+11, id_len);
    memcpy(bytes+48+id_len, entries, 81);
    digest("shrink/wal/entry/v1", bytes, 48+id_len+81, chain);
    memcpy(bytes, chain, 48); memcpy(bytes+48+id_len, entries+81, 81);
    digest("shrink/wal/entry/v1", bytes, 48+id_len+81, chain);
    memcpy(other_advance, advance, an);
    memcpy(other_advance+11, other_genesis+11, id_len);
    memcpy(other_advance+11+id_len+8, sha, 48);
    prefix += 24;
    memcpy(other_advance+prefix, chain, 48);
    memcpy(other_advance+prefix+48+8, root, 48);
}

static void bytes_hex(const uint8_t *bytes, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2*i] = digits[bytes[i] >> 4];
        out[2*i+1] = digits[bytes[i] & 15];
    }
    out[2*n] = 0;
}

static void resp_expect(qihse_resp_server_t *server, qihse_user_t *user,
                        size_t argc, const char *const *parts,
                        const uint8_t *last, size_t last_len, const char *expected) {
    qihse_resp_arg_t args[9] = {{0}};
    assert(argc <= 9);
    for (size_t i = 0; i < argc; i++) {
        args[i].data = (const uint8_t *)parts[i];
        args[i].len = strlen(parts[i]);
    }
    if (last) { args[argc-1].data = last; args[argc-1].len = last_len; }
    uint8_t *reply = NULL; size_t len = 0;
    assert(qihse_resp_server_execute(server, user, argc, args, &reply, &len));
    assert(reply && len < 3000);
    char text[3000]; memcpy(text, reply, len); text[len] = 0;
    if (!strstr(text, expected)) fprintf(stderr, "WALCKPT: expected %s got %s\n", expected, text);
    assert(strstr(text, expected));
    free(reply);
}

static void *plain_session(void *arg) {
    struct { qihse_resp_server_t *server; int fd; } *client = arg;
    (void)qihse_resp_server_handle_client_fd(client->server, client->fd);
    return NULL;
}

static void plain_command(int fd, const char *const *parts, size_t argc, const char *expected) {
    char header[64], reply[512];
    int n = snprintf(header, sizeof(header), "*%zu\r\n", argc);
    assert(n > 0 && write(fd, header, (size_t)n) == n);
    for (size_t i = 0; i < argc; i++) {
        size_t len = strlen(parts[i]);
        n = snprintf(header, sizeof(header), "$%zu\r\n", len);
        assert(n > 0 && write(fd, header, (size_t)n) == n);
        assert(write(fd, parts[i], len) == (ssize_t)len);
        assert(write(fd, "\r\n", 2) == 2);
    }
    size_t used = 0;
    reply[0] = 0;
    for (int i = 0; i < 8 && used < sizeof(reply) - 1u; i++) {
        struct pollfd pfd = {fd, POLLIN, 0};
        if (poll(&pfd, 1, 3000) != 1) break;
        ssize_t got = read(fd, reply + used, sizeof(reply) - 1u - used);
        if (got <= 0) break;
        used += (size_t)got; reply[used] = 0;
        if (strstr(reply, expected)) break;
    }
    if (!strstr(reply, expected)) fprintf(stderr, "WALCKPT TCP: expected %s got %s\n", expected, reply);
    assert(strstr(reply, expected));
    if (!strcmp(expected, "NOAUTH") || !strcmp(expected, "NOPERM"))
        assert(!strstr(reply, "5348524350303100"));
}

static void resp_integration(qihse_user_t *op, qihse_user_t *low) {
    char path[] = "build/wal_resp_XXXXXX";
    assert(mkdtemp(path));
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.enable_uwp_bridge = true;
    cfg.port = 0;
    const char *head[] = {"WALCKPT", "HEAD", "tenant-a", "machine-a", "07070707070707070707070707070707"};
    qihse_resp_server_t *server = qihse_resp_server_create(&cfg);
    assert(server);
    resp_expect(server, op, 5, head, NULL, 0, "WALCKPT_UNAVAILABLE");
    qihse_resp_server_destroy(server);
    cfg.wal_checkpoint_root = path;
    cfg.wal_checkpoint_scope = "tenant-a";
    assert(!qihse_resp_server_create(&cfg)); /* retired pinning fields fail closed */
    cfg.wal_checkpoint_scope = NULL;
    cfg.auth_required = false;
    assert(!qihse_resp_server_create(&cfg));
    cfg.auth_required = true;
    cfg.bind_address = "0.0.0.0";
    assert(!qihse_resp_server_create(&cfg));
    cfg.bind_address = "127.0.0.1";
    server = qihse_resp_server_create(&cfg); assert(server);
    resp_expect(server, low, 5, head, NULL, 0, "NOPERM");
    qihse_resp_arg_t null_args[5];
    for (size_t i = 0; i < 5; i++) {
        null_args[i].data = (const uint8_t *)head[i];
        null_args[i].len = strlen(head[i]);
    }
    uint8_t *null_reply = NULL; size_t null_len = 0;
    assert(!qihse_resp_server_execute(server, NULL, 5, null_args, &null_reply, &null_len));
    uint64_t generation = 0;
    qihse_user_t *revoked = qihse_auth_create_user(op, 17392, QIHSE_ROLE_ANALYST,
                                                    1, 0, "LongPassword_17392!", false);
    assert(revoked);
    qihse_user_t *borrowed = qihse_auth_borrow_principal_scoped(17392, &generation);
    assert(borrowed == revoked);
    assert(qihse_auth_destroy_user(op, 17392));
    resp_expect(server, borrowed, 5, head, NULL, 0, "NOAUTH");
    qihse_auth_release_principal_scoped(borrowed);
    resp_expect(server, op, 5, head, NULL, 0, "*3\r\n$7\r\nUNKNOWN\r\n$-1\r\n$-1\r\n");
    char g[2*QIHSE_WAL_HEAD_MAX+1], n[2*QIHSE_WAL_HEAD_MAX+1];
    bytes_hex(genesis, gn, g); bytes_hex(advance, an, n);
    const char *enroll[] = {"WALCKPT", "ADMIN", "ENROLL", g};
    resp_expect(server, low, 4, enroll, NULL, 0, "NOPERM");
    g[0] = '4';
    resp_expect(server, op, 4, enroll, NULL, 0, "WALCKPT_INVALID");
    bytes_hex(genesis, gn, g);
    resp_expect(server, op, 4, enroll, NULL, 0, "+ENROLLED\r\n");
    resp_expect(server, op, 4, enroll, NULL, 0, "WALCKPT_CONFLICT");
    resp_expect(server, op, 5, head, NULL, 0, "ENROLLED_EMPTY");
    int listener = socket(AF_INET, SOCK_STREAM, 0); assert(listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = 0,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(listener, 1) == 0);
    socklen_t addr_len = sizeof(addr);
    assert(getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0);
    int tcp = socket(AF_INET, SOCK_STREAM, 0); assert(tcp >= 0);
    assert(connect(tcp, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    int accepted = accept(listener, NULL, NULL); assert(accepted >= 0);
    close(listener);
    struct { qihse_resp_server_t *server; int fd; } client = {server, accepted};
    pthread_t thread; assert(pthread_create(&thread, NULL, plain_session, &client) == 0);
    plain_command(tcp, head, 5, "NOAUTH");
    const char *auth[] = {"AUTH", "OperatorRespPass1!"};
    plain_command(tcp, auth, 2, "+OK");
    plain_command(tcp, head, 5, "ENROLLED_EMPTY");
    close(tcp);
    assert(pthread_join(thread, NULL) == 0);
    char wrong[] = "07070707070707070707070707070708";
    const char *bad_head[] = {"WALCKPT", "HEAD", "tenant-a", "machine-a", wrong};
    resp_expect(server, op, 5, bad_head, NULL, 0, "UNKNOWN");
    uint8_t other[544], root[48];
    memcpy(other, genesis, gn);
    other[11u+id_len-1u] = 8;
    digest("shrink/wal/genesis/v1", other+11, id_len, root);
    size_t prefix = 11u+id_len+8u+48u+1u;
    memcpy(other+prefix, root, 48);
    memcpy(other+prefix+48u+8u, root, 48);
    char other_hex[2*QIHSE_WAL_HEAD_MAX+1];
    bytes_hex(other, gn, other_hex);
    const char *enroll_other[] = {"WALCKPT", "ADMIN", "ENROLL", other_hex};
    resp_expect(server, op, 4, enroll_other, NULL, 0, "ENROLLED");
    resp_expect(server, op, 5, bad_head, NULL, 0, "ENROLLED_EMPTY");
    const char *advance_args[] = {"WALCKPT", "ADVANCE", "tenant-a", "machine-a",
        head[4], g, n, "07070707070707070707070707070707", ""};
    advance_args[4] = wrong;
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "WALCKPT_INVALID");
    advance_args[4] = head[4];
    resp_expect(server, low, 9, advance_args, entries, sizeof(entries), "NOPERM");
    resp_expect(server, op, 9, advance_args, entries, 1, "WALCKPT_INVALID");
    g[0] = 'A';
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "WALCKPT_INVALID");
    g[0] = '4';
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "WALCKPT_INVALID");
    bytes_hex(genesis, gn, g);
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "ADVANCED");
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "REPLAY");
    resp_expect(server, op, 5, head, NULL, 0, "ACCEPTED");
    resp_expect(server, low, 5, head, NULL, 0, "NOPERM"); /* stored head must not leak */
    const char *fence[] = {"WALCKPT", "ADMIN", "FENCE", "tenant-a", "machine-a", head[4], "2"};
    resp_expect(server, op, 7, fence, NULL, 0, "+FENCED\r\n");
    resp_expect(server, op, 7, fence, NULL, 0, "WALCKPT_FENCED");
    const char *fence_other[] = {"WALCKPT", "ADMIN", "FENCE", "tenant-a", "machine-a", wrong, "3"};
    resp_expect(server, op, 7, fence_other, NULL, 0, "+FENCED\r\n");
    qihse_resp_server_destroy(server);
    server = qihse_resp_server_create(&cfg); assert(server);
    resp_expect(server, op, 5, head, NULL, 0, "ACCEPTED");
    resp_expect(server, op, 5, bad_head, NULL, 0, "ENROLLED_EMPTY");
    resp_expect(server, op, 9, advance_args, entries, sizeof(entries), "REPLAY");
    qihse_resp_server_destroy(server);
}

typedef struct {
    qihse_wal_authority_t *authority;
    const qihse_user_t *user;
    const uint8_t *id, *genesis, *advance;
    size_t id_len;
    int result_fd;
    qihse_wal_result_t load;
} parallel_wal_t;

static void *blocked_wal_head(void *arg) {
    parallel_wal_t *p = arg;
    uint8_t head[QIHSE_WAL_HEAD_MAX]; size_t len = 0; uint64_t epoch = 0;
    p->load = qihse_wal_authority_load(p->authority, p->user, p->id,
                                          p->id_len, head, &len, &epoch);
    return NULL;
}

static void *other_wal_head_advance(void *arg) {
    parallel_wal_t *p = arg;
    uint8_t head[QIHSE_WAL_HEAD_MAX]; size_t len = 0; uint64_t epoch = 0;
    qihse_wal_result_t results[2];
    results[0] = qihse_wal_authority_load(p->authority, p->user, p->id,
                                           p->id_len, head, &len, &epoch);
    results[1] = qihse_wal_authority_advance(p->authority, p->user,
        p->genesis, gn, p->advance, an, entries, 2);
    assert(write(p->result_fd, results, sizeof(results)) == sizeof(results));
    return NULL;
}

static void independent_wal_locks(const qihse_user_t *op) {
    char root_path[] = "build/wal_parallel_XXXXXX";
    assert(mkdtemp(root_path));
    qihse_wal_authority_t *authority = qihse_wal_authority_open(root_path);
    assert(authority);
    uint8_t other_genesis[544], other_advance[544], sum[48];
    other_vectors(other_genesis, other_advance, 8);
    assert(qihse_wal_authority_enroll(authority, op, genesis, gn) == QIHSE_WAL_OK);
    assert(qihse_wal_authority_enroll(authority, op, other_genesis, gn) == QIHSE_WAL_OK);
    digest("shrink/wal/authority/v1", genesis+11, id_len, sum);
    char child_name[101] = "wal-", journal_path[256];
    bytes_hex(sum, 48, child_name+4);
    assert(snprintf(journal_path, sizeof(journal_path), "%s/%s/journal", root_path, child_name) > 0);
    int held = open(journal_path, O_RDONLY | O_CLOEXEC); assert(held >= 0);
    assert(flock(held, LOCK_EX) == 0);
    int watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); assert(watch >= 0);
    assert(inotify_add_watch(watch, journal_path, IN_OPEN) >= 0);
    parallel_wal_t blocked = {authority, op, genesis+11, NULL, NULL, id_len, -1, QIHSE_WAL_IO};
    pthread_t first; assert(pthread_create(&first, NULL, blocked_wal_head, &blocked) == 0);
    struct pollfd event = {watch, POLLIN, 0};
    int opened = poll(&event, 1, 5000) == 1;
    if (opened) {
        char buffer[sizeof(struct inotify_event) + 32];
        opened = read(watch, buffer, sizeof(buffer)) >= (ssize_t)sizeof(struct inotify_event);
    }
    int done[2]; pthread_t second;
    int finished = 0;
    parallel_wal_t other = {authority, op, other_genesis+11, other_genesis,
                            other_advance, id_len, -1, QIHSE_WAL_IO};
    if (opened) {
        assert(pipe(done) == 0);
        other.result_fd = done[1];
        assert(pthread_create(&second, NULL, other_wal_head_advance, &other) == 0);
        struct pollfd result = {done[0], POLLIN, 0};
        finished = poll(&result, 1, 5000) == 1;
    }
    assert(flock(held, LOCK_UN) == 0); close(held);
    assert(pthread_join(first, NULL) == 0);
    if (opened) {
        assert(pthread_join(second, NULL) == 0);
        close(done[1]);
        qihse_wal_result_t results[2];
        assert(read(done[0], results, sizeof(results)) == sizeof(results));
        close(done[0]);
        assert(finished && results[0] == QIHSE_WAL_OK && results[1] == QIHSE_WAL_OK);
    }
    close(watch);
    assert(opened && blocked.load == QIHSE_WAL_OK);
    qihse_wal_authority_close(authority);
}

static int fault(int stage, void *arg) { return stage == *(int *)arg; }

/* Opt-in cross-repository fixture: isolated audit/journal, RESP only on loopback.
 * TLS termination is supplied by the SHRINK integration test. */
static int fixture(const char *root) {
    char audit[1024], journal[1024];
    if (snprintf(audit, sizeof(audit), "%s/auth", root) >= (int)sizeof(audit) ||
        snprintf(journal, sizeof(journal), "%s/journal", root) >= (int)sizeof(journal) ||
        (mkdir(audit, 0700) != 0 && errno != EEXIST) ||
        (mkdir(journal, 0700) != 0 && errno != EEXIST) ||
        setenv("QIHSE_DATA_DIR", audit, 1) != 0 || !qihse_auth_init()) return 2;
    if (!qihse_auth_get_user(0) && !qihse_auth_bootstrap_operator("OperatorRespPass1!")) return 3;
    const qihse_user_t *op = qihse_auth_get_user(0);
    if (!op) return 4;
    if (!qihse_auth_get_user(17391) &&
        !qihse_auth_create_user(op, 17391, QIHSE_ROLE_ANALYST, 1, 0,
                                "LongPassword_17391!", false)) return 5;
    vectors();
    qihse_resp_server_config_t cfg;
    qihse_resp_server_config_init(&cfg);
    cfg.enable_uwp_bridge = true;
    cfg.port = 0;
    cfg.bind_address = "127.0.0.1";
    cfg.auth_required = true;
    cfg.wal_checkpoint_root = journal;
    qihse_resp_server_t *server = qihse_resp_server_create(&cfg);
    if (!server) return 6;
    char g[2*QIHSE_WAL_HEAD_MAX+1]; bytes_hex(genesis, gn, g);
    const char *parts[] = {"WALCKPT", "ADMIN", "ENROLL", g};
    qihse_resp_arg_t args[4];
    for (size_t i = 0; i < 4; i++) {
        args[i].data = (const uint8_t *)parts[i]; args[i].len = strlen(parts[i]);
    }
    uint8_t *reply = NULL; size_t len = 0;
    bool ok = qihse_resp_server_execute(server, (qihse_user_t *)op, 4, args, &reply, &len);
    if (!ok || !reply ||
        !((len == sizeof("+ENROLLED\r\n")-1 &&
           memcmp(reply, "+ENROLLED\r\n", len) == 0) ||
          (len == sizeof("-ERR WALCKPT_CONFLICT\r\n")-1 &&
           memcmp(reply, "-ERR WALCKPT_CONFLICT\r\n", len) == 0))) {
        free(reply); qihse_resp_server_destroy(server); return 7;
    }
    free(reply);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = 0,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listener, 8) != 0) { qihse_resp_server_destroy(server); return 8; }
    socklen_t size = sizeof(addr);
    if (getsockname(listener, (struct sockaddr *)&addr, &size) != 0) return 9;
    printf("READY %u\n", (unsigned)ntohs(addr.sin_port)); fflush(stdout);
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) { if (errno == EINTR) continue; return 10; }
        (void)qihse_resp_server_handle_client_fd(server, fd);
    }
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--fixture")) return fixture(argv[2]);
    if (argc == 6 && (!strcmp(argv[1], "--race") || !strcmp(argv[1], "--authority-race"))) {
        char audit[] = "build/wal_raceauth_XXXXXX";
        assert(mkdtemp(audit)); assert(setenv("QIHSE_DATA_DIR", audit, 1) == 0);
        assert(qihse_auth_init()); vectors();
        char signal; assert(read(atoi(argv[3]), &signal, 1) == 1);
        uint8_t candidate[544]; memcpy(candidate, advance, an);
        candidate[an-25] = (uint8_t)atoi(argv[4]);
        int code;
        if (!strcmp(argv[1], "--authority-race")) {
            qihse_wal_authority_t *handle = qihse_wal_authority_open(argv[2]); assert(handle);
            code = qihse_wal_authority_advance(handle, qihse_auth_get_user(0),
                                                genesis, gn, candidate, an, entries, 2);
            qihse_wal_authority_close(handle);
        } else {
            qihse_wal_journal_t *handle = qihse_wal_journal_open(argv[2]); assert(handle);
            code = qihse_wal_journal_advance(handle, qihse_auth_get_user(0),
                                              genesis, gn, candidate, an, entries, 2);
            qihse_wal_journal_close(handle);
        }
        assert(write(atoi(argv[5]), &code, sizeof(code)) == sizeof(code));
        return 0;
    }
    assert(mkdir("build", 0700) == 0 || errno == EEXIST);
    char audit[] = "build/wal_auth_XXXXXX", path[] = "build/wal_journal_XXXXXX";
    assert(mkdtemp(audit)); assert(setenv("QIHSE_DATA_DIR", audit, 1) == 0);
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("OperatorRespPass1!"));
    const qihse_user_t *op = qihse_auth_get_user(0);
    assert(op);
    qihse_user_t *low = qihse_auth_create_user(op, 17391, QIHSE_ROLE_ANALYST,
                                                  1, 0, "LongPassword_17391!", false);
    assert(low);
    vectors();
    resp_integration((qihse_user_t *)op, low);
    independent_wal_locks(op);
    assert(mkdtemp(path));
    qihse_wal_journal_t *a = qihse_wal_journal_open(path), *b = qihse_wal_journal_open(path);
    assert(a && b);
    uint8_t head[544]; size_t hn = 0; uint64_t epoch = 0;
    const uint8_t *id = genesis+11;
    assert(qihse_wal_journal_load(a, NULL, id, id_len, head, &hn, &epoch) == QIHSE_WAL_DENIED);
    assert(qihse_wal_journal_load(a, low, id, id_len, head, &hn, &epoch) == QIHSE_WAL_DENIED);
    assert(qihse_wal_journal_enroll(a, low, genesis, gn) == QIHSE_WAL_DENIED);
    assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_UNKNOWN);
    assert(qihse_wal_journal_enroll(a, op, genesis, gn) == QIHSE_WAL_OK);
    assert(qihse_wal_journal_load(b, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK);
    assert(hn == gn && epoch == 1 && !memcmp(head, genesis, gn));
    assert(qihse_wal_journal_advance(a, low, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_DENIED);
    assert(qihse_wal_journal_advance(a, NULL, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_DENIED);
    uint8_t bad[544]; memcpy(bad, id, id_len); bad[1] = 0;
    assert(qihse_wal_journal_load(a, op, bad, id_len, head, &hn, &epoch) == QIHSE_WAL_INVALID);
    memcpy(bad, id, id_len); bad[id_len - 1] ^= 1;
    assert(qihse_wal_journal_load(a, op, bad, id_len, head, &hn, &epoch) == QIHSE_WAL_CONFLICT);
    memcpy(bad, advance, an); bad[an-1] = 3;
    assert(qihse_wal_journal_advance(a, op, genesis, gn, bad, an, entries, 2) == QIHSE_WAL_INVALID);
    memcpy(bad, advance, an); bad[11+id_len+8+48+1+24] ^= 1;
    assert(qihse_wal_journal_advance(a, op, genesis, gn, bad, an, entries, 2) == QIHSE_WAL_INVALID);
    uint8_t malformed[2*81]; memcpy(malformed, entries, sizeof(malformed));
    malformed[81+8] = 3; /* seal before the first frame */
    assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, malformed, 2) == QIHSE_WAL_INVALID);
    memcpy(bad, advance, an); bad[11+id_len+8+48+1+24+48+8+48] = 2;
    assert(qihse_wal_journal_advance(a, op, genesis, gn, bad, an, entries, 2) == QIHSE_WAL_INVALID);
    assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_OK);
    assert(qihse_wal_journal_advance(b, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_REPLAY);
    memcpy(bad, advance, an); bad[an-9] = 9; /* wrong epoch with reused operation */
    assert(qihse_wal_journal_advance(b, op, genesis, gn, bad, an, entries, 2) == QIHSE_WAL_REUSED);
    qihse_wal_journal_close(a);
    a = qihse_wal_journal_open(path); assert(a);
    assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK);
    assert(hn == an && !memcmp(head, advance, an));
    assert(qihse_wal_journal_fence(a, op, id, id_len, 2) == QIHSE_WAL_OK);
    assert(qihse_wal_journal_load(b, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK && epoch == 2);
    assert(qihse_wal_journal_advance(b, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_REPLAY);
    uint8_t seal[81] = {0}, sealed[544], previous[48], fields[48+274+81];
    seal[8] = 3; number(seal+9, 1); number(seal+17, 80); number(seal+25, 80);
    digest(NULL, NULL, 0, seal+33);
    memcpy(sealed, advance, an);
    number(sealed+11+id_len, 2);
    digest("shrink/wal/head/v1", advance, an, previous);
    memcpy(sealed+11+id_len+8, previous, 48);
    size_t prefix = 11+id_len+8+48+1+24;
    memcpy(fields, advance+prefix, 48);
    memcpy(fields+48, id, id_len);
    memcpy(fields+48+id_len, seal, 81);
    digest("shrink/wal/entry/v1", fields, 48+id_len+81, sealed+prefix);
    sealed[an-25] = 8; number(sealed+an-9, 2); sealed[an-1] = 1;
    assert(qihse_wal_journal_advance(b, op, advance, an, sealed, an, seal, 1) == QIHSE_WAL_OK);
    assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK &&
           hn == an && !memcmp(head, sealed, an));
    /* A lost reply can be reconciled after a later, different head commits. */
    assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_REPLAY);
    assert(qihse_wal_journal_advance(a, op, genesis, gn, bad, an, entries, 2) == QIHSE_WAL_REUSED);
    qihse_wal_journal_close(a); qihse_wal_journal_close(b);
    char unsafe[] = "build/wal_unsafe_XXXXXX"; assert(mkdtemp(unsafe));
    qihse_wal_authority_t *authority = qihse_wal_authority_open(unsafe); assert(authority);
    uint8_t missing[274], sum[48]; memcpy(missing, id, id_len);
    missing[id_len-1] = 9;
    digest("shrink/wal/authority/v1", missing, id_len, sum);
    char child_name[101] = "wal-", child_path[256];
    bytes_hex(sum, 48, child_name+4);
    assert(snprintf(child_path, sizeof(child_path), "%s/%s", unsafe, child_name) > 0);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_UNKNOWN);
    assert(access(child_path, F_OK) != 0 && errno == ENOENT);
    assert(qihse_wal_authority_fence(authority, op, missing, id_len, 2) == QIHSE_WAL_UNKNOWN);
    assert(qihse_wal_authority_advance(authority, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_UNKNOWN);
    assert(access(child_path, F_OK) != 0 && errno == ENOENT);
    assert(symlink(".", child_path) == 0);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_IO);
    assert(unlink(child_path) == 0);
    assert(mkdir(child_path, 0755) == 0);
    assert(chmod(child_path, 0755) == 0);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_IO);
    assert(chmod(child_path, 0700) == 0);
    uint8_t missing_genesis[544], missing_advance[544];
    other_vectors(missing_genesis, missing_advance, 9);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_CORRUPT);
    assert(qihse_wal_authority_advance(authority, op, missing_genesis, gn,
           missing_advance, an, entries, 2) == QIHSE_WAL_CORRUPT);
    assert(qihse_wal_authority_fence(authority, op, missing, id_len, 2) == QIHSE_WAL_CORRUPT);
    char child_journal[272];
    assert(snprintf(child_journal, sizeof(child_journal), "%s/journal", child_path) > 0);
    assert(access(child_journal, F_OK) != 0 && errno == ENOENT);
    assert(qihse_wal_authority_enroll(authority, op, missing_genesis, gn) == QIHSE_WAL_CORRUPT);
    assert(rmdir(child_path) == 0);
    assert(qihse_wal_authority_enroll(authority, op, missing_genesis, gn) == QIHSE_WAL_OK);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_OK);
    assert(hn == gn && epoch == 1 && !memcmp(head, missing_genesis, gn));
    assert(unlink(child_journal) == 0);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_CORRUPT);
    assert(qihse_wal_authority_enroll(authority, op, missing_genesis, gn) == QIHSE_WAL_CORRUPT);
    assert(symlink(".", child_journal) == 0);
    assert(qihse_wal_authority_load(authority, op, missing, id_len, head, &hn, &epoch) == QIHSE_WAL_IO);
    qihse_wal_authority_close(authority);
    for (int mode = 0; mode < 2; mode++) {
    char race[] = "build/wal_race_XXXXXX"; assert(mkdtemp(race));
    if (mode) {
        qihse_wal_authority_t *authority = qihse_wal_authority_open(race); assert(authority);
        assert(qihse_wal_authority_enroll(authority, op, genesis, gn) == QIHSE_WAL_OK);
        qihse_wal_authority_close(authority);
    } else {
        a = qihse_wal_journal_open(race); assert(a);
        assert(qihse_wal_journal_enroll(a, op, genesis, gn) == QIHSE_WAL_OK);
        qihse_wal_journal_close(a);
    }
    int start[2], result[2]; assert(pipe(start) == 0 && pipe(result) == 0);
    pid_t child[2];
    for (int i = 0; i < 2; i++) {
        child[i] = fork(); assert(child[i] >= 0);
        if (child[i] == 0) {
            close(start[1]); close(result[0]);
            char in[16], out[16], operation[16];
            snprintf(in, sizeof(in), "%d", start[0]);
            snprintf(out, sizeof(out), "%d", result[1]);
            snprintf(operation, sizeof(operation), "%d", 7+i);
            execl(argv[0], argv[0], mode ? "--authority-race" : "--race",
                  race, in, operation, out, (char *)NULL);
            _exit(6);
        }
    }
    close(start[0]); close(result[1]);
    assert(write(start[1], "go", 2) == 2); close(start[1]);
    int r1, r2, status;
    assert(read(result[0], &r1, sizeof(r1)) == sizeof(r1));
    assert(read(result[0], &r2, sizeof(r2)) == sizeof(r2)); close(result[0]);
    for (int i = 0; i < 2; i++) { assert(waitpid(child[i], &status, 0) == child[i]); assert(WIFEXITED(status) && WEXITSTATUS(status) == 0); }
    assert((r1 == QIHSE_WAL_OK && r2 == QIHSE_WAL_CONFLICT) ||
           (r2 == QIHSE_WAL_OK && r1 == QIHSE_WAL_CONFLICT));
    }
    for (int stage = 1; stage <= 3; stage++) {
        char d[] = "build/wal_fault_XXXXXX"; assert(mkdtemp(d));
        a = qihse_wal_journal_open(d); assert(a);
        qihse_wal_journal_set_fault(a, fault, &stage);
        assert(qihse_wal_journal_enroll(a, op, genesis, gn) == QIHSE_WAL_IO);
        assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_UNAVAILABLE);
        qihse_wal_journal_close(a);
        a = qihse_wal_journal_open(d); assert(a);
        assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) ==
               (stage == 1 ? QIHSE_WAL_UNKNOWN : QIHSE_WAL_OK));
        qihse_wal_journal_close(a);
    }
    for (int stage = 1; stage <= 3; stage++) {
        char d[] = "build/wal_appendfault_XXXXXX"; assert(mkdtemp(d));
        a = qihse_wal_journal_open(d); assert(a);
        assert(qihse_wal_journal_enroll(a, op, genesis, gn) == QIHSE_WAL_OK);
        qihse_wal_journal_set_fault(a, fault, &stage);
        assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_IO);
        assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_UNAVAILABLE);
        qihse_wal_journal_close(a);
        a = qihse_wal_journal_open(d); assert(a);
        if (stage == 2) {
            int sync_fault = 4;
            qihse_wal_journal_set_fault(a, fault, &sync_fault);
            assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_IO);
            assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_UNAVAILABLE);
            qihse_wal_journal_close(a);
            a = qihse_wal_journal_open(d); assert(a);
        }
        assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK);
        assert(hn == (stage == 1 ? gn : an));
        if (stage != 1)
            assert(qihse_wal_journal_advance(a, op, genesis, gn, advance, an, entries, 2) == QIHSE_WAL_REPLAY);
        qihse_wal_journal_close(a);
    }
    /* Physical incomplete tail is repaired; a complete corrupted record is not. */
    a = qihse_wal_journal_open(path); assert(a);
    char file[256]; assert(snprintf(file, sizeof(file), "%s/journal", path) > 0);
    int fd = open(file, O_WRONLY|O_APPEND); assert(fd >= 0);
    assert(write(fd, "\0\0", 2) == 2); close(fd);
    assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_OK);
    fd = open(file, O_RDWR); assert(fd >= 0);
    uint8_t x; assert(pread(fd, &x, 1, 9) == 1); x ^= 1;
    assert(pwrite(fd, &x, 1, 9) == 1); close(fd);
    assert(qihse_wal_journal_load(a, op, id, id_len, head, &hn, &epoch) == QIHSE_WAL_CORRUPT);
    qihse_wal_journal_close(a);
    puts("wal checkpoint journal: PASS");
    return 0;
}

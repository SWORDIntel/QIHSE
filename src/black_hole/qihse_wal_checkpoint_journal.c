#include "qihse_wal_checkpoint_journal.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_RECORD (1u + 48u + 2u + QIHSE_WAL_HEAD_MAX + 2u + QIHSE_WAL_ENTRIES_MAX * 81u + 8u)
struct qihse_wal_journal {
    int dir, file, unavailable;
    pthread_mutex_t mutex;
    int (*fault)(int, void *);
    void *fault_arg;
};
typedef struct {
    const uint8_t *id, *previous, *prefix, *anchor, *reference, *operation;
    size_t id_len;
    uint64_t generation, segment, ordinal, end, retained, epoch;
    int present, kind, sealed;
} head_t;
typedef struct {
    uint8_t head[QIHSE_WAL_HEAD_MAX], chain[48];
    size_t head_len;
    uint64_t fence;
    int enrolled;
    int replay;
} state_t;
static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static void put32(uint8_t *p, uint32_t v) {
    for (int i = 3; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static int zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}
static int hash(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                const uint8_t *c, size_t clen, uint8_t out[48]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int len = 0;
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, a, alen) == 1 &&
        EVP_DigestUpdate(ctx, b, blen) == 1 &&
        EVP_DigestUpdate(ctx, c, clen) == 1 &&
        EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 48;
    EVP_MD_CTX_free(ctx);
    return ok;
}
static int utf8(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n;) {
        uint8_t c = p[i++];
        if (c < 0x80) continue;
        unsigned need = c >= 0xc2 && c <= 0xdf ? 1 : c >= 0xe0 && c <= 0xef ? 2 : c >= 0xf0 && c <= 0xf4 ? 3 : 0;
        if (!need || i + need > n) return 0;
        if ((c == 0xe0 && p[i] < 0xa0) || (c == 0xed && p[i] >= 0xa0) ||
            (c == 0xf0 && p[i] < 0x90) || (c == 0xf4 && p[i] >= 0x90)) return 0;
        for (unsigned j = 0; j < need; j++) if ((p[i++] & 0xc0) != 0x80) return 0;
    }
    return 1;
}
static int identity(const uint8_t *p, size_t n) {
    if (!p || n < 20 || p[0] == 0 || p[0] > 128 || n < (size_t)p[0] + 19) return 0;
    size_t a = p[0], b = p[1 + a];
    return b > 0 && b <= 128 && n == 2 + a + b + 16 &&
        utf8(p + 1, a) && utf8(p + 2 + a, b) &&
        !memchr(p + 1, 0, a) && !memchr(p + 2 + a, 0, b) &&
        !zero(p + 2 + a + b, 16);
}
static int decode(const uint8_t *p, size_t n, head_t *h) {
    memset(h, 0, sizeof(*h));
    if (!p || n > QIHSE_WAL_HEAD_MAX || n < 11 ||
        memcmp(p, "SHRCP01\0\x01\x02\x01", 11)) return 0;
    size_t i = 11;
#define TAKE(k) do { if ((k) > n - i) return 0; } while (0)
    TAKE(1); size_t a = p[i];
    TAKE(1 + a + 1); size_t b = p[i + 1 + a];
    TAKE(2 + a + b + 16);
    h->id = p + i; h->id_len = 2 + a + b + 16;
    if (!identity(h->id, h->id_len)) return 0;
    i += h->id_len;
    TAKE(8 + 48 + 1);
    h->generation = be64(p + i); i += 8;
    h->previous = p + i; i += 48;
    h->present = p[i++];
    if (h->present > 1) return 0;
    if (h->present) { TAKE(24); h->segment = be64(p+i); h->ordinal = be64(p+i+8); h->end = be64(p+i+16); i += 24; }
    TAKE(48 + 8 + 48 + 1 + 48 + 16 + 8 + 1);
    h->prefix = p+i; i += 48;
    h->retained = be64(p+i); i += 8;
    h->anchor = p+i; i += 48;
    h->kind = p[i++];
    h->reference = p+i; i += 48;
    h->operation = p+i; i += 16;
    h->epoch = be64(p+i); i += 8;
    h->sealed = p[i++];
    if (i != n || !h->epoch || h->sealed > 1 || h->kind > 3) return 0;
    uint8_t genesis[48];
    if (!hash((const uint8_t *)"shrink/wal/genesis/v1\0", sizeof("shrink/wal/genesis/v1"),
              h->id, h->id_len, NULL, 0, genesis)) return 0;
    if (!h->generation) return !h->present && !h->kind && !h->retained && !h->sealed &&
        zero(h->previous, 48) && zero(h->reference, 48) && zero(h->operation, 16) &&
        !memcmp(h->prefix, genesis, 48) && !memcmp(h->anchor, genesis, 48);
    return h->present && h->kind && h->ordinal != UINT64_MAX && h->end >= 80 &&
        h->segment >= h->retained && !zero(h->prefix, 48) && !zero(h->anchor, 48) &&
        !zero(h->operation, 16) && (h->kind != 1 || zero(h->reference, 48)) &&
        (h->kind == 1 || !zero(h->reference, 48));
#undef TAKE
}
static int append_valid(const uint8_t *old, size_t old_len, const uint8_t *next,
                        size_t next_len, const uint8_t *descs, size_t count) {
    head_t a, b;
    if (!decode(old, old_len, &a) || !decode(next, next_len, &b) ||
        !count || count > QIHSE_WAL_ENTRIES_MAX || a.generation == UINT64_MAX ||
        b.generation != a.generation + 1 || b.kind != 1 ||
        a.id_len != b.id_len || memcmp(a.id, b.id, a.id_len) ||
        b.retained != a.retained || memcmp(b.anchor, a.anchor, 48)) return 0;
    uint8_t prev[48], root[48];
    if (!hash((const uint8_t *)"shrink/wal/head/v1\0", sizeof("shrink/wal/head/v1"),
              old, old_len, NULL, 0, prev) || memcmp(b.previous, prev, 48)) return 0;
    memcpy(root, a.prefix, 48);
    uint64_t segment = a.segment, end = a.end, ordinal = a.ordinal + (a.present != 0);
    int present = a.present, sealed = a.sealed, frame = present;
    for (size_t i = 0; i < count; i++) {
        const uint8_t *d = descs + i * 81;
        uint64_t seg = be64(d), ord = be64(d+9), start = be64(d+17), finish = be64(d+25);
        uint8_t fixed[48];
        if (d[8] == 1) {
            if (!hash((const uint8_t *)"SHRWAL02", 8, NULL, 0, NULL, 0, fixed) ||
                memcmp(d+33, fixed, 48) || ord || start || finish != 8 ||
                (present && (!sealed || segment == UINT64_MAX || seg != segment + 1)) ||
                (!present && seg)) return 0;
            present = 1; segment = seg; end = 8; ordinal = 0; frame = sealed = 0;
        } else if (d[8] == 2) {
            if (!present || sealed || seg != segment || start != end || ord != ordinal ||
                finish < start || finish - start < 72 || ordinal == UINT64_MAX) return 0;
            end = finish; ordinal++; frame = 1;
        } else if (d[8] == 3) {
            if (!hash(NULL, 0, NULL, 0, NULL, 0, fixed) || memcmp(d+33, fixed, 48) ||
                !frame || sealed || seg != segment || start != end || finish != start ||
                ord != ordinal || !ord) return 0;
            sealed = 1;
        } else return 0;
        uint8_t fields[48 + 274 + 81];
        memcpy(fields, root, 48);
        memcpy(fields+48, a.id, a.id_len);
        memcpy(fields+48+a.id_len, d, 81);
        if (!hash((const uint8_t *)"shrink/wal/entry/v1\0", sizeof("shrink/wal/entry/v1"),
                  fields, 48+a.id_len+81, NULL, 0, root)) return 0;
    }
    return frame && segment == b.segment && end == b.end &&
        ordinal && ordinal - 1 == b.ordinal && sealed == b.sealed &&
        !memcmp(root, b.prefix, 48);
}
static int authorized(const qihse_user_t *user) {
    return user && qihse_auth_user_is_active(user) &&
        qihse_user_get_role(user) == QIHSE_ROLE_OPERATOR &&
        qihse_user_get_tenant_id(user) == QIHSE_TENANT_SYSTEM &&
        qihse_auth_can_access(user, 0xffff, 0xffff);
}
static int exact_file(qihse_wal_journal_t *j) {
    struct stat fd, path;
    return fstat(j->file, &fd) == 0 && S_ISREG(fd.st_mode) &&
        fd.st_uid == geteuid() && (fd.st_mode & 0777) == 0600 && fd.st_nlink == 1 &&
        fstatat(j->dir, "journal", &path, AT_SYMLINK_NOFOLLOW) == 0 &&
        fd.st_dev == path.st_dev && fd.st_ino == path.st_ino;
}
static qihse_wal_journal_t *open_directory(int dir, int create) {
    struct stat st;
    if (dir < 0) return NULL;
    if (fstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0700) { close(dir); return NULL; }
    int file = openat(dir, "journal", O_RDWR | (create ? O_CREAT : 0) |
                      O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0) { close(dir); return NULL; }
    qihse_wal_journal_t *j = calloc(1, sizeof(*j));
    if (!j) { close(file); close(dir); return NULL; }
    j->dir = dir; j->file = file;
    if (pthread_mutex_init(&j->mutex, NULL)) { close(file); close(dir); free(j); return NULL; }
    if (!exact_file(j)) { qihse_wal_journal_close(j); return NULL; }
    return j;
}
qihse_wal_journal_t *qihse_wal_journal_open(const char *path) {
    return path ? open_directory(open(path, O_RDONLY | O_DIRECTORY |
                     O_NOFOLLOW | O_CLOEXEC), 1) : NULL;
}
void qihse_wal_journal_close(qihse_wal_journal_t *j) {
    if (!j) return;
    close(j->file); close(j->dir); pthread_mutex_destroy(&j->mutex); free(j);
}
void qihse_wal_journal_set_fault(qihse_wal_journal_t *j, int (*hook)(int, void *), void *arg) {
    if (!j) return;
    pthread_mutex_lock(&j->mutex); j->fault = hook; j->fault_arg = arg; pthread_mutex_unlock(&j->mutex);
}
static qihse_wal_result_t lock_journal(qihse_wal_journal_t *j,
    const qihse_user_t *user) {
    if (!j) return QIHSE_WAL_UNAVAILABLE;
    if (pthread_mutex_lock(&j->mutex)) return QIHSE_WAL_IO;
    if (j->unavailable) { pthread_mutex_unlock(&j->mutex); return QIHSE_WAL_UNAVAILABLE; }
    if (flock(j->file, LOCK_EX) || !exact_file(j)) {
        j->unavailable = 1; flock(j->file, LOCK_UN);
        pthread_mutex_unlock(&j->mutex); return QIHSE_WAL_IO;
    }
    if (!authorized(user)) {
        flock(j->file, LOCK_UN); pthread_mutex_unlock(&j->mutex);
        return QIHSE_WAL_DENIED;
    }
    return QIHSE_WAL_OK;
}
static void unlock_journal(qihse_wal_journal_t *j) {
    flock(j->file, LOCK_UN); pthread_mutex_unlock(&j->mutex);
}
static int read_exact(int fd, void *buf, size_t n, off_t off) {
    uint8_t *p = buf;
    while (n) {
        ssize_t k = pread(fd, p, n, off);
        if (k <= 0) return 0;
        p += k; n -= (size_t)k; off += k;
    }
    return 1;
}
static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k <= 0) return 0;
        p += k; n -= (size_t)k;
    }
    return 1;
}
/* Header + payload + chained SHA384(previous chain || header || payload). */
static qihse_wal_result_t scan(qihse_wal_journal_t *j, state_t *s,
    const uint8_t *probe, size_t probe_len, const uint8_t *desc, size_t count,
    const uint8_t *expected, size_t expected_len) {
    memset(s, 0, sizeof(*s));
    struct stat st;
    if (fstat(j->file, &st) || st.st_size < 0) return QIHSE_WAL_IO;
    off_t end = st.st_size, off = 0;
    uint8_t record[MAX_RECORD], bytes[4], actual[48];
    while (off < end) {
        if (end - off < 4) goto tail;
        if (!read_exact(j->file, bytes, 4, off)) return QIHSE_WAL_IO;
        uint32_t len = be32(bytes);
        if (len < 61 || len > MAX_RECORD) return QIHSE_WAL_CORRUPT;
        if (end - off - 4 < (off_t)len + 48) goto tail;
        if (!read_exact(j->file, record, len, off+4) ||
            !read_exact(j->file, actual, 48, off+4+len)) return QIHSE_WAL_IO;
        uint8_t calc[48], chain_input[52];
        memcpy(chain_input, s->chain, 48); memcpy(chain_input+48, bytes, 4);
        if (!hash(chain_input, 52, record, len, NULL, 0, calc) || memcmp(actual, calc, 48))
            return QIHSE_WAL_CORRUPT;
        uint8_t type = record[0];
        uint16_t hn = ((uint16_t)record[49] << 8) | record[50];
        if (hn > QIHSE_WAL_HEAD_MAX || (size_t)len < (size_t)(1+48+2+hn+2+8)) return QIHSE_WAL_CORRUPT;
        const uint8_t *h = record+51;
        uint16_t cnt = ((uint16_t)h[hn] << 8) | h[hn+1];
        if (cnt > QIHSE_WAL_ENTRIES_MAX || len != 1+48+2+hn+2+cnt*81u+8) return QIHSE_WAL_CORRUPT;
        uint64_t epoch = be64(h+hn+2+cnt*81u);
        head_t nh, old;
        if (!decode(h, hn, &nh)) return QIHSE_WAL_CORRUPT;
        if (type == 0) {
            if (s->enrolled || cnt || nh.generation || epoch != nh.epoch ||
                !zero(record+1, 48)) return QIHSE_WAL_CORRUPT;
            s->enrolled = 1; s->fence = epoch;
        } else if (type == 1) {
            uint8_t digest[48];
            if (!s->enrolled || !decode(s->head, s->head_len, &old) ||
                epoch != s->fence || epoch != nh.epoch ||
                !hash((const uint8_t *)"shrink/wal/head/v1\0", sizeof("shrink/wal/head/v1"),
                      s->head, s->head_len, NULL, 0, digest) ||
                memcmp(record+1, digest, 48) || !append_valid(s->head, s->head_len,
                    h, hn, h+hn+2, cnt)) return QIHSE_WAL_CORRUPT;
            if (probe && !memcmp(probe, nh.operation, 16)) {
                s->replay = expected_len == s->head_len &&
                    !memcmp(expected, s->head, expected_len) &&
                    probe_len == hn && !memcmp(probe+16, h, hn) &&
                    count == cnt && !memcmp(desc, h+hn+2, cnt*81u) ? 1 : -1;
            }
        } else if (type == 2) {
            if (!s->enrolled || cnt || hn != s->head_len ||
                memcmp(h, s->head, hn) || !zero(record+1, 48) || epoch <= s->fence)
                return QIHSE_WAL_CORRUPT;
            s->fence = epoch;
        } else return QIHSE_WAL_CORRUPT;
        memcpy(s->head, h, hn); s->head_len = hn; memcpy(s->chain, calc, 48);
        off += 4 + len + 48;
    }
    /* A previous handle may have written a complete record but failed its
     * sync. Never expose or replay that record as committed until this handle
     * confirms both the file and containing directory are durable. */
    if ((j->fault && j->fault(4, j->fault_arg)) || fsync(j->file) ||
        fsync(j->dir) || !exact_file(j)) {
        j->unavailable = 1; return QIHSE_WAL_IO;
    }
    return QIHSE_WAL_OK;
tail:
    /* Only a physically incomplete final record is recoverable. Never skip
     * a complete record with a failed hash or invalid canonical contents. */
    if (ftruncate(j->file, off) || fsync(j->file) || fsync(j->dir)) {
        j->unavailable = 1; return QIHSE_WAL_IO;
    }
    return QIHSE_WAL_OK;
}
static qihse_wal_result_t publish(qihse_wal_journal_t *j, const state_t *s,
    uint8_t type, const uint8_t previous[48], const uint8_t *head, size_t hn,
    const uint8_t *desc, size_t count, uint64_t epoch) {
    uint8_t payload[MAX_RECORD], length[4], sum[48], input[52];
    size_t len = 1+48+2+hn+2+count*81+8;
    payload[0] = type; memcpy(payload+1, previous, 48);
    payload[49] = (uint8_t)(hn >> 8); payload[50] = (uint8_t)hn;
    memcpy(payload+51, head, hn);
    payload[51+hn] = (uint8_t)(count >> 8); payload[52+hn] = (uint8_t)count;
    if (count) memcpy(payload+53+hn, desc, count*81);
    put64(payload+53+hn+count*81, epoch);
    put32(length, (uint32_t)len);
    memcpy(input, s->chain, 48); memcpy(input+48, length, 4);
    if (!hash(input, 52, payload, len, NULL, 0, sum)) return QIHSE_WAL_IO;
    if ((j->fault && j->fault(1, j->fault_arg)) || lseek(j->file, 0, SEEK_END) < 0 ||
        !write_exact(j->file, length, 4) || !write_exact(j->file, payload, len) ||
        !write_exact(j->file, sum, 48) || (j->fault && j->fault(2, j->fault_arg)) ||
        fsync(j->file) || (j->fault && j->fault(3, j->fault_arg)) || fsync(j->dir)) {
        j->unavailable = 1; return QIHSE_WAL_IO;
    }
    return QIHSE_WAL_OK;
}
qihse_wal_result_t qihse_wal_journal_enroll(qihse_wal_journal_t *j,
    const qihse_user_t *user, const uint8_t *head, size_t hn) {
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    head_t h;
    if (!decode(head, hn, &h) || h.generation) return QIHSE_WAL_INVALID;
    qihse_wal_result_t r = lock_journal(j, user);
    if (r) return r;
    state_t s; r = scan(j, &s, NULL, 0, NULL, 0, NULL, 0);
    if (!r) r = s.enrolled ? QIHSE_WAL_CONFLICT : publish(j, &s, 0, s.chain, head, hn, NULL, 0, h.epoch);
    unlock_journal(j); return r;
}
qihse_wal_result_t qihse_wal_journal_load(qihse_wal_journal_t *j,
    const qihse_user_t *user, const uint8_t *id, size_t id_len,
    uint8_t head[QIHSE_WAL_HEAD_MAX], size_t *hn, uint64_t *epoch) {
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    if (!identity(id, id_len) || !head || !hn || !epoch) return QIHSE_WAL_INVALID;
    qihse_wal_result_t r = lock_journal(j, user);
    if (r) return r;
    state_t s; r = scan(j, &s, NULL, 0, NULL, 0, NULL, 0);
    if (!r && s.enrolled) {
        head_t current;
        if (!decode(s.head, s.head_len, &current)) r = QIHSE_WAL_CORRUPT;
        else if (id_len == current.id_len && !memcmp(id, current.id, id_len)) {
            memcpy(head, s.head, s.head_len); *hn = s.head_len; *epoch = s.fence;
        } else r = QIHSE_WAL_CONFLICT; /* root already bound to a different WAL */
    } else if (!r) r = QIHSE_WAL_UNKNOWN;
    unlock_journal(j); return r;
}
qihse_wal_result_t qihse_wal_journal_fence(qihse_wal_journal_t *j,
    const qihse_user_t *user, const uint8_t *id, size_t id_len, uint64_t higher) {
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    if (!identity(id, id_len) || !higher) return QIHSE_WAL_INVALID;
    qihse_wal_result_t r = lock_journal(j, user);
    if (r) return r;
    state_t s; r = scan(j, &s, NULL, 0, NULL, 0, NULL, 0);
    head_t h;
    if (!r && !s.enrolled) r = QIHSE_WAL_UNKNOWN;
    if (!r && (!decode(s.head, s.head_len, &h) || h.id_len != id_len || memcmp(h.id, id, id_len))) r = QIHSE_WAL_UNKNOWN;
    if (!r && higher <= s.fence) r = QIHSE_WAL_FENCED;
    if (!r) { uint8_t z[48] = {0}; r = publish(j, &s, 2, z, s.head, s.head_len, NULL, 0, higher); }
    unlock_journal(j); return r;
}
qihse_wal_result_t qihse_wal_journal_advance(qihse_wal_journal_t *j,
    const qihse_user_t *user, const uint8_t *expected, size_t en,
    const uint8_t *next, size_t nn, const uint8_t *desc, size_t count) {
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    head_t e, n;
    if (!decode(expected, en, &e) || !decode(next, nn, &n) || !desc ||
        !count || count > QIHSE_WAL_ENTRIES_MAX || !append_valid(expected, en, next, nn, desc, count))
        return QIHSE_WAL_INVALID;
    qihse_wal_result_t r = lock_journal(j, user);
    if (r) return r;
    state_t s;
    /* Probe encodes operation[16] || candidate head. */
    uint8_t probe[16+QIHSE_WAL_HEAD_MAX];
    memcpy(probe, n.operation, 16); memcpy(probe+16, next, nn);
    r = scan(j, &s, probe, nn, desc, count, expected, en);
    if (!r && !s.enrolled) r = QIHSE_WAL_UNKNOWN;
    if (!r && s.replay) r = s.replay > 0 ? QIHSE_WAL_REPLAY : QIHSE_WAL_REUSED;
    if (!r && (en != s.head_len || memcmp(expected, s.head, en))) r = QIHSE_WAL_CONFLICT;
    if (!r && n.epoch != s.fence) r = QIHSE_WAL_FENCED;
    if (!r) {
        uint8_t digest[48];
        if (!hash((const uint8_t *)"shrink/wal/head/v1\0", sizeof("shrink/wal/head/v1"),
                  expected, en, NULL, 0, digest)) r = QIHSE_WAL_IO;
        else r = publish(j, &s, 1, digest, next, nn, desc, count, n.epoch);
    }
    unlock_journal(j); return r;
}

/* The root owns only a bounded handle; each request opens and closes one child. */
struct qihse_wal_authority {
    int root;
    pthread_mutex_t mutex;
};

qihse_wal_authority_t *qihse_wal_authority_open(const char *path) {
    if (!path) return NULL;
    int root = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (root < 0) return NULL;
    if (fstat(root, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0700) { close(root); return NULL; }
    qihse_wal_authority_t *a = calloc(1, sizeof(*a));
    if (!a) { close(root); return NULL; }
    a->root = root;
    if (pthread_mutex_init(&a->mutex, NULL)) { close(root); free(a); return NULL; }
    return a;
}

void qihse_wal_authority_close(qihse_wal_authority_t *a) {
    if (!a) return;
    close(a->root); pthread_mutex_destroy(&a->mutex); free(a);
}

/* Root mutex/flock protect only child lookup and creation; child journal inodes
 * serialize same-identity operations without blocking unrelated identities. */
static qihse_wal_result_t route(qihse_wal_authority_t *a, const qihse_user_t *user,
    const uint8_t *id, size_t id_len, int op, const uint8_t *first, size_t fn,
    const uint8_t *next, size_t nn, const uint8_t *desc, size_t count,
    uint8_t *head, size_t *hn, uint64_t *epoch) {
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    if (!a) return QIHSE_WAL_UNAVAILABLE;
    if (!identity(id, id_len)) return QIHSE_WAL_INVALID;
    uint8_t sum[48];
    if (!hash((const uint8_t *)"shrink/wal/authority/v1",
              sizeof("shrink/wal/authority/v1"), id, id_len, NULL, 0, sum)) return QIHSE_WAL_IO;
    static const char digits[] = "0123456789abcdef";
    char name[101] = "wal-";
    for (size_t i = 0; i < 48; i++) {
        name[4+2*i] = digits[sum[i] >> 4]; name[5+2*i] = digits[sum[i] & 15];
    }
    name[100] = 0;
    if (pthread_mutex_lock(&a->mutex)) return QIHSE_WAL_IO;
    qihse_wal_result_t r = QIHSE_WAL_IO;
    if (flock(a->root, op == 0 ? LOCK_EX : LOCK_SH)) goto done;
    struct stat st, fdst;
    int created = 0;
    if (fstat(a->root, &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) goto unlock;
    if (fstatat(a->root, name, &st, AT_SYMLINK_NOFOLLOW)) {
        if (errno != ENOENT) goto unlock;
        if (op != 0) { r = QIHSE_WAL_UNKNOWN; goto unlock; }
        if (mkdirat(a->root, name, 0700)) goto unlock;
        created = 1;
    }
    if (op == 0 && fsync(a->root)) goto unlock;
    int dir = openat(a->root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) goto unlock;
    if (fstat(dir, &fdst) || fstatat(a->root, name, &st, AT_SYMLINK_NOFOLLOW) ||
        !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0777) != 0700 ||
        fdst.st_dev != st.st_dev || fdst.st_ino != st.st_ino) { close(dir); goto unlock; }
    if (fstatat(dir, "journal", &st, AT_SYMLINK_NOFOLLOW)) {
        if (errno != ENOENT || !created) {
            r = errno == ENOENT ? QIHSE_WAL_CORRUPT : QIHSE_WAL_IO;
            close(dir); goto unlock;
        }
    }
    qihse_wal_journal_t *j = open_directory(dir, op == 0);
    if (!j) goto unlock;
    if (flock(a->root, LOCK_UN)) { qihse_wal_journal_close(j); goto done; }
    pthread_mutex_unlock(&a->mutex);
    if (op == 0) r = qihse_wal_journal_enroll(j, user, first, fn);
    else if (op == 1) r = qihse_wal_journal_load(j, user, id, id_len, head, hn, epoch);
    else if (op == 2) r = qihse_wal_journal_fence(j, user, id, id_len, *epoch);
    else r = qihse_wal_journal_advance(j, user, first, fn, next, nn, desc, count);
    if (fstatat(a->root, name, &st, AT_SYMLINK_NOFOLLOW) ||
        st.st_dev != fdst.st_dev || st.st_ino != fdst.st_ino) r = QIHSE_WAL_IO;
    qihse_wal_journal_close(j);
    return r;
unlock:
    flock(a->root, LOCK_UN);
done:
    pthread_mutex_unlock(&a->mutex);
    return r;
}

qihse_wal_result_t qihse_wal_authority_enroll(qihse_wal_authority_t *a,
    const qihse_user_t *user, const uint8_t *genesis, size_t len) {
    head_t h;
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    if (!decode(genesis, len, &h) || h.generation) return QIHSE_WAL_INVALID;
    return route(a, user, h.id, h.id_len, 0, genesis, len, NULL, 0, NULL, 0, NULL, NULL, NULL);
}
qihse_wal_result_t qihse_wal_authority_load(qihse_wal_authority_t *a,
    const qihse_user_t *user, const uint8_t *id, size_t len,
    uint8_t head[QIHSE_WAL_HEAD_MAX], size_t *hn, uint64_t *epoch) {
    if (!head || !hn || !epoch) return QIHSE_WAL_INVALID;
    return route(a, user, id, len, 1, NULL, 0, NULL, 0, NULL, 0, head, hn, epoch);
}
qihse_wal_result_t qihse_wal_authority_fence(qihse_wal_authority_t *a,
    const qihse_user_t *user, const uint8_t *id, size_t len, uint64_t higher) {
    if (!higher) return QIHSE_WAL_INVALID;
    return route(a, user, id, len, 2, NULL, 0, NULL, 0, NULL, 0, NULL, NULL, &higher);
}
qihse_wal_result_t qihse_wal_authority_advance(qihse_wal_authority_t *a,
    const qihse_user_t *user, const uint8_t *expected, size_t en,
    const uint8_t *next, size_t nn, const uint8_t *desc, size_t count) {
    head_t e;
    if (!authorized(user)) return QIHSE_WAL_DENIED;
    if (!desc || !count || count > QIHSE_WAL_ENTRIES_MAX ||
        !decode(expected, en, &e) || !append_valid(expected, en, next, nn, desc, count))
        return QIHSE_WAL_INVALID;
    return route(a, user, e.id, e.id_len, 3, expected, en, next, nn, desc, count, NULL, NULL, NULL);
}

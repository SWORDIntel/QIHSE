/* SPDX-License-Identifier: LicenseRef-SRSL-1.1 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "qihse_codegraph_stream.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

#define CG_STREAM_CHUNK (64u * 1024u)
#define CG_TAR_BLOCK 512u

struct cg_stream_reader {
    FILE *source;
    bool zstd;
    ZSTD_DStream *ds;
    unsigned char in[CG_STREAM_CHUNK];
    size_t in_len, in_pos;
    unsigned char out[CG_STREAM_CHUNK];
    size_t out_len, out_pos;
    bool frame_done;
    uint64_t produced, max_decompressed;
    unsigned char prefix[CG_TAR_BLOCK];
    size_t prefix_len, prefix_pos;
    bool tar, tar_done, tar_found, tar_in_payload, error;
    uint64_t tar_remaining, tar_pad;
    size_t max_line;
    unsigned char buf[CG_STREAM_CHUNK];
    size_t buf_len, buf_pos;
};

static bool consumed_bytes(cg_stream_reader *r, size_t n) {
    if (n > r->max_decompressed || r->produced > r->max_decompressed - n) {
        r->error = true;
        errno = EFBIG;
        return false;
    }
    r->produced += n;
    return true;
}

static ssize_t encoded_read(cg_stream_reader *r, unsigned char *dst, size_t cap) {
    if (r->error) return -1;
    if (cap == 0) return 0;
    if (!r->zstd) {
        size_t n = fread(dst, 1, cap, r->source);
        if (n == 0 && ferror(r->source)) { r->error = true; return -1; }
        if (n && !consumed_bytes(r, n)) return -1;
        return (ssize_t)n;
    }
    for (;;) {
        if (r->out_pos < r->out_len) {
            size_t n = r->out_len - r->out_pos;
            if (n > cap) n = cap;
            if (!consumed_bytes(r, n)) return -1;
            memcpy(dst, r->out + r->out_pos, n);
            r->out_pos += n;
            return (ssize_t)n;
        }
        if (r->frame_done) return 0;
        if (r->in_pos == r->in_len) {
            size_t got = fread(r->in, 1, sizeof r->in, r->source);
            if (ferror(r->source)) { r->error = true; return -1; }
            if (got == 0) { r->error = true; errno = EINVAL; return -1; }
            r->in_len = got;
            r->in_pos = 0;
        }
        ZSTD_inBuffer zin = { r->in, r->in_len, r->in_pos };
        ZSTD_outBuffer zout = { r->out, sizeof r->out, 0 };
        size_t result = ZSTD_decompressStream(r->ds, &zout, &zin);
        r->in_pos = zin.pos;
        if (ZSTD_isError(result)) { r->error = true; errno = EINVAL; return -1; }
        r->out_len = zout.pos;
        r->out_pos = 0;
        if (result == 0) r->frame_done = true;
    }
}

static ssize_t bytes_read(cg_stream_reader *r, unsigned char *dst, size_t cap) {
    if (r->error) return -1;
    if (cap == 0) return 0;
    if (r->prefix_pos < r->prefix_len) {
        size_t n = r->prefix_len - r->prefix_pos;
        if (n > cap) n = cap;
        memcpy(dst, r->prefix + r->prefix_pos, n);
        r->prefix_pos += n;
        return (ssize_t)n;
    }
    return encoded_read(r, dst, cap);
}

static bool read_exact(cg_stream_reader *r, unsigned char *dst, size_t n) {
    size_t offset = 0;
    while (offset < n) {
        ssize_t got = bytes_read(r, dst + offset, n - offset);
        if (got < 0) { r->error = true; return false; }
        if (got == 0) { r->error = true; errno = EINVAL; return false; }
        offset += (size_t)got;
    }
    return true;
}

static bool discard_bytes(cg_stream_reader *r, uint64_t n) {
    unsigned char sink[4096];
    if (n > r->max_decompressed) { r->error = true; errno = EFBIG; return false; }
    while (n) {
        size_t want = n < sizeof sink ? (size_t)n : sizeof sink;
        ssize_t got = bytes_read(r, sink, want);
        if (got < 0) { r->error = true; return false; }
        if (got == 0) { r->error = true; errno = EINVAL; return false; }
        n -= (uint64_t)got;
    }
    return true;
}

static bool tar_octal(const unsigned char *field, size_t n, uint64_t *value) {
    size_t i = 0;
    while (i < n && (field[i] == ' ' || field[i] == 0)) i++;
    uint64_t parsed = 0;
    bool any = false;
    while (i < n && field[i] >= '0' && field[i] <= '7') {
        unsigned digit = (unsigned)(field[i] - '0');
        if (parsed > (UINT64_MAX - digit) / 8) return false;
        parsed = parsed * 8 + digit;
        any = true;
        i++;
    }
    while (i < n && (field[i] == ' ' || field[i] == 0)) i++;
    if (!any || i != n) return false;
    *value = parsed;
    return true;
}

static bool tar_header_fields(const unsigned char h[CG_TAR_BLOCK], uint64_t *size,
                              unsigned char *type, char name[256]) {
    if (memcmp(h + 257, "ustar", 5) != 0) return false;
    uint64_t sum = 0, stored = 0;
    for (size_t i = 0; i < CG_TAR_BLOCK; i++)
        sum += (i >= 148 && i < 156) ? (uint64_t)' ' : (uint64_t)h[i];
    if (!tar_octal(h + 148, 8, &stored) || stored != sum) return false;
    if (!tar_octal(h + 124, 12, size)) return false;
    *type = h[156];
    size_t name_len = 0;
    while (name_len < 100 && h[name_len] != 0) name_len++;
    size_t prefix_len = 0;
    while (prefix_len < 155 && h[345 + prefix_len] != 0) prefix_len++;
    if (prefix_len) {
        if (prefix_len + 1 + name_len >= 256) return false;
        memcpy(name, h + 345, prefix_len);
        name[prefix_len] = '/';
        memcpy(name + prefix_len + 1, h, name_len);
        name[prefix_len + 1 + name_len] = 0;
    } else {
        if (name_len >= 256) return false;
        memcpy(name, h, name_len);
        name[name_len] = 0;
    }
    return true;
}

static bool tar_target_name(const char *name) {
    if (!name || !*name) return false;
    const char *slash = strrchr(name, '/');
    return strcmp(slash ? slash + 1 : name, "graph.qihse.jsonl") == 0;
}

static ssize_t payload_read(cg_stream_reader *r, unsigned char *dst, size_t cap) {
    if (r->error) return -1;
    if (!r->tar) return bytes_read(r, dst, cap);
    for (;;) {
        if (r->tar_in_payload) {
            if (r->tar_remaining == 0) {
                if (r->tar_pad && !discard_bytes(r, r->tar_pad)) return -1;
                r->tar_pad = 0;
                r->tar_in_payload = false;
                continue;
            }
            size_t want = cap;
            if (r->tar_remaining < (uint64_t)want) want = (size_t)r->tar_remaining;
            ssize_t got = bytes_read(r, dst, want);
            if (got <= 0) { r->error = true; errno = EINVAL; return -1; }
            r->tar_remaining -= (uint64_t)got;
            return got;
        }
        if (r->tar_done) return 0;
        unsigned char h[CG_TAR_BLOCK];
        if (!read_exact(r, h, sizeof h)) return -1;
        bool zero = true;
        for (size_t i = 0; i < sizeof h; i++) {
            if (h[i] != 0) { zero = false; break; }
        }
        if (zero) {
            r->tar_done = true;
            if (!r->tar_found) { r->error = true; errno = EINVAL; return -1; }
            return 0;
        }
        uint64_t size = 0;
        unsigned char type = 0;
        char name[256];
        if (!tar_header_fields(h, &size, &type, name) || size > r->max_decompressed) {
            r->error = true;
            errno = EINVAL;
            return -1;
        }
        uint64_t pad = (CG_TAR_BLOCK - (size % CG_TAR_BLOCK)) % CG_TAR_BLOCK;
        if (type == '0' || type == '\0') {
            if (tar_target_name(name)) {
                if (r->tar_found) { r->error = true; errno = EINVAL; return -1; }
                r->tar_found = true;
                r->tar_remaining = size;
                r->tar_pad = pad;
                r->tar_in_payload = true;
                continue;
            }
            if (!discard_bytes(r, size) || !discard_bytes(r, pad)) return -1;
            continue;
        }
        if (type == '5' || type == 'x' || type == 'g' || type == 'L') {
            if (!discard_bytes(r, size) || !discard_bytes(r, pad)) return -1;
            continue;
        }
        r->error = true;
        errno = EINVAL;
        return -1;
    }
}

static bool line_reserve(char **line, size_t *capacity, size_t need) {
    if (*line && *capacity >= need) return true;
    size_t next = *capacity ? *capacity : 1024;
    while (next < need) {
        if (next > SIZE_MAX / 2) { next = need; break; }
        next *= 2;
    }
    char *grown = realloc(*line, next);
    if (!grown) return false;
    *line = grown;
    *capacity = next;
    return true;
}

cg_stream_reader *cg_stream_open(FILE *source, uint64_t max_decompressed, size_t max_line) {
    if (!source || max_decompressed == 0 || max_line == 0) {
        errno = EINVAL;
        return NULL;
    }
    cg_stream_reader *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->source = source;
    r->max_decompressed = max_decompressed;
    r->max_line = max_line;
    unsigned char magic[4];
    size_t got = fread(magic, 1, sizeof magic, source);
    if (ferror(source) || fseeko(source, 0, SEEK_SET) != 0) { free(r); return NULL; }
    r->zstd = got == sizeof magic && magic[0] == 0x28 && magic[1] == 0xB5 &&
              magic[2] == 0x2F && magic[3] == 0xFD;
    if (r->zstd) {
        r->ds = ZSTD_createDStream();
        if (!r->ds || ZSTD_isError(ZSTD_initDStream(r->ds))) {
            if (r->ds) ZSTD_freeDStream(r->ds);
            free(r);
            errno = EINVAL;
            return NULL;
        }
    }
    while (r->prefix_len < sizeof r->prefix) {
        ssize_t n = encoded_read(r, r->prefix + r->prefix_len,
                                 sizeof r->prefix - r->prefix_len);
        if (n < 0) { cg_stream_close(r); return NULL; }
        if (n == 0) break;
        r->prefix_len += (size_t)n;
    }
    if (r->prefix_len == sizeof r->prefix && memcmp(r->prefix + 257, "ustar", 5) == 0) {
        uint64_t size = 0;
        unsigned char type = 0;
        char name[256];
        if (tar_header_fields(r->prefix, &size, &type, name)) r->tar = true;
    }
    return r;
}

bool cg_stream_encoded(const cg_stream_reader *reader) {
    return reader && (reader->zstd || reader->tar);
}

ssize_t cg_stream_getline(cg_stream_reader *r, char **line, size_t *capacity) {
    if (!r || !line || !capacity) return -1;
    size_t length = 0;
    for (;;) {
        if (r->buf_pos == r->buf_len) {
            ssize_t got = payload_read(r, r->buf, sizeof r->buf);
            if (got < 0) return -1;
            if (got == 0) {
                if (length == 0) return 0;
                if (!line_reserve(line, capacity, length + 1)) { r->error = true; return -1; }
                (*line)[length] = 0;
                return (ssize_t)length;
            }
            r->buf_len = (size_t)got;
            r->buf_pos = 0;
        }
        const unsigned char *start = r->buf + r->buf_pos;
        size_t available = r->buf_len - r->buf_pos;
        const unsigned char *newline = memchr(start, '\n', available);
        size_t take = newline ? (size_t)(newline - start) + 1 : available;
        if (length > r->max_line || take > r->max_line - length) {
            r->error = true;
            errno = EFBIG;
            return -2;
        }
        if (!line_reserve(line, capacity, length + take + 1)) {
            r->error = true;
            errno = ENOMEM;
            return -1;
        }
        memcpy(*line + length, start, take);
        length += take;
        r->buf_pos += take;
        (*line)[length] = 0;
        if (newline) return (ssize_t)length;
        if (length >= r->max_line) {
            r->error = true;
            errno = EFBIG;
            return -2;
        }
    }
}

void cg_stream_close(cg_stream_reader *r) {
    if (!r) return;
    if (r->ds) ZSTD_freeDStream(r->ds);
    free(r);
}

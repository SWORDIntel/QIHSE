#include "qihse_tracing.h"
#include <openssl/rand.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QIHSE_TRACE_MAX_SPANS 65536u
#define QIHSE_TRACE_MAX_TAGS 4096u
#define QIHSE_TRACE_MAX_JSON (16u * 1024u * 1024u)

/* Serialize span data updates and JSON serialization without changing the
 * public qihse_span_t structure's ABI. The tracer registry mutex, when used,
 * is always acquired before this lock; single-span setters use it alone. */
static pthread_mutex_t g_span_state_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static char* random_hex(size_t bytes) {
    static const char digits[] = "0123456789abcdef";
    uint8_t entropy[16];
    if (bytes == 0 || bytes > sizeof(entropy) ||
        RAND_bytes(entropy, (int)bytes) != 1)
        return NULL;
    char* hex = (char*)malloc(bytes * 2u + 1u);
    if (!hex) return NULL;
    for (size_t i = 0; i < bytes; i++) {
        hex[i * 2u] = digits[entropy[i] >> 4];
        hex[i * 2u + 1u] = digits[entropy[i] & 15u];
    }
    hex[bytes * 2u] = '\0';
    return hex;
}

qihse_tracer_t* qihse_tracer_create(void) {
    qihse_tracer_t* t = (qihse_tracer_t*)calloc(1, sizeof(*t));
    if (!t) return NULL;
    if (pthread_mutex_init(&t->lock, NULL) != 0) { free(t); return NULL; }
    t->enabled = 1;
    return t;
}

void qihse_tracer_destroy(qihse_tracer_t* tracer) {
    if (!tracer) return;
    pthread_mutex_lock(&tracer->lock);
    for (size_t i = 0; i < tracer->num_spans; i++)
        qihse_span_destroy(tracer->spans[i]);
    free(tracer->spans);
    pthread_mutex_unlock(&tracer->lock);
    pthread_mutex_destroy(&tracer->lock);
    free(tracer);
}

void qihse_tracer_set_enabled(qihse_tracer_t* tracer, int enabled) {
    if (!tracer) return;
    pthread_mutex_lock(&tracer->lock);
    tracer->enabled = !!enabled;
    pthread_mutex_unlock(&tracer->lock);
}

qihse_span_t* qihse_span_start(qihse_tracer_t* tracer,
                              const char* operation_name,
                              const char* parent_span_id) {
    if (!tracer || !operation_name) return NULL;
    pthread_mutex_lock(&tracer->lock);
    if (!tracer->enabled || tracer->num_spans >= QIHSE_TRACE_MAX_SPANS) {
        pthread_mutex_unlock(&tracer->lock);
        return NULL;
    }

    /* A local child inherits the same trace ID as its known parent.
     * Unknown parent IDs are not silently treated as new roots. Cross-process
     * trace context needs a separate, validated API before being accepted. */
    const char* parent_trace_id = NULL;
    if (parent_span_id) {
        for (size_t i = 0; i < tracer->num_spans; i++) {
            qihse_span_t* candidate = tracer->spans[i];
            if (candidate->span_id &&
                strcmp(candidate->span_id, parent_span_id) == 0) {
                parent_trace_id = candidate->trace_id;
                break;
            }
        }
        if (!parent_trace_id) {
            pthread_mutex_unlock(&tracer->lock);
            return NULL;
        }
    }

    qihse_span_t* span = (qihse_span_t*)calloc(1, sizeof(*span));
    if (!span) {
        pthread_mutex_unlock(&tracer->lock);
        return NULL;
    }
    span->operation_name = strdup(operation_name);
    span->trace_id = parent_trace_id ? strdup(parent_trace_id) : random_hex(16);
    span->span_id = random_hex(8);
    span->parent_span_id = parent_span_id ? strdup(parent_span_id) : NULL;
    span->start_time_ns = now_ns();
    if (!span->operation_name || !span->trace_id || !span->span_id ||
        (parent_span_id && !span->parent_span_id) || !span->start_time_ns) {
        pthread_mutex_unlock(&tracer->lock);
        qihse_span_destroy(span);
        return NULL;
    }

    if (tracer->num_spans >= tracer->cap) {
        size_t next = tracer->cap ? tracer->cap * 2u : 64u;
        if (next > QIHSE_TRACE_MAX_SPANS ||
            next > SIZE_MAX / sizeof(*tracer->spans)) {
            pthread_mutex_unlock(&tracer->lock);
            qihse_span_destroy(span);
            return NULL;
        }
        qihse_span_t** grown = (qihse_span_t**)realloc(
            tracer->spans, next * sizeof(*tracer->spans));
        if (!grown) {
            pthread_mutex_unlock(&tracer->lock);
            qihse_span_destroy(span);
            return NULL;
        }
        tracer->spans = grown;
        tracer->cap = next;
    }
    tracer->spans[tracer->num_spans++] = span;
    pthread_mutex_unlock(&tracer->lock);
    return span;
}

int qihse_span_finish(qihse_tracer_t* tracer, qihse_span_t* span) {
    if (!span) return -1;
    if (tracer) pthread_mutex_lock(&tracer->lock);
    pthread_mutex_lock(&g_span_state_lock);
    span->end_time_ns = now_ns();
    int result = span->end_time_ns ? 0 : -1;
    pthread_mutex_unlock(&g_span_state_lock);
    if (tracer) pthread_mutex_unlock(&tracer->lock);
    return result;
}

int qihse_span_set_tag(qihse_span_t* span, const char* key, const char* value) {
    if (!span || !key || !value) return -1;
    pthread_mutex_lock(&g_span_state_lock);
    if (span->num_tags >= QIHSE_TRACE_MAX_TAGS ||
        span->num_tags >= SIZE_MAX / sizeof(char*) - 1u) {
        pthread_mutex_unlock(&g_span_state_lock);
        return -1;
    }
    const size_t count = span->num_tags;
    char* k = strdup(key);
    char* v = strdup(value);
    if (!k || !v) {
        free(k); free(v);
        pthread_mutex_unlock(&g_span_state_lock);
        return -1;
    }

    /* Allocating both new arrays before publishing avoids the old bug:
     * a failed second realloc left the first pointer changed and then
     * wrote through NULL, corrupting the live span on memory pressure. */
    char** keys = (char**)malloc((count + 1u) * sizeof(*keys));
    char** vals = (char**)malloc((count + 1u) * sizeof(*vals));
    if (!keys || !vals) {
        free(keys); free(vals); free(k); free(v);
        pthread_mutex_unlock(&g_span_state_lock);
        return -1;
    }
    if (count) {
        memcpy(keys, span->tags_keys, count * sizeof(*keys));
        memcpy(vals, span->tags_values, count * sizeof(*vals));
    }
    keys[count] = k;
    vals[count] = v;
    free(span->tags_keys);
    free(span->tags_values);
    span->tags_keys = keys;
    span->tags_values = vals;
    span->num_tags++;
    pthread_mutex_unlock(&g_span_state_lock);
    return 0;
}

int qihse_span_set_status(qihse_span_t* span, int status) {
    if (!span) return -1;
    pthread_mutex_lock(&g_span_state_lock);
    span->status = status;
    pthread_mutex_unlock(&g_span_state_lock);
    return 0;
}

static uint64_t span_duration_unlocked(const qihse_span_t* span) {
    if (!span || !span->end_time_ns ||
        span->end_time_ns < span->start_time_ns) return 0;
    return span->end_time_ns - span->start_time_ns;
}

uint64_t qihse_span_duration_ns(const qihse_span_t* span) {
    pthread_mutex_lock(&g_span_state_lock);
    uint64_t duration = span_duration_unlocked(span);
    pthread_mutex_unlock(&g_span_state_lock);
    return duration;
}

void qihse_span_destroy(qihse_span_t* span) {
    if (!span) return;
    /* Only the owning tracer may destroy a registered live span. */
    pthread_mutex_lock(&g_span_state_lock);
    free(span->trace_id);
    free(span->span_id);
    free(span->parent_span_id);
    free(span->operation_name);
    for (size_t i = 0; i < span->num_tags; i++) {
        free(span->tags_keys[i]);
        free(span->tags_values[i]);
    }
    free(span->tags_keys);
    free(span->tags_values);
    free(span);
    pthread_mutex_unlock(&g_span_state_lock);
}

/* snprintf's return is the length that WOULD have been produced. The old
 * exporter added that amount to len even if the fixed-capacity write was
 * truncated, then passed cap-len (underflow) to subsequent writes. All
 * appends now reserve their exact capacity first, including JSON escaping. */
typedef struct {
    char* data;
    size_t len;
    size_t cap;
} json_buf_t;

static bool json_reserve(json_buf_t* b, size_t additional) {
    if (!b || b->len >= QIHSE_TRACE_MAX_JSON ||
        additional > QIHSE_TRACE_MAX_JSON - b->len - 1u) return false;
    size_t needed = b->len + additional + 1u;
    if (needed <= b->cap) return true;
    size_t cap = b->cap ? b->cap : 512u;
    while (cap < needed) {
        if (cap > QIHSE_TRACE_MAX_JSON / 2u) {
            cap = QIHSE_TRACE_MAX_JSON;
            break;
        }
        cap *= 2u;
    }
    if (cap < needed) return false;
    char* resized = (char*)realloc(b->data, cap);
    if (!resized) return false;
    b->data = resized;
    b->cap = cap;
    return true;
}

static bool json_byte(json_buf_t* b, char c) {
    if (!json_reserve(b, 1u)) return false;
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return true;
}

static bool json_literal(json_buf_t* b, const char* s) {
    size_t n = strlen(s);
    if (!json_reserve(b, n)) return false;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

static bool json_quoted(json_buf_t* b, const char* s) {
    static const char digits[] = "0123456789abcdef";
    if (!json_byte(b, '"')) return false;
    for (const unsigned char* p = (const unsigned char*)(s ? s : ""); *p; p++) {
        unsigned char ch = *p;
        if (ch == '"' || ch == '\\') {
            if (!json_reserve(b, 2u)) return false;
            b->data[b->len++] = '\\';
            b->data[b->len++] = (char)ch;
            b->data[b->len] = '\0';
        } else if (ch < 0x20u) {
            if (!json_reserve(b, 6u)) return false;
            b->data[b->len++] = '\\';
            b->data[b->len++] = 'u';
            b->data[b->len++] = '0';
            b->data[b->len++] = '0';
            b->data[b->len++] = digits[ch >> 4];
            b->data[b->len++] = digits[ch & 0x0fu];
            b->data[b->len] = '\0';
        } else {
            if (!json_byte(b, (char)ch)) return false;
        }
    }
    return json_byte(b, '"');
}

char* qihse_tracer_export_json(qihse_tracer_t* tracer) {
    if (!tracer) return NULL;
    json_buf_t b = {0};
    bool ok = true;
    pthread_mutex_lock(&tracer->lock);
    pthread_mutex_lock(&g_span_state_lock);
    ok = json_literal(&b, "{\"spans\":[");
    for (size_t i = 0; ok && i < tracer->num_spans; i++) {
        const qihse_span_t* s = tracer->spans[i];
        if (i > 0) ok = json_byte(&b, ',');
        ok = ok && json_literal(&b, "{\"trace_id\":") &&
             json_quoted(&b, s->trace_id) &&
             json_literal(&b, ",\"span_id\":") &&
             json_quoted(&b, s->span_id) &&
             json_literal(&b, ",\"parent\":") &&
             json_quoted(&b, s->parent_span_id) &&
             json_literal(&b, ",\"operation\":") &&
             json_quoted(&b, s->operation_name);
        if (!ok) break;
        char nums[160];
        int n = snprintf(nums, sizeof(nums),
            ",\"start\":%llu,\"duration_ns\":%llu,\"status\":%d,\"tags\":{",
            (unsigned long long)s->start_time_ns,
            (unsigned long long)span_duration_unlocked(s), s->status);
        if (n < 0 || (size_t)n >= sizeof(nums)) { ok = false; break; }
        ok = json_literal(&b, nums);
        for (size_t j = 0; ok && j < s->num_tags; j++) {
            if (j > 0) ok = json_byte(&b, ',');
            ok = ok && json_quoted(&b, s->tags_keys[j]) &&
                 json_byte(&b, ':') && json_quoted(&b, s->tags_values[j]);
        }
        ok = ok && json_literal(&b, "}}");
    }
    ok = ok && json_literal(&b, "]}");
    pthread_mutex_unlock(&g_span_state_lock);
    pthread_mutex_unlock(&tracer->lock);
    if (!ok) { free(b.data); return NULL; }
    return b.data;
}

size_t qihse_tracer_span_count(qihse_tracer_t* tracer) {
    if (!tracer) return 0;
    pthread_mutex_lock(&tracer->lock);
    size_t n = tracer->num_spans;
    pthread_mutex_unlock(&tracer->lock);
    return n;
}

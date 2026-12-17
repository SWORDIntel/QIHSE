#include "qihse_subscription.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* Internal structure for a subscription node */
typedef struct qihse_subscription_s {
    uint64_t sub_id;
    float* target_vector;
    size_t dimensions;
    float similarity_threshold;
    
    qihse_subscription_callback_t callback;
    void* user_data;
    
    struct qihse_subscription_s* next;
    struct qihse_subscription_s* retired_next;
    bool removed;
} qihse_subscription_t;

/* Internal structure for the registry */
struct qihse_subscription_registry_s {
    qihse_subscription_t* head;
    qihse_subscription_t* retired;
    uint64_t next_id;
    size_t dispatch_depth;
    bool destroy_pending;
};

static void free_subscriptions(qihse_subscription_t* current, bool retired) {
    while (current) {
        qihse_subscription_t* next = retired ? current->retired_next : current->next;
        free(current->target_vector);
        free(current);
        current = next;
    }
}

qihse_subscription_registry_t* qihse_subscription_registry_create(void) {
    qihse_subscription_registry_t* reg = (qihse_subscription_registry_t*)malloc(sizeof(qihse_subscription_registry_t));
    if (reg) {
        reg->head = NULL;
        reg->retired = NULL;
        reg->next_id = 1;
        reg->dispatch_depth = 0;
        reg->destroy_pending = false;
    }
    return reg;
}

void qihse_subscription_registry_destroy(qihse_subscription_registry_t* registry) {
    if (!registry) return;
    if (registry->dispatch_depth) {
        registry->destroy_pending = true;
        return;
    }
    free_subscriptions(registry->head, false);
    free_subscriptions(registry->retired, true);
    free(registry);
}

uint64_t qihse_subscription_register(
    qihse_subscription_registry_t* registry,
    const qihse_subscription_query_t* query,
    qihse_subscription_callback_t callback,
    void* user_data
) {
    if (!registry || registry->destroy_pending || !query || !query->target_vector || !callback ||
        query->dimensions == 0 || query->dimensions > SIZE_MAX / sizeof(float)) return 0;

    qihse_subscription_t* sub = (qihse_subscription_t*)malloc(sizeof(qihse_subscription_t));
    if (!sub) return 0;
    
    sub->sub_id = registry->next_id++;
    sub->retired_next = NULL;
    sub->removed = false;
    sub->dimensions = query->dimensions;
    sub->similarity_threshold = query->similarity_threshold;
    sub->callback = callback;
    sub->user_data = user_data;
    
    size_t bytes = query->dimensions * sizeof(float);
    sub->target_vector = (float*)malloc(bytes);
    if (!sub->target_vector) {
        free(sub);
        return 0;
    }
    memcpy(sub->target_vector, query->target_vector, bytes);
    
    /* Prepend to the linked list */
    sub->next = registry->head;
    registry->head = sub;
    
    return sub->sub_id;
}

bool qihse_subscription_unregister(
    qihse_subscription_registry_t* registry,
    uint64_t sub_id
) {
    if (!registry || registry->destroy_pending) return false;

    qihse_subscription_t** current = &registry->head;
    while (*current) {
        if ((*current)->sub_id == sub_id) {
            qihse_subscription_t* to_delete = *current;
            *current = (*current)->next;
            
            if (registry->dispatch_depth) {
                /* A callback may unregister this or a later node; keep traversal links valid. */
                to_delete->removed = true;
                to_delete->retired_next = registry->retired;
                registry->retired = to_delete;
            } else {
                free(to_delete->target_vector);
                free(to_delete);
            }
            return true;
        }
        current = &(*current)->next;
    }
    return false;
}

/* Helper function to compute cosine similarity */
static float compute_cosine_similarity(const float* v1, const float* v2, size_t dims) {
    float dot = 0.0f;
    float norm1 = 0.0f;
    float norm2 = 0.0f;
    
    for (size_t i = 0; i < dims; i++) {
        dot += v1[i] * v2[i];
        norm1 += v1[i] * v1[i];
        norm2 += v2[i] * v2[i];
    }
    
    if (norm1 == 0.0f || norm2 == 0.0f) {
        return 0.0f;
    }
    return dot / (sqrtf(norm1) * sqrtf(norm2));
}

void qihse_trigger_subscriptions(
    qihse_subscription_registry_t* registry,
    uint64_t vector_id,
    const float* vector_data,
    size_t dimensions
) {
    if (!registry || !vector_data || registry->destroy_pending) return;

    registry->dispatch_depth++;
    qihse_subscription_t* current = registry->head;
    while (current && !registry->destroy_pending) {
        if (!current->removed && current->dimensions == dimensions) {
            float similarity = compute_cosine_similarity(current->target_vector, vector_data, dimensions);
            if (similarity >= current->similarity_threshold) {
                current->callback(vector_id, vector_data, dimensions, current->user_data);
            }
        }
        current = current->next;
    }
    registry->dispatch_depth--;
    if (!registry->dispatch_depth) {
        if (registry->destroy_pending) {
            qihse_subscription_registry_destroy(registry);
        } else {
            free_subscriptions(registry->retired, true);
            registry->retired = NULL;
        }
    }
}

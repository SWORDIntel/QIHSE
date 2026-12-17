#include "qihse_subscription.h"
#include "qihse_plugin.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static qihse_subscription_registry_t *registry;
static uint64_t self_id;
static uint64_t other_id;
static unsigned self_calls;
static unsigned other_calls;

static void count_other(uint64_t id, const float *v, size_t dims, void *ctx) {
    (void)id; (void)v; (void)dims; (void)ctx;
    other_calls++;
}

static void unregister_self(uint64_t id, const float *v, size_t dims, void *ctx) {
    (void)id; (void)v; (void)dims; (void)ctx;
    self_calls++;
    assert(qihse_subscription_unregister(registry, self_id));
}

static void unregister_self_and_trigger(uint64_t id, const float *v, size_t dims, void *ctx) {
    (void)ctx;
    self_calls++;
    assert(qihse_subscription_unregister(registry, self_id));
    qihse_trigger_subscriptions(registry, id, v, dims);
}

static void unregister_other(uint64_t id, const float *v, size_t dims, void *ctx) {
    (void)id; (void)v; (void)dims; (void)ctx;
    self_calls++;
    assert(qihse_subscription_unregister(registry, other_id));
}

static void destroy_registry(uint64_t id, const float *v, size_t dims, void *ctx) {
    (void)id; (void)ctx;
    self_calls++;
    qihse_subscription_registry_destroy(registry);
    qihse_subscription_query_t q = {v, dims, 0.5f};
    assert(qihse_subscription_register(registry, &q, count_other, NULL) == 0);
}

static void test_callbacks(void) {
    float v = 1.0f;
    qihse_subscription_query_t q = {&v, 1, 0.5f};
    registry = qihse_subscription_registry_create();
    assert(registry);
    other_id = qihse_subscription_register(registry, &q, count_other, NULL);
    self_id = qihse_subscription_register(registry, &q, unregister_self, NULL);
    assert(self_id && other_id);
    qihse_trigger_subscriptions(registry, 1, &v, 1);
    assert(self_calls == 1 && other_calls == 1);
    qihse_trigger_subscriptions(registry, 1, &v, 1);
    assert(self_calls == 1 && other_calls == 2);
    qihse_subscription_registry_destroy(registry);

    self_calls = other_calls = 0;
    registry = qihse_subscription_registry_create();
    assert(registry);
    other_id = qihse_subscription_register(registry, &q, count_other, NULL);
    self_id = qihse_subscription_register(registry, &q, unregister_self_and_trigger, NULL);
    assert(self_id && other_id);
    qihse_trigger_subscriptions(registry, 1, &v, 1);
    assert(self_calls == 1 && other_calls == 2);
    qihse_subscription_registry_destroy(registry);

    self_calls = other_calls = 0;
    registry = qihse_subscription_registry_create();
    assert(registry);
    other_id = qihse_subscription_register(registry, &q, count_other, NULL);
    self_id = qihse_subscription_register(registry, &q, unregister_other, NULL);
    assert(self_id && other_id);
    qihse_trigger_subscriptions(registry, 1, &v, 1);
    assert(self_calls == 1 && other_calls == 0);
    assert(!qihse_subscription_unregister(registry, other_id));
    qihse_subscription_registry_destroy(registry);

    self_calls = other_calls = 0;
    registry = qihse_subscription_registry_create();
    assert(registry);
    other_id = qihse_subscription_register(registry, &q, count_other, NULL);
    self_id = qihse_subscription_register(registry, &q, destroy_registry, NULL);
    assert(self_id && other_id);
    qihse_trigger_subscriptions(registry, 1, &v, 1);
    assert(self_calls == 1 && other_calls == 0);
    /* The final dispatch freed registry; do not reuse it. */
}

static void test_dimensions(void) {
    float v = 1.0f;
    registry = qihse_subscription_registry_create();
    assert(registry);
    qihse_subscription_query_t q = {&v, SIZE_MAX / sizeof(float) + 1, 0.5f};
    assert(!qihse_subscription_register(registry, &q, count_other, NULL));
    q.dimensions = 0;
    assert(!qihse_subscription_register(registry, &q, count_other, NULL));
    q.dimensions = 1;
    assert(qihse_subscription_register(registry, &q, count_other, NULL));
    qihse_subscription_registry_destroy(registry);
}

static void test_plugin_discovery(void) {
    qihse_plugin_info_t info = {0};
    size_t count = 1;
    assert(qihse_plugin_get_info("unused.so", &info) == QIHSE_ERROR_NOT_IMPLEMENTED);
    assert(qihse_plugin_get_info(NULL, &info) == QIHSE_ERROR_INVALID_ARGUMENT);
    assert(qihse_plugin_get_info("unused.so", NULL) == QIHSE_ERROR_INVALID_ARGUMENT);
    assert(qihse_plugin_list_directory("unused", &info, &count) == QIHSE_ERROR_NOT_IMPLEMENTED);
    assert(qihse_plugin_list_directory(NULL, &info, &count) == QIHSE_ERROR_INVALID_ARGUMENT);
}

int main(void) {
    test_callbacks();
    test_dimensions();
    test_plugin_discovery();
    puts("subscription and plugin ABI tests passed");
    return 0;
}

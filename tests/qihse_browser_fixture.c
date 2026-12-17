/*
 * qihse_browser_fixture.c — the C half of the browser negative-auth test.
 *
 * AGENTS.md invariant 3 requires every new externally reachable
 * data-access surface to ship a low-clearance/high-data negative test in
 * CI.  The browser's reachable surface is the HTTP bridge; this fixture
 * provides the data plane it talks to:
 *
 *   - an in-process RESP server on loopback (auth required),
 *   - a low-clearance ANALYST principal (classification 2),
 *   - classified keys above that clearance (classification 3/4) plus
 *     unclassified controls,
 *
 * and then execs the HTTP-assertion runner against the bridge pointed at this
 * fixture, asserting that the ANALYST session can neither list nor fetch the
 * classified keys and that FEDERATION.* surfaces render NOPERM instead of
 * leaking.  By default that runner is python/tests/test_browser_negative_auth.py
 * (the Python bridge); QIHSE_BROWSER_TEST_RUNNER names another adapter's
 * runner (the Rust bridge's qihse_browser_negative), which receives the same
 * principals, data and `--port <bound>` argument. The Rust runner's `--v1`
 * mode exercises the separately versioned operations adapter; the fixture
 * includes a same-clearance SCI-only sentinel for compartment isolation.
 *
 * C owns the principals (user creation is C-API only); the runner owns the
 * HTTP assertions against the actual adapter under test.
 */

#include "qihse_auth.h"
#include "qihse_kv_store.h"
#include "qihse_federation.h"
#include "qihse_vector_db.h"
#include "qihse_resp_wire.h"
#include "qihse_audit.h"

#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEFAULT_PORT 7390

static const char* OPERATOR_PASS = "FixtureOpPass1!";
static const char* ANALYST_NAME  = "fixture_analyst";
static const char* ANALYST_PASS  = "AnalystPass123!";
static const char* TENANT_NAME   = "fixture_tenant";
static const char* TENANT_PASS   = "TenantPass1234!";
static const char* OTHER_TENANT_NAME = "fixture_other_tenant";
static const char* OTHER_TENANT_PASS = "OtherTenantPass1234!";
static const char* PEER_NAME     = "fixture_peer_operator";
static const char* PEER_PASS     = "PeerOperatorPass1!";

int main(int argc, char** argv) {
    uint16_t port = DEFAULT_PORT;
    if (argc > 1) port = (uint16_t)atoi(argv[1]);

    /* Per-test audit/chain and federation identity isolation. */
    char qdd[] = "build/qihse_browser_fixture_XXXXXX";
    assert(mkdtemp(qdd) != NULL);
    assert(setenv("QIHSE_DATA_DIR", qdd, 1) == 0);

    assert(qihse_auth_init());
    qihse_user_t* op = qihse_auth_get_user(0);
    assert(op != NULL);
    assert(qihse_auth_bootstrap_operator(OPERATOR_PASS));

    /* Low-clearance principal: ANALYST role, classification 2, no SCI.
     * create_user auto-names it User_<id>; give it a wire-authable name.
     * System-domain: exercises the CLASSIFICATION gates through the
     * bridge (must see pub:*, never sec:*). */
    qihse_user_t* analyst = qihse_auth_create_user(
        op, 6001, QIHSE_ROLE_ANALYST, 2, 0x0000, ANALYST_PASS, false);
    assert(analyst != NULL);
    assert(qihse_auth_modify_user(op, 6001, ANALYST_NAME, NULL, -1, -1, -1, -1));

    /* Tenant-scoped principal: exercises the FEDERATION system-domain
     * gate through the bridge (FEDERATION.* must render NOPERM). */
    qihse_user_t* tenant_analyst = qihse_auth_create_tenant_user(
        op, 77, 6002, QIHSE_ROLE_ANALYST, 0, 0x0000, TENANT_PASS, false);
    assert(tenant_analyst != NULL);
    assert(qihse_auth_modify_user(op, 6002, TENANT_NAME, NULL, -1, -1, -1, -1));
    qihse_user_t* other_tenant = qihse_auth_create_tenant_user(
        op, 78, 6004, QIHSE_ROLE_ANALYST, 0, 0x0000, OTHER_TENANT_PASS, false);
    assert(other_tenant != NULL);
    assert(qihse_auth_modify_user(op, 6004, OTHER_TENANT_NAME, NULL, -1, -1, -1, -1));

    /* Same scope as the lease holder but a distinct identity: holder checks
     * must deny it independently of the analyst's missing LEASE_WRITE scope. */
    qihse_user_t* peer = qihse_auth_create_user(
        op, 6003, QIHSE_ROLE_OPERATOR, 4, 0, PEER_PASS, false);
    assert(peer != NULL);
    assert(qihse_auth_modify_user(op, 6003, PEER_NAME, NULL, -1, -1, -1, -1));

    qihse_kv_store_t* store = qihse_kv_store_create();
    assert(store != NULL);
    qihse_vector_db_t vdb = qihse_vector_db_create(QIHSE_VECTOR_DB_INMEMORY, NULL, NULL);
    assert(vdb != NULL);

    /* Unclassified controls the analyst CAN see... */
    assert(qihse_kv_set_user(store, "pub:welcome", "hello analyst", 0, 0, op));
    assert(qihse_kv_set_user(store, "pub:status", "all systems nominal", 0, 0, op));
    /* RESP scopes tenant principals to t:<tenant>/; the owning principal
     * positively reads this record, while tenant 78 must be denied. */
    assert(qihse_kv_set_user(store, "t:77/private", "TENANT-PRIVATE-6412", 0, 0, tenant_analyst));
    /* ...and classified data far above clearance 2 that MUST be invisible
     * through any browser surface (invariant 1 + 3).  The sentinel values
     * are grepped for in the HTTP responses by the Python test. */
    assert(qihse_kv_set_user(store, "sec:natsec-brief",
                             "TOP SECRET payload SENTINEL-VALUE-9174", 4, 0, op));
    assert(qihse_kv_set_user(store, "sec:codeword-roster",
                             "SECRET roster SENTINEL-VALUE-5309", 3, 0x0004, op));
    /* Same clearance as the analyst: denied solely by missing SCI 0x0004. */
    assert(qihse_kv_set_user(store, "sec:sci-only",
                             "SCI payload SENTINEL-VALUE-6248", 2, 0x0004, op));
    char* protected = qihse_kv_get_user(store, "sec:natsec-brief", op);
    assert(protected && strcmp(protected, "TOP SECRET payload SENTINEL-VALUE-9174") == 0);
    free(protected);
    assert(qihse_kv_get_user(store, "sec:natsec-brief", analyst) == NULL);
    protected = qihse_kv_get_user(store, "sec:sci-only", op);
    assert(protected && strcmp(protected, "SCI payload SENTINEL-VALUE-6248") == 0);
    free(protected);
    assert(qihse_kv_get_user(store, "sec:sci-only", analyst) == NULL);
    /* Same key the Python thermal publisher uses: RESP GET must filter its
     * protected observation under the requesting browser session. */
    assert(qihse_kv_set_user(store, "citadel/thermal/nodes/t420/observed",
                             "SENTINEL-VALUE-9174", 4, 0x0004, op));

    /* The HTTP NS.PAGE test proves these protected records exist through an
     * authenticated operator page before checking the analyst's exclusion. */
    const char* namespace_value = "0\t00000000-0000-0000-0000-000000000000\t1";
    for (unsigned i = 0; i < 70u; i++) {
        char name[32];
        snprintf(name, sizeof name, "fedns:ns-page-%03u", i);
        assert(qihse_kv_set_user(store, name, namespace_value, 0u, 0u, op));
    }
    assert(qihse_kv_set_user(store, "fedns:secret-classified", namespace_value, 4u, 0u, op));
    assert(qihse_kv_set_user(store, "fedns:secret-sci", namespace_value, 2u, 0x0004u, op));

    /* Hash fields are independent classified KV records. Visible members
     * straddle pages; hidden members exercise clearance and SCI at HSCAN. */
    assert(qihse_kv_set_user(store, "__h__:pub:hash:a", "visible-one", 0, 0, op));
    assert(qihse_kv_set_user(store, "__h__:pub:hash:b", "SENTINEL-VALUE-9174", 4, 0, op));
    assert(qihse_kv_set_user(store, "__h__:pub:hash:c", "visible-two", 0, 0, op));
    assert(qihse_kv_set_user(store, "__h__:pub:hash:d", "SENTINEL-VALUE-6248", 2, 0x0004, op));
    assert(qihse_kv_set_user(store, "__h__:sec:hash:classified", "SENTINEL-VALUE-5309", 4, 0, op));
    assert(qihse_kv_set_user(store, "__h__:sec:hash:sci", "SENTINEL-VALUE-6248", 2, 0x0004, op));
    char* oversized_hash_value = malloc(65537u);
    assert(oversized_hash_value != NULL);
    memset(oversized_hash_value, 'x', 65536u);
    oversized_hash_value[65536] = '\0';
    assert(qihse_kv_set_user(store, "__h__:pub:large:a", oversized_hash_value, 0, 0, op));
    free(oversized_hash_value);

    /* Lists carry a single label on their entire serialized KV value. The
     * Rust fixture seeds pub:list with RPUSH; these protected list values
     * must remain invisible to the analyst, including under a public prefix. */
    assert(qihse_kv_set_user(store, "__list__:sec:list", "SENTINEL-VALUE-9174", 4, 0, op));
    assert(qihse_kv_set_user(store, "__list__:pub:protected-list", "SENTINEL-VALUE-6248", 2, 0x0004, op));

    /* Set members are individually classified KV keys, not a public list. */
    assert(qihse_kv_set_user(store, "__s__:pub:set:SENTINEL-VALUE-9174", "1", 4, 0, op));
    assert(qihse_kv_set_user(store, "__s__:pub:set:SENTINEL-VALUE-6248", "1", 2, 0x0004, op));
    assert(qihse_kv_set_user(store, "__s__:sec:set:SENTINEL-VALUE-9174", "1", 4, 0, op));
    assert(qihse_kv_set_user(store, "__s__:sec:set:SENTINEL-VALUE-6248", "1", 2, 0x0004, op));

    /* Sorted-set members carry their own label even when scores are public text. */
    assert(qihse_kv_set_user(store, "__z__:pub:zset:SENTINEL-VALUE-9174", "1", 4, 0, op));
    assert(qihse_kv_set_user(store, "__z__:pub:zset:SENTINEL-VALUE-6248", "1", 2, 0x0004, op));
    assert(qihse_kv_set_user(store, "__z__:sec:zset:SENTINEL-VALUE-9174", "1", 4, 0, op));
    assert(qihse_kv_set_user(store, "__z__:sec:zset:SENTINEL-VALUE-6248", "1", 2, 0x0004, op));

    /* Seed one otherwise valid lease held by the low-clearance analyst. The
     * engine acquire API is used here to model a previously granted holder;
     * RESP still denies new lease acquisition without LEASE_WRITE. The v1
     * runner verifies holder-only renew/release without a coarse role gate. */
    qihse_federation_lease_t request = {0};
    qihse_federation_lease_t analyst_lease = {0};
    assert(qihse_uuid_parse("11111111-2222-4333-8444-555555555555",
                            &request.lease_id));
    assert(qihse_uuid_parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                            &request.request_id));
    assert(qihse_uuid_parse("12345678-1234-4234-8234-123456789abc",
                            &request.owner_node));
    snprintf(request.namespace_name, sizeof(request.namespace_name), "d9-lease");
    snprintf(request.resource_id, sizeof(request.resource_id), "analyst-resource");
    request.fencing_epoch = 1;
    assert(qihse_federation_lease_acquire(store, analyst, &request, &analyst_lease));
    assert(analyst_lease.has_holder && analyst_lease.holder_user_id == 6001);

    qihse_resp_server_config_t config;
    qihse_resp_server_config_init(&config);
    config.store = store;
    config.vdb = vdb;
    config.port = port;
    config.bind_address = "127.0.0.1";
    config.advertise_address = "127.0.0.1";
    config.auth_required = true;
    config.federation_key_directory = qdd;
    config.enable_task_queue = false;
    config.enable_task_workers = false;
    config.enable_task_scheduler = false;
    /* The BUS introspection positive test needs a real loopback cluster bus. */
    int bus_socket = socket(AF_INET, SOCK_DGRAM, 0);
    assert(bus_socket >= 0);
    struct sockaddr_in bus_address = {0};
    bus_address.sin_family = AF_INET;
    bus_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(bus_socket, (struct sockaddr*)&bus_address, sizeof(bus_address)) == 0);
    socklen_t bus_address_len = sizeof(bus_address);
    assert(getsockname(bus_socket, (struct sockaddr*)&bus_address, &bus_address_len) == 0);
    config.bus_port = ntohs(bus_address.sin_port);
    close(bus_socket);
    config.enable_bus = true;

    qihse_resp_server_t* server = qihse_resp_server_create(&config);
    if (!server) {
        fprintf(stderr, "[fixture] server create failed (port %u busy?)\n", port);
        return 1;
    }
    assert(qihse_resp_server_start(server));
    printf("[fixture] RESP on 127.0.0.1:%u (auth required); "
           "analyst=%s clearance=2; classified keys seeded\n",
           qihse_resp_server_port(server), ANALYST_NAME);
    fflush(stdout);

    /* Hand the port the server actually bound (0 = ephemeral). */
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", qihse_resp_server_port(server));

    char py_path[] = "python/tests/test_browser_negative_auth.py";
    char* child_argv[8] = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL};
    int child_argc = 0;
    const char* runner = getenv("QIHSE_BROWSER_TEST_RUNNER");
    if (runner && runner[0]) {
        /* Another adapter's runner: whitespace-split command (max 5 words);
         * the fixture still appends --port <bound>. */
        char* split = strdup(runner);
        if (!split) return 1;
        for (char* tok = strtok(split, " \t"); tok && child_argc < 5;
             tok = strtok(NULL, " \t"))
            child_argv[child_argc++] = tok;
    } else {
        child_argv[child_argc++] = (char*)"python3";
        child_argv[child_argc++] = py_path;
    }
    child_argv[child_argc++] = (char*)"--port";
    child_argv[child_argc++] = port_str;
    child_argv[child_argc] = NULL;

    setenv("PYTHONPATH", "python", 1);
    setenv("LD_LIBRARY_PATH", ".", 1);

    pid_t pid = fork();
    if (pid == 0) {
        execvp(child_argv[0], child_argv);
        perror("execvp runner");
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);

    qihse_resp_server_stop(server);
    qihse_resp_server_destroy(server);
    qihse_audit_shutdown();

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("[PASS] browser negative-auth (fixture + bridge asserts)\n");
        return 0;
    }
    fprintf(stderr, "[FAIL] bridge runner exited status=%d\n",
            WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 1;
}

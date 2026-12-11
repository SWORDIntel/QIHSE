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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEFAULT_PORT 7390

static const char* OPERATOR_PASS = "FixtureOpPass1!";
static const char* ANALYST_NAME  = "fixture_analyst";
static const char* ANALYST_PASS  = "AnalystPass123!";
static const char* TENANT_NAME   = "fixture_tenant";
static const char* TENANT_PASS   = "TenantPass1234!";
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

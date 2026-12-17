/* Real QKP RESP server fixture for the Rust client's low-clearance negative.
 * The test owns this process and supplies fresh local key/data directories. */
#include "qihse_auth.h"
#include "qihse_kv_store.h"
#include "qihse_resp_wire.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const char *server_dir = argv[1], *client_pub = argv[2];
    if (setenv("QIHSE_DATA_DIR", argv[3], 1)) return 2;
    char server_pub[1024], server_dsa[1024], server_kem[1024], server_kem_pub[1024];
    if (snprintf(server_pub, sizeof server_pub, "%s/qihse_dsa_pub.pem", server_dir) >= (int)sizeof server_pub ||
        snprintf(server_dsa, sizeof server_dsa, "%s/qihse_dsa_key.pem", server_dir) >= (int)sizeof server_dsa ||
        snprintf(server_kem, sizeof server_kem, "%s/qihse_kem_key.pem", server_dir) >= (int)sizeof server_kem ||
        snprintf(server_kem_pub, sizeof server_kem_pub, "%s/qihse_kem_pub.pem", server_dir) >= (int)sizeof server_kem_pub)
        return 2;
    assert(qihse_auth_init());
    assert(qihse_auth_bootstrap_operator("RustQkpPass1234!"));
    qihse_user_t *operator = qihse_auth_get_user(0);
    assert(operator);
    assert(qihse_auth_create_user(operator, 8304, QIHSE_ROLE_ANALYST, 1, 0,
                                  "LowRustQkpPass123!", false));
    assert(qihse_auth_modify_user(operator, 8304, "rust_qkp_low", NULL, -1, -1, -1, -1));
    assert(qihse_auth_create_tenant_user(operator, 77, 8305, QIHSE_ROLE_ANALYST, 1, 0,
                                         "TenantRustQkpPass123!", false));
    assert(qihse_auth_modify_user(operator, 8305, "rust_qkp_tenant", NULL, -1, -1, -1, -1));
    qihse_kv_store_t *store = qihse_kv_store_create();
    assert(store && qihse_kv_set_user(store, "rust:qkp:secret", "RUST-QKP-HIGH-SECRET", 5, 0, operator));
    assert(qihse_kv_set_user(store, "rust:qkp:sci", "RUST-QKP-SCI-SECRET", 0, 2, operator));
    const char *trusted[] = {server_pub, client_pub};
    qihse_resp_server_config_t config;
    qihse_resp_server_config_init(&config);
    config.store = store;
    config.port = 0;
    config.auth_required = true;
    config.enable_bus = true;
    config.pqc.require = true;
    config.pqc.dsa_key_path = server_dsa;
    config.pqc.kem_key_path = server_kem;
    config.pqc.kem_pub_path = server_kem_pub;
    config.pqc.trusted_pubs = trusted;
    config.pqc.trusted_count = 2;
    config.pqc.node_id = "rust-test-server";
    qihse_resp_server_t *server = qihse_resp_server_create(&config);
    assert(server && qihse_resp_server_start(server));
    printf("%u\n", qihse_resp_server_port(server));
    fflush(stdout);
    (void)getchar(); /* parent owns the pipe; EOF terminates this fixture */
    qihse_resp_server_stop(server);
    qihse_resp_server_destroy(server);
    qihse_kv_store_destroy(store);
    return 0;
}

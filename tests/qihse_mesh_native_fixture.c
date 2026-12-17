/* Disposable in-process native context for the Rust federation link test.
 * Reuse the real C transport fixture's CA/enrollment setup, never production keys. */
#define QIHSE_MESH_NATIVE_FIXTURE
#include "test_federation_transport.c"
#include "core/qihse_audit.h"
#include <ftw.h>
#include <openssl/pem.h>

static test_node_t bridge_server;

static int fixture_remove(const char* path, const struct stat* st, int type, struct FTW* ftw) {
    (void)st; (void)type; (void)ftw;
    return remove(path);
}

bool qihse_mesh_fixture_revoke_server(void) {
    return qihse_federation_node_revoke(g_store, g_op, &bridge_server.id.node_id);
}

static bool fixture_expire_certificate(const char* ca_key, test_node_t* node) {
    BIO* in = BIO_new_mem_buf(node->cert, -1);
    X509* cert = in ? PEM_read_bio_X509(in, NULL, NULL, NULL) : NULL;
    if (in) BIO_free(in);
    FILE* f = fopen(ca_key, "rb");
    EVP_PKEY* key = f ? PEM_read_PrivateKey(f, NULL, NULL, NULL) : NULL;
    if (f) fclose(f);
    bool ok = cert && key &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -7200) &&
        X509_gmtime_adj(X509_getm_notAfter(cert), -3600) &&
        X509_sign(cert, key, NULL) > 0;
    BIO* out = ok ? BIO_new(BIO_s_mem()) : NULL;
    ok = out && PEM_write_bio_X509(out, cert) == 1;
    if (ok) {
        char* pem = NULL;
        long len = BIO_get_mem_data(out, &pem);
        ok = len > 0 && (size_t)len < sizeof(node->cert);
        if (ok) { memcpy(node->cert, pem, (size_t)len); node->cert[len] = '\0'; }
    }
    if (out) BIO_free(out);
    if (key) EVP_PKEY_free(key);
    if (cert) X509_free(cert);
    return ok;
}

typedef int (*rust_probe_t)(void*, const char*, uint16_t, const uint8_t*,
                            const uint8_t*, int);

typedef struct {
    accept_arg_t accepted;
    qihse_uuid_t client_id;
    int mode;
    int control_result;
} control_accept_t;

static void* accept_control(void* arg) {
    control_accept_t* a = arg;
    accept_once(&a->accepted);
    if (!a->accepted.session) return NULL;
    if (a->mode == 10) return NULL; /* client revokes before HELLO */
    uint8_t frame[QIHSE_FED_CONTROL_MAX_FRAME];
    size_t length = 0;
    qihse_fed_frame_result_t status = qihse_federation_tls_control_read(
        a->accepted.session, frame, sizeof(frame), &length, 10000);
    if (status != QIHSE_FED_FRAME_OK || length != 108 ||
        frame[5] != 1 || memcmp(frame + 44, a->client_id.bytes, 16) ||
        memcmp(frame + 60, bridge_server.id.node_id.bytes, 16)) {
        fprintf(stderr, "control mode %d read status %d length %zu kind %d\n",
                a->mode, status, length, length ? frame[5] : -1);
        a->control_result = 1;
        return NULL;
    }
    if (a->mode == 11) return NULL; /* authenticated peer remains idle: ACK deadline */
    if (a->mode == 9) {
        qihse_federation_tls_session_destroy(a->accepted.session);
        a->accepted.session = NULL;
        return NULL;
    }
    frame[5] = 2; /* HELLO_ACK on the same accepted TLS session */
    memcpy(frame + 44, bridge_server.id.node_id.bytes, 16);
    memcpy(frame + 60, a->client_id.bytes, 16);
    if (a->mode == 7) frame[44] ^= 1; /* spoof sender despite valid TLS */
    if (a->mode == 8) frame[92] ^= 1; /* challenge mismatch */
    status = qihse_federation_tls_control_write(a->accepted.session, frame, length, 10000);
    if (status != QIHSE_FED_FRAME_OK) {
        fprintf(stderr, "control mode %d write status %d\n", a->mode, status);
        a->control_result = 2;
    }
    return NULL;
}

/* mode: accepted, unknown enrollment, revoked enrollment, self identity,
 * live recheck, expired signed certificate, acknowledged HELLO, spoofed ACK
 * sender, wrong challenge, early close, revocation before HELLO, silent ACK timeout.
 * Only the test build permits
 * loopback candidates; no interface reachable from the LAN is used. */
int qihse_mesh_fixture_run(rust_probe_t probe) {
    const char* address = "127.0.0.1";
    if (!probe) return 1;
    char root[] = "target/mesh_native_XXXXXX";
    if (!mkdtemp(root)) return 2;
    char keys[512], ca_dir[512], ca_key[1024];
    snprintf(keys, sizeof(keys), "%s/keys", root);
    snprintf(ca_dir, sizeof(ca_dir), "%s/ca", root);
    snprintf(ca_key, sizeof(ca_key), "%s/federation-ca.key", ca_dir);
    if (mkdir(keys, 0700) || mkdir(ca_dir, 0700) || setenv("QIHSE_DATA_DIR", root, 1)) return 3;
    if (!qihse_auth_init()) return 4;
    if (!qihse_auth_bootstrap_operator("MeshFixture-Only-2671!")) {
        setenv("QIHSE_OPERATOR_PASSWORD", "MeshFixture-Only-2671!", 1);
        if (!qihse_auth_init()) return 4;
    }
    g_op = qihse_auth_get_user(0);
    g_store = qihse_kv_store_create();
    if (!g_op || !g_store) return 5;
    qihse_federation_ca_t ca;
    if (!qihse_federation_ca_create(ca_dir, QIHSE_SIG_ML_DSA_87, &ca)) return 6;
    for (int mode = 0; mode < 12; ++mode) {
        char server_name[32], client_name[32];
        snprintf(server_name, sizeof(server_name), "mesh-server-%d", mode);
        snprintf(client_name, sizeof(client_name), "mesh-client-%d", mode);
        make_node(keys, &ca, ca_key, server_name, QIHSE_RTRUST_TRUSTED,
                  mode != 1, &bridge_server);
        test_node_t client;
        make_node(keys, &ca, ca_key, client_name, QIHSE_RTRUST_TRUSTED, true, &client);
        if (mode == 2 && !qihse_mesh_fixture_revoke_server()) return 7;
        if (mode == 5) {
            qihse_federation_tls_server_destroy(bridge_server.tls);
            if (!fixture_expire_certificate(ca_key, &bridge_server)) return 8;
            bridge_server.tls = qihse_federation_tls_server_create(
                &ca, bridge_server.cert, bridge_server.id.key_handle, g_store, g_op);
            if (!bridge_server.tls) return 9;
        }
        qihse_fed_listener_t* listener = qihse_federation_listener_open(bridge_server.tls,
                                                                          address, 0);
        if (!listener) return 10;
        control_accept_t control = { .accepted.listener = listener,
                                     .client_id = client.id.node_id, .mode = mode };
        accept_arg_t* accepted = &control.accepted;
        pthread_t thread;
        if (pthread_create(&thread, NULL,
                           mode >= 6 ? accept_control : accept_once,
                           mode >= 6 ? (void*)&control : (void*)accepted) != 0) return 11;
        struct timespec begin, end;
        clock_gettime(CLOCK_MONOTONIC, &begin);
        int result = probe(client.tls, address, qihse_federation_listener_port(listener),
                           bridge_server.id.node_id.bytes, client.id.node_id.bytes, mode);
        pthread_join(thread, NULL);
        clock_gettime(CLOCK_MONOTONIC, &end);
        long elapsed_ms = (end.tv_sec - begin.tv_sec) * 1000L +
                          (end.tv_nsec - begin.tv_nsec) / 1000000L;
        if (accepted->session) qihse_federation_tls_session_destroy(accepted->session);
        qihse_federation_listener_close(listener);
        qihse_federation_tls_server_destroy(client.tls);
        qihse_federation_tls_server_destroy(bridge_server.tls);
        /* shortcut: 25s ceiling for handshake + bounded frame I/O; profile slow CI before raising. */
        if (elapsed_ms >= 25000 || result != 0 || control.control_result != 0) {
            fprintf(stderr, "native fixture mode %d result %d control %d elapsed %ld failure, artifacts: %s\n",
                    mode, result, control.control_result, elapsed_ms, root);
            return elapsed_ms >= 25000 ? 40 + mode : 20 + mode;
        }
        /* The server accepts our enrolled client in positive cases; a client
         * rejecting the server may terminate TLS before the server finishes. */
        qihse_peer_verdict_t expected = (mode == 1 || mode == 2 || mode == 5)
            ? QIHSE_PEER_REJECT_UNTRUSTED : QIHSE_PEER_ACCEPT;
        if (accepted->verdict != expected) {
            fprintf(stderr, "native fixture mode %d verdict %d, artifacts: %s\n",
                    mode, accepted->verdict, root);
            return 100 + mode * 10 + accepted->verdict;
        }
    }
    qihse_kv_store_destroy(g_store);
    qihse_audit_shutdown();
    return nftw(root, fixture_remove, 16, FTW_DEPTH | FTW_PHYS) == 0 ? 0 : 12;
}

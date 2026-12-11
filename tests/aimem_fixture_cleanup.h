#ifndef QIHSE_TEST_AIMEM_FIXTURE_CLEANUP_H
#define QIHSE_TEST_AIMEM_FIXTURE_CLEANUP_H

#include "qihse_audit.h"
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define QIHSE_TEST_FIXTURE_DIR "./build/test-fixtures"
#define QIHSE_TEST_FIXTURE(prefix) QIHSE_TEST_FIXTURE_DIR "/" prefix "XXXXXX"

static inline char* qihse_test_fixture_create(char* path) {
    if (mkdir("./build", 0700) != 0 && errno != EEXIST) return NULL;
    if (mkdir(QIHSE_TEST_FIXTURE_DIR, 0700) != 0) {
        if (errno != EEXIST) return NULL;
        struct stat st;
        if (lstat(QIHSE_TEST_FIXTURE_DIR, &st) != 0) return NULL;
        if (!S_ISDIR(st.st_mode)) { errno = ENOTDIR; return NULL; }
    }
    return mkdtemp(path);
}

static int aimem_fixture_remove_entry(const char* path, const struct stat* st,
                                      int flag, struct FTW* walk) {
    (void)st;
    (void)walk;
    return flag == FTW_D || flag == FTW_DP ? rmdir(path) : unlink(path);
}

static inline void qihse_test_fixture_remove(const char* root) {
    assert(nftw(root, aimem_fixture_remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

static inline void aimem_fixture_cleanup(const char* root) {
    qihse_audit_shutdown();
    qihse_test_fixture_remove(root);
}

#endif

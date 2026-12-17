/* SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * C smoke test for rvault-ffi: links the release staticlib
 * (target/release/librvault_ffi.a) against the committed header
 * (crates/rvault-ffi/include/rvault_ffi.h) and drives the C ABI end-to-end:
 *
 *   rvault_create -> rvault_add_login -> rvault_get -> rvault_string_free x2
 *   -> rvault_free
 *
 * This proves the header + static lib are consumable by a plain C program,
 * not just by the Rust test suite. Every return code is checked; every
 * allocation the library hands back is freed. Prints "SMOKE OK" and exits 0
 * on success; prints a diagnostic and exits non-zero on any failure.
 *
 * No secret value is printed: only presence/absence checks and rc's are
 * logged.
 */

#include "rvault_ffi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* On any failure path below (fail() or an inline "SMOKE FAIL" + return) we
 * deliberately do NOT free every already-acquired allocation/handle before
 * exiting: the process is about to terminate, the OS reclaims everything,
 * and diagnosing the failure is more valuable than a leak-free abort. The
 * "free everything" contract this test is verifying (rvault_string_free x2
 * + rvault_free) applies to the SUCCESS path only, mirroring how a real
 * caller only needs to worry about handle/allocation hygiene when it keeps
 * running. */
static void fail(const char *step, int32_t rc) {
    fprintf(stderr, "SMOKE FAIL: %s (rc=%d, last_error=%s)\n", step, (int)rc,
            rvault_last_error());
    exit(1);
}

int main(void) {
    /* Unique, unpredictable temp vault path: mkdtemp a private (mode 0700)
     * directory under the system temp dir, then use a fixed filename inside
     * it. This is safe on a shared multi-user host — unlike a
     * pid/timestamp-derived name in a world-writable temp dir, the
     * directory name is unguessable and not symlink-attackable, and the
     * 0700 mode keeps other local users out. */
    char dir_template[512];
    const char *tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = "/tmp";
    }
    snprintf(dir_template, sizeof(dir_template), "%s/rvault_smoke_XXXXXX", tmp);
    char *vault_dir = mkdtemp(dir_template);
    if (vault_dir == NULL) {
        perror("SMOKE FAIL: mkdtemp");
        return 1;
    }

    char path[600];
    snprintf(path, sizeof(path), "%s/vault.db", vault_dir);

    static const uint8_t master_pw[] = "smoke-test-master-password";
    const uintptr_t master_pw_len = sizeof(master_pw) - 1;

    struct RvaultVault *vault = NULL;
    int32_t rc = rvault_create(path, master_pw, master_pw_len, &vault);
    if (rc != RVAULT_OK) {
        fail("rvault_create", rc);
    }
    if (vault == NULL) {
        fprintf(stderr, "SMOKE FAIL: rvault_create returned RVAULT_OK but null handle\n");
        return 1;
    }

    const char *login_json =
        "{\"title\":\"Smoke\",\"username\":\"smoke-user\","
        "\"password\":\"smoke-password-123\",\"url\":\"https://example.test\"}";

    char *item_id = NULL;
    rc = rvault_add_login(vault, login_json, &item_id);
    if (rc != RVAULT_OK) {
        fail("rvault_add_login", rc);
    }
    if (item_id == NULL) {
        fprintf(stderr, "SMOKE FAIL: rvault_add_login returned RVAULT_OK but null id\n");
        rvault_free(vault);
        return 1;
    }

    char *item_json = NULL;
    rc = rvault_get(vault, item_id, &item_json);
    if (rc != RVAULT_OK) {
        rvault_string_free(item_id);
        fail("rvault_get", rc);
    }
    if (item_json == NULL) {
        fprintf(stderr, "SMOKE FAIL: rvault_get returned RVAULT_OK but null json\n");
        rvault_string_free(item_id);
        rvault_free(vault);
        return 1;
    }

    if (strstr(item_json, "smoke-password-123") == NULL) {
        fprintf(stderr, "SMOKE FAIL: rvault_get result did not contain the stored password\n");
        rvault_string_free(item_id);
        rvault_string_free(item_json);
        rvault_free(vault);
        return 1;
    }

    /* Free every allocation the library handed back, then the vault handle. */
    rvault_string_free(item_id);
    rvault_string_free(item_json);
    rvault_free(vault);

    /* Best-effort cleanup of the temp vault file + its private directory so
     * repeated runs don't litter the temp dir; not load-bearing for the
     * smoke assertion. */
    unlink(path);
    rmdir(vault_dir);

    printf("SMOKE OK\n");
    return 0;
}

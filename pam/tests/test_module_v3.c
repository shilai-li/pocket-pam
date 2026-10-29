/*
 * pam_pocketpam_v3 entry points (docs/protocol_v2.md §3.6 rules 6-7): the
 * timeout argument, setcred and the other entry points, and a real attempt
 * with no daemon, which must fall back (rule 1). Uses a private PAM
 * configuration directory; the host's /etc/pam.d is never read.
 */
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int ppam3_module_timeout_ms(int argc, const char **argv);
int ppam3_entry_code(int rc);
int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv);

static int checks, failures;

static void check(int ok, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        printf("  FAIL %s\n", what);
    }
}

static int timeout(const char *arg)
{
    const char *argv[] = {arg};
    return ppam3_module_timeout_ms(arg ? 1 : 0, argv);
}

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
    (void)msg; (void)data;
    *resp = calloc((size_t)n, sizeof(struct pam_response));
    return *resp ? PAM_SUCCESS : PAM_BUF_ERR;
}

int main(void)
{
    check(timeout(NULL) == 45000, "default T is 45 s");
    check(timeout("timeout=60") == 60000, "timeout=60");
    check(timeout("timeout=40") == 40000 && timeout("timeout=120") == 120000, "bounds accepted");
    check(timeout("timeout=5") == 40000, "below 40 s is clamped");
    check(timeout("timeout=999") == 120000, "above 120 s is clamped");
    check(timeout("timeout=abc") == 45000 && timeout("timeout=") == 45000, "unparsable gives the default");
    check(timeout("timeout= 60") == 45000 && timeout("timeout=\t60") == 45000
          && timeout("timeout=+60") == 45000 && timeout("timeout=-5") == 45000,
          "leading whitespace or sign gives the default");

    /* Rule 6: pam_sm_authenticate passes exactly five codes through. A valid
     * denial must stay PAM_ABORT here, or sudo retries it (revision 36);
     * anything else becomes PAM_AUTH_ERR. */
    check(ppam3_entry_code(PAM_ABORT) == PAM_ABORT, "a denial stays PAM_ABORT");
    check(ppam3_entry_code(PAM_SUCCESS) == PAM_SUCCESS && ppam3_entry_code(PAM_AUTH_ERR) == PAM_AUTH_ERR
          && ppam3_entry_code(PAM_AUTHINFO_UNAVAIL) == PAM_AUTHINFO_UNAVAIL
          && ppam3_entry_code(PAM_USER_UNKNOWN) == PAM_USER_UNKNOWN, "the other four pass");
    check(ppam3_entry_code(PAM_PERM_DENIED) == PAM_AUTH_ERR && ppam3_entry_code(PAM_SYSTEM_ERR) == PAM_AUTH_ERR
          && ppam3_entry_code(PAM_MODULE_UNKNOWN) == PAM_AUTH_ERR && ppam3_entry_code(PAM_IGNORE) == PAM_AUTH_ERR,
          "anything else becomes PAM_AUTH_ERR");

    char dir[] = "/tmp/ppam3_module_XXXXXX";
    if (!mkdtemp(dir))
        return 2;
    char path[64];
    snprintf(path, sizeof(path), "%s/sudo", dir);
    FILE *f = fopen(path, "w");
    if (!f)
        return 2;
    fputs("# test configuration: no modules\n", f);
    fclose(f);
    struct pam_conv pc = {conv, NULL};
    pam_handle_t *pamh = NULL;
    if (pam_start_confdir("sudo", "alice", &pc, dir, &pamh) != PAM_SUCCESS)
        return 2;
    pam_set_item(pamh, PAM_RUSER, "alice");

    check(pam_sm_setcred(pamh, 0, 0, NULL) == PAM_SUCCESS, "setcred succeeds");
    check(pam_sm_acct_mgmt(pamh, 0, 0, NULL) == PAM_IGNORE && pam_sm_open_session(pamh, 0, 0, NULL) == PAM_IGNORE
          && pam_sm_close_session(pamh, 0, 0, NULL) == PAM_IGNORE && pam_sm_chauthtok(pamh, 0, 0, NULL) == PAM_IGNORE,
          "other entry points are ignored");
    /* No daemon: auth.sock is absent, so rule 1 gives the password path. The
     * test is skipped if a daemon happens to be running here. */
    if (access("/run/pocket-pam/auth.sock", F_OK) != 0)
        check(pam_sm_authenticate(pamh, 0, 0, NULL) == PAM_AUTHINFO_UNAVAIL, "no daemon: PAM_AUTHINFO_UNAVAIL");
    pam_end(pamh, PAM_SUCCESS);
    unlink(path);
    rmdir(dir);

    printf("module entry points  %2d/%2d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}

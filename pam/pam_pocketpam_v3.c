/*
 * pam_pocketpam_v3.so: the PocketPAM PAM module for IPC v3
 * (docs/protocol_v2.md §3.6, §3.7). A thin wrapper around ppam3_pam_authenticate;
 * it has no test hooks and no test-only arguments (§3.6 rule 7).
 *
 * Module argument: timeout=N, the total deadline T in seconds, 40-120
 * (default 45). The greeting wait G is fixed at 2 s (§2).
 */
#define _GNU_SOURCE
#include "ipc_v3.h"

#include <security/pam_modules.h>
#include <stdlib.h>
#include <string.h>

#define GREETING_MS 2000
#define DEFAULT_TIMEOUT_S 45
#define MIN_TIMEOUT_S 40
#define MAX_TIMEOUT_S 120
#define PPAM3_EXPORT __attribute__((visibility("default")))

/* The total deadline in ms from the module arguments; out-of-range values are
 * clamped to 40-120 s, anything unparsable (including leading whitespace or a
 * sign) gives the default. Exposed for tests. */
int ppam3_module_timeout_ms(int argc, const char **argv)
{
    long seconds = DEFAULT_TIMEOUT_S;
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "timeout=", 8) != 0)
            continue;
        const char *val = argv[i] + 8;
        if (val[0] < '0' || val[0] > '9') {
            seconds = DEFAULT_TIMEOUT_S;
            continue;
        }
        char *end = NULL;
        long v = strtol(val, &end, 10);
        if (end == val || *end != '\0')
            seconds = DEFAULT_TIMEOUT_S;
        else if (v < MIN_TIMEOUT_S)
            seconds = MIN_TIMEOUT_S;
        else if (v > MAX_TIMEOUT_S)
            seconds = MAX_TIMEOUT_S;
        else
            seconds = v;
    }
    return (int)(seconds * 1000);
}

/* §3.6 rule 6: only PAM_SUCCESS, PAM_AUTH_ERR, PAM_ABORT (a valid DENIED,
 * revision 36), PAM_AUTHINFO_UNAVAIL, or PAM_USER_UNKNOWN pass; anything else
 * becomes PAM_AUTH_ERR. Not exported from the module (hidden visibility and
 * version script). */
int ppam3_entry_code(int rc)
{
    switch (rc) {
    case PAM_SUCCESS:
    case PAM_AUTH_ERR:
    case PAM_ABORT:
    case PAM_AUTHINFO_UNAVAIL:
    case PAM_USER_UNKNOWN:
        return rc;
    default:
        return PAM_AUTH_ERR;
    }
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
#ifdef PPAM3_TESTING
    return ppam3_entry_code(ppam3_pam_authenticate(pamh, flags, GREETING_MS, ppam3_module_timeout_ms(argc, argv), NULL));
#else
    return ppam3_entry_code(ppam3_pam_authenticate(pamh, flags, GREETING_MS, ppam3_module_timeout_ms(argc, argv)));
#endif
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_IGNORE;
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_IGNORE;
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_IGNORE;
}

PAM_EXTERN PPAM3_EXPORT int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_IGNORE;
}

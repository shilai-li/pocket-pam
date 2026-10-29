/*
 * T14 lab runner: one pam_authenticate() (and, after success, one
 * pam_setcred(PAM_ESTABLISH_CRED)) against a service file in a workspace
 * directory, through pam_start_confdir(). It never reads /etc/pam.d.
 * Password prompts are refused, so a stack that reaches a real password
 * module fails; the lab puts a probe stand-in there instead.
 */
#define _GNU_SOURCE
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <security/pam_appl.h>

struct state {
    int prompts;
    char info[512];
};

static int conv(int num_msg, const struct pam_message **msg, struct pam_response **resp,
                void *appdata) {
    struct state *st = appdata;
    if (num_msg <= 0 || num_msg > PAM_MAX_NUM_MSG) {
        return PAM_CONV_ERR;
    }
    struct pam_response *reply = calloc((size_t)num_msg, sizeof(*reply));
    if (reply == NULL) {
        return PAM_BUF_ERR;
    }
    for (int i = 0; i < num_msg; i++) {
        const char *m = msg[i]->msg ? msg[i]->msg : "";
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            st->prompts++;
            free(reply);
            return PAM_CONV_ERR;
        }
        size_t used = strlen(st->info);
        snprintf(st->info + used, sizeof(st->info) - used, "%s%s", used ? " | " : "", m);
    }
    *resp = reply;
    return PAM_SUCCESS;
}

int main(int argc, char **argv) {
    const char *confdir = NULL;
    const char *service = "pocketpam-t14";
    const char *user = "nobody";
    int flags = 0;
    static const struct option longopts[] = {
        {"confdir", required_argument, 0, 'c'},
        {"service", required_argument, 0, 's'},
        {"user", required_argument, 0, 'u'},
        {"silent", no_argument, 0, 'q'},
        {0, 0, 0, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "c:s:u:q", longopts, NULL)) != -1) {
        switch (opt) {
        case 'c': confdir = optarg; break;
        case 's': service = optarg; break;
        case 'u': user = optarg; break;
        case 'q': flags |= PAM_SILENT; break;
        default: return 2;
        }
    }
    if (confdir == NULL) {
        fprintf(stderr, "t14_runner: --confdir is required\n");
        return 2;
    }

    struct state st;
    memset(&st, 0, sizeof(st));
    struct pam_conv pc = {conv, &st};
    pam_handle_t *pamh = NULL;
    int rc = pam_start_confdir(service, user, &pc, confdir, &pamh);
    if (rc != PAM_SUCCESS) {
        printf("START_RC=%d\n", rc);
        return 1;
    }
    int auth_rc = pam_authenticate(pamh, flags);
    int setcred_rc = -1;
    if (auth_rc == PAM_SUCCESS) {
        setcred_rc = pam_setcred(pamh, PAM_ESTABLISH_CRED | flags);
    }
    printf("AUTH_RC=%d\n", auth_rc);
    printf("AUTH_STR=%s\n", pam_strerror(pamh, auth_rc));
    printf("SETCRED_RC=%d\n", setcred_rc);
    printf("PROMPTS=%d\n", st.prompts);
    printf("INFO=%s\n", st.info);
    pam_end(pamh, auth_rc);
    return 0;
}

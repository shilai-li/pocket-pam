/*
 * Test-only PAM module for the T14 VM lab (tests/pam_vm_t14/README.md).
 *
 * It stands in for the PocketPAM shim so that the lab can measure what
 * Linux-PAM and sudo do with the docs/protocol_v2.md §3.7 control line
 * (assumptions A1, A4, A6, A8) before the real shim exists. It holds no keys,
 * opens no socket, and decides nothing: it returns the code it is told to.
 * run_t14.sh builds it into a root-owned workspace inside a disposable VM and
 * loads it by absolute path. It is never installed under /usr or on the host.
 *
 * Module arguments (none may contain spaces):
 *   tag=NAME           label written to the log (default "probe")
 *   log=PATH           append one line per call (no user data is logged)
 *   state=PATH         call counter shared by the calls of one test case
 *   seq=CODE[,CODE...] code for call 1, 2, ...; the last one repeats
 *   notice=TOKEN       send TOKEN with pam_info() before returning
 *   silent=ignore|honour  whether notice= is suppressed by PAM_SILENT
 *   wait_ms=N          wait N ms (poll with no descriptors) before returning
 *   on_eintr=retry|return  after a signal interrupts the wait: keep waiting,
 *                      or return auth_err at once (default retry)
 *   pending=check      while waiting, every 100 ms return auth_err if SIGINT is
 *                      pending (blocked by the caller), without consuming it
 *   setcred=CODE       pam_sm_setcred result (default success)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

struct code_name {
    const char *name;
    int rc;
};

static const struct code_name codes[] = {
    {"success", PAM_SUCCESS},
    {"auth_err", PAM_AUTH_ERR},
    {"authinfo_unavail", PAM_AUTHINFO_UNAVAIL},
    {"user_unknown", PAM_USER_UNKNOWN},
    {"perm_denied", PAM_PERM_DENIED},
    {"system_err", PAM_SYSTEM_ERR},
    {"ignore", PAM_IGNORE},
    /* Candidates for a denial that ends sudo at once (deny-codes tier). */
    {"maxtries", PAM_MAXTRIES},
    {"abort", PAM_ABORT},
    {"service_err", PAM_SERVICE_ERR},
    {"cred_insufficient", PAM_CRED_INSUFFICIENT},
    {"acct_expired", PAM_ACCT_EXPIRED},
};

struct opts {
    const char *tag;
    const char *log;
    const char *state;
    const char *seq;
    const char *notice;
    const char *setcred;
    int honour_silent;
    long wait_ms;
    int return_on_eintr;
    int check_pending;
    int bad_arg;
};

/* How often pending=check looks for a blocked SIGINT while waiting, in ms. */
#define PENDING_SLICE_MS 100

static int code_from(const char *s, size_t len, int *rc) {
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        if (strlen(codes[i].name) == len && strncmp(codes[i].name, s, len) == 0) {
            *rc = codes[i].rc;
            return 0;
        }
    }
    return -1;
}

static const char *name_of(int rc) {
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        if (codes[i].rc == rc) {
            return codes[i].name;
        }
    }
    return "other";
}

static void parse(int argc, const char **argv, struct opts *o) {
    memset(o, 0, sizeof(*o));
    o->tag = "probe";
    o->seq = "success";
    o->setcred = "success";
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strncmp(a, "tag=", 4) == 0) {
            o->tag = a + 4;
        } else if (strncmp(a, "log=", 4) == 0) {
            o->log = a + 4;
        } else if (strncmp(a, "state=", 6) == 0) {
            o->state = a + 6;
        } else if (strncmp(a, "seq=", 4) == 0) {
            o->seq = a + 4;
        } else if (strncmp(a, "notice=", 7) == 0) {
            o->notice = a + 7;
        } else if (strcmp(a, "silent=honour") == 0) {
            o->honour_silent = 1;
        } else if (strcmp(a, "silent=ignore") == 0) {
            o->honour_silent = 0;
        } else if (strncmp(a, "wait_ms=", 8) == 0) {
            o->wait_ms = strtol(a + 8, NULL, 10);
        } else if (strcmp(a, "on_eintr=return") == 0) {
            o->return_on_eintr = 1;
        } else if (strcmp(a, "on_eintr=retry") == 0) {
            o->return_on_eintr = 0;
        } else if (strcmp(a, "pending=check") == 0) {
            o->check_pending = 1;
        } else if (strncmp(a, "setcred=", 8) == 0) {
            o->setcred = a + 8;
        } else {
            o->bad_arg = 1;
        }
    }
}

static long boottime_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void log_line(const struct opts *o, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void log_line(const struct opts *o, const char *fmt, ...) {
    if (o->log == NULL) {
        return;
    }
    int fd = open(o->log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
        ssize_t w = write(fd, buf, len);
        (void)w;
    }
    close(fd);
}

/* Returns the 1-based index of this call within the test case. */
static long next_call(const struct opts *o) {
    if (o->state == NULL) {
        return 1;
    }
    int fd = open(o->state, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return 1;
    }
    char buf[32] = {0};
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    long n = (r > 0) ? strtol(buf, NULL, 10) + 1 : 1;
    int len = snprintf(buf, sizeof(buf), "%ld\n", n);
    if (lseek(fd, 0, SEEK_SET) == 0 && ftruncate(fd, 0) == 0) {
        ssize_t w = write(fd, buf, (size_t)len);
        (void)w;
    }
    close(fd);
    return n;
}

static int code_for_call(const char *seq, long call, int *rc) {
    const char *p = seq;
    long i = 1;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (i == call || comma == NULL) {
            return code_from(p, len, rc);
        }
        p = comma + 1;
        i++;
    }
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    struct opts o;
    parse(argc, argv, &o);
    long call = next_call(&o);
    int silent = (flags & PAM_SILENT) ? 1 : 0;
    int rc;
    if (o.bad_arg || code_for_call(o.seq, call, &rc) != 0) {
        log_line(&o, "tag=%s fn=auth call=%ld bad_arguments=1\n", o.tag, call);
        return PAM_SERVICE_ERR;
    }

    int shown = 0;
    if (o.notice != NULL && !(silent && o.honour_silent)) {
        shown = (pam_info(pamh, "%s", o.notice) == PAM_SUCCESS);
    }

    long eintr = 0;
    long waited = 0;
    if (o.wait_ms > 0) {
        long start = boottime_ms();
        long deadline = start + o.wait_ms;
        /* Records how the caller left SIGINT, for A8. */
        sigset_t mask;
        struct sigaction sa;
        int blocked = -1;
        const char *disposition = "unknown";
        if (sigprocmask(SIG_BLOCK, NULL, &mask) == 0) {
            blocked = sigismember(&mask, SIGINT);
        }
        if (sigaction(SIGINT, NULL, &sa) == 0) {
            disposition = sa.sa_handler == SIG_DFL ? "default"
                          : sa.sa_handler == SIG_IGN ? "ignore" : "handler";
        }
        log_line(&o, "tag=%s fn=auth call=%ld wait_start=1 sigint_blocked=%d sigint=%s\n", o.tag,
                 call, blocked, disposition);
        for (;;) {
            long left = deadline - boottime_ms();
            if (left <= 0) {
                break;
            }
            if (o.check_pending) {
                /* sigpending() reports a blocked SIGINT without consuming it,
                 * so the caller still receives it once it unblocks. */
                sigset_t pending;
                if (sigpending(&pending) == 0 && sigismember(&pending, SIGINT) == 1) {
                    log_line(&o, "tag=%s fn=auth call=%ld pending_sigint_after_ms=%ld\n", o.tag,
                             call, boottime_ms() - start);
                    rc = PAM_AUTH_ERR;
                    break;
                }
                if (left > PENDING_SLICE_MS) {
                    left = PENDING_SLICE_MS;
                }
            }
            if (poll(NULL, 0, (int)left) < 0 && errno == EINTR) {
                eintr++;
                log_line(&o, "tag=%s fn=auth call=%ld eintr_after_ms=%ld\n", o.tag, call,
                         boottime_ms() - start);
                if (o.return_on_eintr) {
                    rc = PAM_AUTH_ERR;
                    break;
                }
            }
        }
        waited = boottime_ms() - start;
    }

    log_line(&o, "tag=%s fn=auth call=%ld flags=0x%x silent=%d notice_shown=%d waited_ms=%ld eintr=%ld rc=%s\n",
             o.tag, call, (unsigned)flags, silent, shown, waited, eintr, name_of(rc));
    return rc;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    struct opts o;
    parse(argc, argv, &o);
    int rc;
    if (o.bad_arg || code_from(o.setcred, strlen(o.setcred), &rc) != 0) {
        return PAM_SERVICE_ERR;
    }
    log_line(&o, "tag=%s fn=setcred flags=0x%x rc=%s\n", o.tag, (unsigned)flags, name_of(rc));
    return rc;
}

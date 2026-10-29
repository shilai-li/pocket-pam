/*
 * IPC v3 fault-injection tests for the shim (docs/protocol_v2.md §15 T1-T2):
 * connect and peer-credential failures, CSPRNG failure and all-zero IDs,
 * zero-byte, partial, and failed writes injected by byte offset, read errors,
 * G and T checked exactly on a fake clock (deadline - 1 ms, at, + 1 ms),
 * wall-clock smoke checks, and NOTICE/RESULT display through a real PAM
 * conversation with and without PAM_SILENT. Frame bytes and sanitized text
 * come from tests/ipc_v3_vectors.h.
 *
 * Conformance cases run on a frozen fake clock, so scheduling delays cannot
 * make a correct shim time out; only the "smoke" cases use the real clock. A
 * fake daemon that has to close the connection to free a shim still waiting
 * after its script (a "rescue") fails the case, so EOF cannot stand in for a
 * deadline. A watchdog ends the run if an attempt hangs. Expected to FAIL
 * (RED) until pam/ipc_v3.c is implemented.
 */
#define _GNU_SOURCE
#include "ipc_v3.h"
#include "ipc_v3_vectors.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

static int checks, failures;
static const char *current_test = "";

static void check(int ok, const char *test, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        printf("  FAIL %s: %s\n", test, what);
    }
}

/* Watchdog: an attempt that does not return within this bound fails the run. */
#define WATCHDOG_S 20

static void on_watchdog(int sig)
{
    (void)sig;
    static const char a[] = "  FAIL watchdog: attempt did not return within 20 s: ";
    ssize_t ignored = write(STDOUT_FILENO, a, sizeof(a) - 1);
    ignored = write(STDOUT_FILENO, current_test, strlen(current_test));
    ignored = write(STDOUT_FILENO, "\nRED: IPC v3 fault-injection run aborted\n", 41);
    (void)ignored;
    _exit(1);
}

static int64_t boot_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = hex ? strlen(hex) / 2 : 0;
    if (n > cap)
        exit(2);
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        if (sscanf(hex + 2 * i, "%2x", &b) != 1)
            exit(2);
        out[i] = (uint8_t)b;
    }
    return n;
}

/* Appends the named vector frame, with its ipc_id replaced when id != NULL. */
static size_t add_frame(uint8_t *buf, size_t len, const char *name, const uint8_t *id)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_frames); i++) {
        if (strcmp(ppam3_vec_frames[i].name, name) == 0) {
            size_t n = hex_to_bytes(ppam3_vec_frames[i].bytes_hex, buf + len, 1024);
            if (id && strcmp(name, "greeting") != 0)
                memcpy(buf + len + 8, id, 16);
            return len + n;
        }
    }
    fprintf(stderr, "no vector frame %s\n", name);
    exit(2);
}

/* The sanitized display text of a display_sanitization vector. */
static size_t sanitized(const char *name, uint8_t *out, size_t cap)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_sanitizes); i++)
        if (strcmp(ppam3_vec_sanitizes[i].name, name) == 0)
            return hex_to_bytes(ppam3_vec_sanitizes[i].expected_hex, out, cap);
    fprintf(stderr, "no display vector %s\n", name);
    exit(2);
}

static const uint8_t IID[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
static uint8_t ID5A[16]; /* the ID the CSPRNG hook produces */

/* Per-attempt state shared between the harness, the callbacks, and the daemon. */
static int g_returned;      /* the shim call has returned */
static int g_display_calls; /* NOTICE or RESULT text delivered (callback or conversation) */

/* ---- scripted fake daemon ---- */

enum { OP_END, OP_FRAME, OP_FRAG, OP_EXPECT_BEGIN, OP_EXPECT_COMMIT, OP_WAIT_ORIGIN, OP_WAIT_SHOWN, OP_CLOCK,
       OP_SLEEP, OP_RUNNING, OP_EOF, OP_INTERRUPT, OP_RAISE };

struct step {
    int op;
    const char *name;
    int64_t a, b;
};

#define FRAME(n) {OP_FRAME, n, 0, 0}
#define FRAG(n, from, to) {OP_FRAG, n, from, to} /* bytes [from, to) one at a time, 30 ms apart */
#define EXPECT_BEGIN {OP_EXPECT_BEGIN, NULL, 0, 0} /* read the complete BEGIN */
#define EXPECT_COMMIT {OP_EXPECT_COMMIT, NULL, 0, 0}
#define WAIT_ORIGIN {OP_WAIT_ORIGIN, NULL, 0, 0}   /* until the shim has read the clock after connect */
#define WAIT_SHOWN {OP_WAIT_SHOWN, NULL, 0, 0}     /* until the shim has displayed NOTICE text */
#define CLOCK(ms) {OP_CLOCK, NULL, ms, 0}          /* fake clock := base + ms */
#define SLEEP(ms) {OP_SLEEP, NULL, ms, 0}
#define RUNNING {OP_RUNNING, NULL, 0, 0}           /* the shim must not have returned yet */
#define SEND_EOF {OP_EOF, NULL, 0, 0}
#define INTERRUPT {OP_INTERRUPT, NULL, 0, 0}       /* the interrupt hook reports a pending signal from now on */
#define RAISE_SIGINT {OP_RAISE, NULL, 0, 0}        /* a real SIGINT sent to the shim's thread, which blocks it */

static pthread_t g_shim_thread; /* the thread that calls the shim */
#define END {OP_END, NULL, 0, 0}

#define FAKE_BASE 1000000
/* Rule 8 checks at least every 100 ms; this leaves 200 ms for scheduling. */
#define INTERRUPT_BOUND_MS 300
#define RESCUE_MS 5000 /* how long the daemon waits for the shim before rescuing it */

struct hooks_ctx;

struct daemon {
    struct hooks_ctx *h;
    int fd;
    const struct step *script;
    uint8_t id[16];
    int echo_id; /* take the ipc_id for later frames from the BEGIN received */
    size_t begin_len, commit_len;
    int64_t *fake_clock;
    int aborted;      /* the script stopped because the shim closed or stalled */
    int rescued;      /* the shim was still waiting after RESCUE_MS and had to be freed */
    int early_return; /* a RUNNING step found the shim already returned */
    uint8_t received[4096];
    size_t received_len;
};

static int daemon_send(struct daemon *d, const uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t w = send(d->fd, p, n, MSG_NOSIGNAL);
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int daemon_expect(struct daemon *d, size_t n)
{
    while (n > 0) {
        struct pollfd pfd = {d->fd, POLLIN, 0};
        int pr = poll(&pfd, 1, RESCUE_MS);
        if (pr == 0)
            d->rescued = 1;
        if (pr != 1)
            return -1;
        ssize_t r = recv(d->fd, d->received + d->received_len, n, 0);
        if (r <= 0)
            return -1;
        d->received_len += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static int origin_read(const struct hooks_ctx *h);
static void set_interrupt(struct hooks_ctx *h);
static void raise_sigint(struct hooks_ctx *h);

/* Waits until cond(d) or the shim returns (abort) or RESCUE_MS passes (rescue). */
static void daemon_wait(struct daemon *d, int (*cond)(struct daemon *))
{
    for (int i = 0; i < RESCUE_MS / 2 && !cond(d); i++) {
        if (__atomic_load_n(&g_returned, __ATOMIC_SEQ_CST)) {
            d->aborted = 1;
            return;
        }
        sleep_ms(2);
    }
    if (!cond(d)) {
        d->rescued = 1;
        d->aborted = 1;
    }
}

static int cond_origin(struct daemon *d)
{
    return origin_read(d->h);
}

static int cond_shown(struct daemon *d)
{
    (void)d;
    return __atomic_load_n(&g_display_calls, __ATOMIC_SEQ_CST) > 0;
}

static void *daemon_main(void *arg)
{
    struct daemon *d = arg;
    uint8_t f[1024];
    for (const struct step *s = d->script; s->op != OP_END && !d->aborted; s++) {
        switch (s->op) {
        case OP_FRAME: {
            /* "a+b" sends frames a and b in one send() call, so both are in
             * the shim's socket buffer before it reads a. */
            char names[128];
            size_t n = 0;
            snprintf(names, sizeof(names), "%s", s->name);
            for (char *save = NULL, *nm = strtok_r(names, "+", &save); nm; nm = strtok_r(NULL, "+", &save))
                n = add_frame(f, n, nm, d->id);
            d->aborted = daemon_send(d, f, n) != 0;
            break;
        }
        case OP_FRAG: {
            size_t n = add_frame(f, 0, s->name, d->id);
            size_t to = s->b < 0 || (size_t)s->b > n ? n : (size_t)s->b;
            for (size_t i = (size_t)s->a; i < to && !d->aborted; i++) {
                d->aborted = daemon_send(d, f + i, 1) != 0;
                sleep_ms(30);
            }
            break;
        }
        case OP_EXPECT_BEGIN: {
            size_t at = d->received_len;
            d->aborted = daemon_expect(d, d->begin_len) != 0;
            if (!d->aborted && d->echo_id)
                memcpy(d->id, d->received + at + 8, 16);
            break;
        }
        case OP_EXPECT_COMMIT:
            d->aborted = daemon_expect(d, d->commit_len) != 0;
            break;
        case OP_WAIT_ORIGIN:
            daemon_wait(d, cond_origin);
            break;
        case OP_WAIT_SHOWN:
            daemon_wait(d, cond_shown);
            break;
        case OP_CLOCK:
            __atomic_store_n(d->fake_clock, FAKE_BASE + s->a, __ATOMIC_SEQ_CST);
            break;
        case OP_SLEEP:
            sleep_ms((int)s->a);
            break;
        case OP_RUNNING:
            if (__atomic_load_n(&g_returned, __ATOMIC_SEQ_CST))
                d->early_return = 1;
            break;
        case OP_EOF:
            shutdown(d->fd, SHUT_WR);
            break;
        case OP_INTERRUPT:
            set_interrupt(d->h);
            break;
        case OP_RAISE:
            raise_sigint(d->h);
            break;
        }
    }
    /* Record whatever else the shim writes until it closes. A shim still
     * waiting after RESCUE_MS is freed by closing, and the case fails. */
    struct timeval tv = {RESCUE_MS / 1000, 0};
    setsockopt(d->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    for (;;) {
        ssize_t n = recv(d->fd, d->received + d->received_len, sizeof(d->received) - d->received_len, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            d->rescued = 1;
        if (n <= 0)
            break;
        d->received_len += (size_t)n;
    }
    shutdown(d->fd, SHUT_RDWR);
    return NULL;
}

/* ---- hooks ---- */

struct hooks_ctx {
    int shim_fd;
    int connect_called, connect_ok;
    int connect_fails;
    int peer_uid_fails;
    uint32_t peer_uid;
    int random_fails;
    int random_zero; /* 1: every draw all-zero; 2: only the first draw */
    int random_calls;
    long send_budget; /* bytes the shim may write in total; then EPIPE. < 0: unlimited */
    long sent;
    long recv_budget; /* bytes the shim may read in total; then EIO. < 0: unlimited */
    long got;
    int use_fake_clock;
    int64_t fake_clock;
    int now_calls, now_calls_at_connect;
    int interrupt;        /* what the interrupt hook returns: 0 none, 1 pending, -1 check failed */
    int64_t interrupt_at; /* boot_ms() when INTERRUPT ran */
    int interrupt_calls;
    /* Shim review findings (SHIM-01 to SHIM-06): */
    long send_chunk;          /* > 0: at most this many bytes per send call */
    int64_t clock_at_eof;     /* > 0: the fake clock jumps here when recv returns EOF */
    long clock_jump_at_got;   /* > 0: once the bytes read reach this, the fake clock jumps */
    int64_t clock_jump_to;
    long recv_eintr_at_got;   /* >= 0: the first recv once got reaches this fails with EINTR */
    long send_eintr_at_sent;  /* >= 0: the same for send */
    int eintr_sets_interrupt; /* the injected EINTR also makes an interrupt pending */
    int eintr_fired;
    int clock_fails;          /* the clock fails (returns -1) from the start */
    long clock_fails_at_sent; /* >= 0: the clock fails once sent reaches this */
    long max_recv_request;    /* the largest length the shim asked recv for */
    /* Shim confirmation review findings (SHIM-01 retry, SHIM-07): */
    long send_eagain_at_sent;   /* >= 0: the first send once sent reaches this fails with EAGAIN */
    int daemon_fd;              /* the fake daemon's end, for eagain_injects */
    const char *eagain_injects; /* frames written on the daemon's end, then EOF, as that EAGAIN fires */
    int interrupt_at_eof;       /* recv returning EOF makes an interrupt pending */
    int interrupt_when_readable; /* the hook reports pending while the shim's socket has input and
                                    got >= interrupt_readable_got */
    long interrupt_readable_got;
};

static void set_interrupt(struct hooks_ctx *h)
{
    __atomic_store_n(&h->interrupt_at, boot_ms(), __ATOMIC_SEQ_CST);
    __atomic_store_n(&h->interrupt, 1, __ATOMIC_SEQ_CST);
}

static void raise_sigint(struct hooks_ctx *h)
{
    __atomic_store_n(&h->interrupt_at, boot_ms(), __ATOMIC_SEQ_CST);
    pthread_kill(g_shim_thread, SIGINT);
}

/* The shim has connected and read the clock since, so its G and T origin is set. */
static int origin_read(const struct hooks_ctx *h)
{
    return __atomic_load_n(&h->connect_ok, __ATOMIC_SEQ_CST)
           && __atomic_load_n(&h->now_calls, __ATOMIC_SEQ_CST) > h->now_calls_at_connect;
}

static void hooks_reset(struct hooks_ctx *h)
{
    memset(h, 0, sizeof(*h));
    h->send_budget = -1;
    h->recv_budget = -1;
    h->recv_eintr_at_got = -1;
    h->send_eintr_at_sent = -1;
    h->clock_fails_at_sent = -1;
    h->send_eagain_at_sent = -1;
    h->use_fake_clock = 1; /* frozen unless a case moves it */
}

static int64_t h_now(void *c)
{
    struct hooks_ctx *h = c;
    __atomic_add_fetch(&h->now_calls, 1, __ATOMIC_SEQ_CST);
    if (h->clock_fails || (h->clock_fails_at_sent >= 0 && h->sent >= h->clock_fails_at_sent))
        return -1;
    return h->use_fake_clock ? __atomic_load_n(&h->fake_clock, __ATOMIC_SEQ_CST) : boot_ms();
}

static int h_random(void *c, uint8_t *out, size_t len)
{
    struct hooks_ctx *h = c;
    h->random_calls++;
    if (h->random_fails) {
        errno = EIO;
        return -1;
    }
    if (h->random_zero == 1 || (h->random_zero == 2 && h->random_calls == 1)) {
        memset(out, 0, len);
        return 0;
    }
    memset(out, 0x5a, len);
    return 0;
}

static long h_send(void *c, int fd, const uint8_t *buf, size_t len)
{
    struct hooks_ctx *h = c;
    size_t n = len;
    if (h->send_eagain_at_sent >= 0 && h->sent >= h->send_eagain_at_sent && !h->eintr_fired) {
        /* The frames arrive during the would-block interval, before any retry. */
        h->eintr_fired = 1;
        if (h->eagain_injects) {
            uint8_t f[1024];
            size_t k = add_frame(f, 0, h->eagain_injects, IID);
            if (send(h->daemon_fd, f, k, MSG_NOSIGNAL) != (ssize_t)k)
                exit(2);
            shutdown(h->daemon_fd, SHUT_WR);
        }
        errno = EAGAIN;
        return -1;
    }
    if (h->send_eintr_at_sent >= 0 && h->sent >= h->send_eintr_at_sent && !h->eintr_fired) {
        h->eintr_fired = 1;
        if (h->eintr_sets_interrupt)
            set_interrupt(h);
        errno = EINTR;
        return -1;
    }
    if (h->send_chunk > 0 && (long)n > h->send_chunk)
        n = (size_t)h->send_chunk;
    if (h->send_budget >= 0) {
        if (h->sent >= h->send_budget) {
            errno = EPIPE;
            return -1;
        }
        if ((long)n > h->send_budget - h->sent)
            n = (size_t)(h->send_budget - h->sent);
    }
    ssize_t w = send(fd, buf, n, MSG_NOSIGNAL);
    if (w > 0)
        h->sent += w;
    return w;
}

static long h_recv(void *c, int fd, uint8_t *buf, size_t len)
{
    struct hooks_ctx *h = c;
    size_t n = len;
    if ((long)len > h->max_recv_request)
        h->max_recv_request = (long)len;
    if (h->recv_eintr_at_got >= 0 && h->got >= h->recv_eintr_at_got && !h->eintr_fired) {
        h->eintr_fired = 1;
        if (h->eintr_sets_interrupt)
            set_interrupt(h);
        errno = EINTR;
        return -1;
    }
    if (h->recv_budget >= 0) {
        if (h->got >= h->recv_budget) {
            errno = EIO;
            return -1;
        }
        if ((long)n > h->recv_budget - h->got)
            n = (size_t)(h->recv_budget - h->got);
    }
    ssize_t r = recv(fd, buf, n, 0);
    if (r > 0) {
        h->got += r;
        if (h->clock_jump_at_got > 0 && h->got >= h->clock_jump_at_got)
            __atomic_store_n(&h->fake_clock, h->clock_jump_to, __ATOMIC_SEQ_CST);
    }
    if (r == 0 && h->clock_at_eof > 0)
        __atomic_store_n(&h->fake_clock, h->clock_at_eof, __ATOMIC_SEQ_CST);
    if (r == 0 && h->interrupt_at_eof)
        set_interrupt(h);
    return r;
}

static int h_connect(void *c, int *fd_out)
{
    struct hooks_ctx *h = c;
    h->connect_called = 1;
    if (h->connect_fails) {
        errno = ECONNREFUSED;
        return -1;
    }
    h->now_calls_at_connect = __atomic_load_n(&h->now_calls, __ATOMIC_SEQ_CST);
    __atomic_store_n(&h->connect_ok, 1, __ATOMIC_SEQ_CST);
    *fd_out = h->shim_fd;
    return 0;
}

static int h_peer_uid(void *c, int fd, uint32_t *uid_out)
{
    struct hooks_ctx *h = c;
    (void)fd;
    if (h->peer_uid_fails) {
        errno = EINVAL;
        return -1;
    }
    *uid_out = h->peer_uid;
    return 0;
}

static int h_interrupt(void *c)
{
    struct hooks_ctx *h = c;
    __atomic_add_fetch(&h->interrupt_calls, 1, __ATOMIC_SEQ_CST);
    if (h->interrupt_when_readable && h->got >= h->interrupt_readable_got) {
        /* A signal that lands with the data: pending once input is waiting. */
        struct pollfd pfd = {h->shim_fd, POLLIN, 0};
        if (poll(&pfd, 1, 0) > 0)
            set_interrupt(h);
    }
    return __atomic_load_n(&h->interrupt, __ATOMIC_SEQ_CST);
}

/* ---- displayed text ---- */

#define MAX_SHOWN 4

struct shown {
    int n;
    int style[MAX_SHOWN];
    uint8_t text[MAX_SHOWN][600];
    size_t len[MAX_SHOWN];
    int notices, results; /* ppam3_client_params callbacks */
};

static struct shown g_shown;
static int g_conv_fails;

static void record(int style, const uint8_t *t, size_t n)
{
    if (g_shown.n < MAX_SHOWN && n <= sizeof(g_shown.text[0])) {
        g_shown.style[g_shown.n] = style;
        memcpy(g_shown.text[g_shown.n], t, n);
        g_shown.len[g_shown.n] = n;
    }
    g_shown.n++;
    __atomic_add_fetch(&g_display_calls, 1, __ATOMIC_SEQ_CST);
}

static void on_notice(void *ctx, const uint8_t *t, size_t n)
{
    (void)ctx;
    g_shown.notices++;
    record(PAM_TEXT_INFO, t, n);
}

static void on_result(void *ctx, const uint8_t *t, size_t n)
{
    (void)ctx;
    g_shown.results++;
    record(PAM_TEXT_INFO, t, n);
}

static int conv(int num_msg, const struct pam_message **msg, struct pam_response **resp, void *appdata)
{
    (void)appdata;
    for (int i = 0; i < num_msg; i++)
        record(msg[i]->msg_style, (const uint8_t *)msg[i]->msg, strlen(msg[i]->msg));
    if (g_conv_fails) {
        *resp = NULL;
        return PAM_CONV_ERR;
    }
    *resp = calloc((size_t)num_msg, sizeof(struct pam_response));
    return *resp ? PAM_SUCCESS : PAM_BUF_ERR;
}

/* Shown entry i is PAM_TEXT_INFO with the sanitized text of display vector name. */
static int shown_is(int i, const char *name)
{
    uint8_t want[600];
    size_t n = sanitized(name, want, sizeof(want));
    return g_shown.n > i && g_shown.style[i] == PAM_TEXT_INFO && g_shown.len[i] == n
           && memcmp(g_shown.text[i], want, n) == 0;
}

static int shown_is_bytes(int i, const char *text)
{
    size_t n = strlen(text);
    return g_shown.n > i && g_shown.style[i] == PAM_TEXT_INFO && g_shown.len[i] == n
           && memcmp(g_shown.text[i], text, n) == 0;
}

/* ---- one attempt ---- */

enum id_source { ID_FIXED, ID_HOOK, ID_REAL };

struct opts {
    enum id_source id;       /* ID_FIXED: fixed_ipc_id; ID_HOOK: CSPRNG hook (0x5a); ID_REAL: real CSPRNG */
    int g_ms, t_ms;
    int pam_silent;
    pam_handle_t *pamh;      /* non-NULL: ppam3_pam_authenticate(pamh, flags) */
    int flags;
    int partial_hooks;       /* hook only connect and peer_uid; the rest are real calls */
    int client_run_no_hooks; /* ppam3_client_run on the socket with hooks = NULL */
    const char *begin_name;  /* expected BEGIN frame; default begin_basic */
    int real_interrupt;      /* interrupt_pending left NULL: the real sigpending() check */
};

struct run {
    int rc;
    int64_t elapsed_ms;
    int64_t returned_at; /* boot_ms() when the shim call returned */
    struct daemon d;
    int left_open;
    int fd_open_after; /* the shim's socket was still open when the call returned */
};

static void attempt(struct run *out, struct hooks_ctx *h, const struct step *script, const struct opts *o)
{
    int sv[2];
    uint8_t f[1024];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        exit(2);
    memset(out, 0, sizeof(*out));
    memset(&g_shown, 0, sizeof(g_shown));
    g_returned = 0;
    g_display_calls = 0;
    if (h->use_fake_clock)
        h->fake_clock = FAKE_BASE;
    out->d.fd = sv[1];
    out->d.script = script;
    memcpy(out->d.id, o->id == ID_FIXED ? IID : ID5A, 16);
    out->d.echo_id = o->id == ID_REAL;
    out->d.begin_len = add_frame(f, 0, o->begin_name ? o->begin_name : "begin_basic", NULL);
    out->d.commit_len = add_frame(f, 0, "commit", NULL);
    out->d.fake_clock = &h->fake_clock;
    out->d.h = h;
    h->shim_fd = sv[0];
    h->daemon_fd = sv[1];
    pthread_t t;
    pthread_create(&t, NULL, daemon_main, &out->d);

    struct ppam3_hooks hooks = {h, h_now, h_random, h_send, h_recv, h_connect, h_peer_uid, h_interrupt};
    if (o->partial_hooks)
        hooks = (struct ppam3_hooks){.ctx = h, .connect = h_connect, .peer_uid = h_peer_uid};
    if (o->real_interrupt)
        hooks.interrupt_pending = NULL;
    struct ppam3_client_params p = {
        .user = (const uint8_t *)"alice", .user_len = 5,
        .service = (const uint8_t *)"sudo", .service_len = 4,
        .ruser = (const uint8_t *)"alice", .ruser_len = 5,
        .fixed_ipc_id = o->id == ID_FIXED ? IID : NULL,
        .greeting_timeout_ms = o->g_ms, .total_timeout_ms = o->t_ms,
        .notice_cb = on_notice, .notice_ctx = NULL,
        .pam_silent = o->pam_silent, .result_text_cb = on_result,
        .hooks = o->client_run_no_hooks ? NULL : &hooks,
    };
    alarm(WATCHDOG_S);
    int64_t start = boot_ms();
    if (o->client_run_no_hooks)
        out->rc = ppam3_client_run(sv[0], &p);
    else if (o->pamh)
        out->rc = ppam3_pam_authenticate((struct pam_handle *)o->pamh, o->flags, o->g_ms, o->t_ms, &hooks);
    else
        out->rc = ppam3_authenticate(&p);
    out->returned_at = boot_ms();
    out->elapsed_ms = out->returned_at - start;
    __atomic_store_n(&g_returned, 1, __ATOMIC_SEQ_CST);
    /* A connection handed to the shim must be closed by it on every path. */
    int still_open = fcntl(sv[0], F_GETFD) != -1;
    out->fd_open_after = still_open;
    out->left_open = h->connect_ok && still_open;
    if (still_open)
        close(sv[0]);
    pthread_join(t, NULL);
    alarm(0);
    close(sv[1]);
}

/* The bytes a daemon should have received: the named frames with ipc_id id. */
static size_t frames(uint8_t *out, const uint8_t *id, const char *a, const char *b)
{
    size_t n = a ? add_frame(out, 0, a, id) : 0;
    return b ? add_frame(out, n, b, id) : n;
}

static int received_is(const struct run *r, const uint8_t *want, size_t n)
{
    return r->d.received_len == n && memcmp(r->d.received, want, n) == 0;
}

static void begin_test(const char *name)
{
    current_test = name;
}

/* Common verdict: return code, bytes received, connection closed, and no rescue. */
static void verdict(const struct run *r, const char *test, int rc, const uint8_t *want, size_t want_len,
                    const char *what)
{
    check(r->rc == rc && received_is(r, want, want_len) && !r->left_open && !r->d.rescued, test, what);
}

/* No connection left open and no rescue needed (for cases with their own checks). */
static int clean(const struct run *r)
{
    return !r->left_open && !r->d.rescued;
}

static char confdir[64];

/* A PAM handle for service "sudo" from a private configuration directory
 * holding one comment-only file: the host's /etc/pam.d is never read. */
static pam_handle_t *start_pam(const char *user, struct pam_conv *pc)
{
    pam_handle_t *pamh = NULL;
    if (!confdir[0]) {
        const char *tmp = getenv("TMPDIR");
        snprintf(confdir, sizeof(confdir), "%s/ppam3_conf_XXXXXX", tmp && strlen(tmp) < 32 ? tmp : "/tmp");
        char path[96];
        FILE *f;
        if (!mkdtemp(confdir) || snprintf(path, sizeof(path), "%s/sudo", confdir) < 0 || !(f = fopen(path, "w")))
            exit(2);
        fputs("# PocketPAM shim unit tests: no modules\n", f);
        fclose(f);
    }
    if (pam_start_confdir("sudo", user, pc, confdir, &pamh) != PAM_SUCCESS)
        exit(2);
    return pamh;
}

static void remove_confdir(void)
{
    char path[96];
    if (!confdir[0])
        return;
    snprintf(path, sizeof(path), "%s/sudo", confdir);
    unlink(path);
    rmdir(confdir);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGALRM, on_watchdog);
    memset(ID5A, 0x5a, sizeof(ID5A));
    g_shim_thread = pthread_self();

    uint8_t want[2048];
    size_t begin_len = frames(want, IID, "begin_basic", NULL);
    size_t commit_len = frames(want, IID, "commit", NULL);
    struct hooks_ctx h;
    struct run r;
    char msg[200];
    const struct opts base = {.id = ID_FIXED, .g_ms = 300, .t_ms = 1200}; /* fake-clock ms */
    struct opts o;

    static const struct step fallback[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("result_not_dispatched"),
                                           SEND_EOF, END};
    static const struct step approve[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                          FRAME("prepared"), EXPECT_COMMIT, FRAME("result_approved"), SEND_EOF,
                                          END};
    static const struct step greet_then_hang[] = {FRAME("greeting"), END};

    /* ---- T1: before any BEGIN byte, PAM_AUTHINFO_UNAVAIL and nothing sent ---- */

    begin_test("connect_refused");
    hooks_reset(&h); h.connect_fails = 1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    check(h.connect_called, current_test, "connect hook never called");

    begin_test("peer_credentials_unreadable");
    hooks_reset(&h); h.peer_uid_fails = 1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent, connection closed");

    begin_test("peer_not_root");
    hooks_reset(&h); h.peer_uid = 1000;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent, connection closed");

    o = base; o.id = ID_HOOK;
    begin_test("csprng_failure");
    hooks_reset(&h); h.random_fails = 1;
    attempt(&r, &h, fallback, &o);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    check(h.random_calls >= 1, current_test, "CSPRNG hook never called");

    /* §3.6 rule 1 (revision 12): an all-zero draw is refused, never drawn again. */
    begin_test("csprng_always_zero");
    hooks_reset(&h); h.random_zero = 1;
    attempt(&r, &h, fallback, &o);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    check(h.random_calls == 1, current_test, "want exactly one CSPRNG draw");

    begin_test("csprng_zero_once");
    hooks_reset(&h); h.random_zero = 2;
    attempt(&r, &h, fallback, &o);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    check(h.random_calls == 1, current_test, "want exactly one CSPRNG draw (no second draw)");

    /* The CSPRNG ID is used when it is valid: the refusals above are not a blanket refusal. */
    begin_test("csprng_id_used");
    hooks_reset(&h);
    attempt(&r, &h, approve, &o);
    verdict(&r, current_test, PAM_SUCCESS, want, frames(want, ID5A, "begin_basic", "commit"),
            "want SUCCESS with BEGIN and COMMIT carrying the drawn ID");
    check(h.random_calls == 1, current_test, "want exactly one CSPRNG draw");

    begin_test("begin_write_zero_bytes");
    hooks_reset(&h); h.send_budget = 0;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL after a write error with 0 bytes written");

    begin_test("read_error_before_greeting");
    hooks_reset(&h); h.recv_budget = 0;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");

    /* ---- T1: after any BEGIN byte, PAM_AUTH_ERR ---- */

    begin_test("begin_write_partial");
    hooks_reset(&h); h.send_budget = 10;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL) - begin_len + 10,
            "want AUTH_ERR after the first 10 BEGIN bytes");

    begin_test("begin_write_all_but_one");
    hooks_reset(&h); h.send_budget = (long)begin_len - 1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL) - 1,
            "want AUTH_ERR one byte short of BEGIN");

    begin_test("commit_write_fails");
    hooks_reset(&h); h.send_budget = (long)begin_len;
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
            "want AUTH_ERR with BEGIN only");

    begin_test("commit_write_partial");
    hooks_reset(&h); h.send_budget = (long)(begin_len + 5);
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", "commit") - commit_len + 5,
            "want AUTH_ERR after BEGIN and 5 COMMIT bytes");

    begin_test("read_error_after_begin");
    hooks_reset(&h); h.recv_budget = PPAM3_HEADER_LEN; /* the GREETING, then EIO */
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
            "want AUTH_ERR with BEGIN only");

    /* ---- T1: exact deadlines on the fake clock (§3.6 rule 3, revision 12) ---- */

    o = base; o.g_ms = 300; o.t_ms = 1200;
    {
        static const struct step g_exact[] = {WAIT_ORIGIN, SLEEP(100), RUNNING, CLOCK(299), SLEEP(400), RUNNING, CLOCK(300), END};
        begin_test("greeting_deadline_exact");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, g_exact, &o);
        verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL at G, nothing sent");
        check(!r.d.early_return && !r.d.aborted, current_test, "returned before G (at G - 1 ms or earlier)");
    }
    {
        static const struct step t_exact[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"), WAIT_SHOWN,
                                              SLEEP(100), RUNNING, CLOCK(1199), SLEEP(400), RUNNING, CLOCK(1200),
                                              END};
        begin_test("total_deadline_exact");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, t_exact, &o);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "want AUTH_ERR at T with BEGIN only");
        check(!r.d.early_return && !r.d.aborted, current_test, "returned before T (at T - 1 ms or earlier)");
    }
    {
        /* PREPARED processed at T - 1 ms gets COMMIT; at T or T + 1 ms it does not. */
        static const struct step p_before[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"), WAIT_SHOWN,
                                               CLOCK(1199), FRAME("prepared"), EXPECT_COMMIT,
                                               FRAME("result_approved"), SEND_EOF, END};
        static const struct step p_at[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"), WAIT_SHOWN,
                                           CLOCK(1200), FRAME("prepared"), END};
        static const struct step p_after[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"), WAIT_SHOWN,
                                              CLOCK(1201), FRAME("prepared"), END};
        begin_test("prepared_at_t_minus_1");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, p_before, &o);
        verdict(&r, current_test, PAM_SUCCESS, want, frames(want, IID, "begin_basic", "commit"),
                "want COMMIT and SUCCESS");
        begin_test("prepared_at_t");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, p_at, &o);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "want AUTH_ERR and no COMMIT");
        begin_test("prepared_at_t_plus_1");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, p_after, &o);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "want AUTH_ERR and no COMMIT");
    }
    {
        /* T is absolute and checked on every wake: bytes still arriving after T
         * neither extend it nor get processed, so the NOTICE completed after T
         * is never shown. */
        static const struct step dribble[] = {FRAME("greeting"), EXPECT_BEGIN, FRAG("notice_basic", 0, 20),
                                              CLOCK(1200), FRAG("notice_basic", 20, -1), END};
        begin_test("deadline_during_fragmented_input");
        hooks_reset(&h); h.use_fake_clock = 1;
        attempt(&r, &h, dribble, &o);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "want AUTH_ERR with BEGIN only");
        check(r.rc == PAM_AUTH_ERR && g_shown.n == 0, current_test, "NOTICE completed after T was shown");
    }

    /* ---- T1: wall-clock smoke checks (generous bounds; exactness is above) ---- */

    begin_test("smoke_greeting_deadline_wall_clock");
    hooks_reset(&h); h.use_fake_clock = 0;
    o = base; o.g_ms = 300; o.t_ms = 3000;
    {
        static const struct step silent[] = {END};
        attempt(&r, &h, silent, &o);
    }
    snprintf(msg, sizeof(msg), "want UNAVAIL no earlier than G (300 ms) and within 3 s; took %lld ms",
             (long long)r.elapsed_ms);
    check(r.rc == PAM_AUTHINFO_UNAVAIL && r.elapsed_ms >= 295 && r.elapsed_ms < 3000 && clean(&r),
          current_test, msg);

    /* G is generous here so a late GREETING under load cannot turn this into UNAVAIL. */
    begin_test("smoke_total_deadline_wall_clock");
    hooks_reset(&h); h.use_fake_clock = 0;
    o = base; o.g_ms = 1000; o.t_ms = 1200;
    attempt(&r, &h, greet_then_hang, &o);
    snprintf(msg, sizeof(msg), "want AUTH_ERR no earlier than T (1200 ms) and within 5 s; took %lld ms",
             (long long)r.elapsed_ms);
    check(r.rc == PAM_AUTH_ERR && r.elapsed_ms >= 1195 && r.elapsed_ms < 5000 && clean(&r), current_test, msg);

    /* ---- T1: a pending interrupt (§3.6 rule 8, revision 27) ----
     * The fake clock stays frozen, so no deadline can end these waits: only
     * the interrupt check can, and it must run at least every 100 ms of real
     * time (bound here: INTERRUPT_BOUND_MS from INTERRUPT to return). */

    begin_test("interrupt_before_connect");
    hooks_reset(&h); h.interrupt = 1;
    attempt(&r, &h, fallback, &base);
    check(r.rc == PAM_AUTH_ERR && received_is(&r, want, 0) && clean(&r) && !h.connect_called, current_test,
          "want AUTH_ERR without connecting");

    begin_test("interrupt_check_fails");
    hooks_reset(&h); h.interrupt = -1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, 0, "a failed check counts as pending: want AUTH_ERR, nothing sent");

    {
        static const struct step at_greeting[] = {WAIT_ORIGIN, SLEEP(50), INTERRUPT, END};
        static const struct step after_begin[] = {FRAME("greeting"), EXPECT_BEGIN, SLEEP(50), INTERRUPT, END};
        static const struct step after_notice[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                   WAIT_SHOWN, SLEEP(50), INTERRUPT, END};
        static const struct step with_prepared[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                    WAIT_SHOWN, INTERRUPT, FRAME("prepared"), END};
        const struct {
            const char *name;
            const struct step *script;
            const char *sent; /* frame the daemon receives, or NULL */
        } cases[] = {
            {"interrupt_waiting_for_greeting", at_greeting, NULL},
            {"interrupt_after_begin", after_begin, "begin_basic"},
            {"interrupt_after_notice", after_notice, "begin_basic"},
            {"interrupt_with_prepared", with_prepared, "begin_basic"},
        };
        for (size_t i = 0; i < ARRAY_LEN(cases); i++) {
            begin_test(cases[i].name);
            hooks_reset(&h);
            attempt(&r, &h, cases[i].script, &base);
            verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, cases[i].sent, NULL),
                    "want AUTH_ERR, nothing written after the interrupt, no COMMIT");
            int64_t took = r.returned_at - h.interrupt_at;
            snprintf(msg, sizeof(msg), "want a return within %d ms of the interrupt; took %lld ms",
                     INTERRUPT_BOUND_MS, (long long)took);
            check(h.interrupt_at > 0 && took >= 0 && took <= INTERRUPT_BOUND_MS, current_test, msg);
        }
    }
    {
        /* After COMMIT the shim stops checking: the approval may be consumed. */
        static const struct step after_commit[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                   FRAME("prepared"), EXPECT_COMMIT, INTERRUPT, SLEEP(300),
                                                   FRAME("result_approved"), SEND_EOF, END};
        begin_test("interrupt_after_commit_not_checked");
        hooks_reset(&h);
        attempt(&r, &h, after_commit, &base);
        verdict(&r, current_test, PAM_SUCCESS, want, frames(want, IID, "begin_basic", "commit"),
                "want SUCCESS: an interrupt after COMMIT does not end the attempt");
    }
    {
        /* The real check: sigpending() for the calling thread, consuming nothing
         * and leaving the signal mask as it was. */
        static const int sigs[] = {SIGINT, SIGQUIT, SIGHUP, SIGTERM, SIGUSR1};
        static const char *names[] = {"real_pending_sigint", "real_pending_sigquit", "real_pending_sighup",
                                      "real_pending_sigterm", "real_pending_sigusr1_ignored"};
        for (size_t i = 0; i < ARRAY_LEN(sigs); i++) {
            sigset_t one, before, after, pending;
            sigemptyset(&one);
            sigaddset(&one, sigs[i]);
            pthread_sigmask(SIG_BLOCK, &one, &before);
            pthread_kill(pthread_self(), sigs[i]);
            begin_test(names[i]);
            hooks_reset(&h);
            o = base; o.real_interrupt = 1;
            int is_interrupt = sigs[i] != SIGUSR1;
            attempt(&r, &h, is_interrupt ? fallback : approve, &o);
            int ok = is_interrupt
                         ? r.rc == PAM_AUTH_ERR && received_is(&r, want, 0) && clean(&r) && !h.connect_called
                         : r.rc == PAM_SUCCESS && clean(&r)
                               && received_is(&r, want, frames(want, IID, "begin_basic", "commit"));
            pthread_sigmask(SIG_BLOCK, NULL, &after);
            sigpending(&pending);
            ok = ok && sigismember(&pending, sigs[i]) == 1 && sigismember(&after, sigs[i]) == 1
                 && sigismember(&after, SIGALRM) == sigismember(&before, SIGALRM);
            check(ok, current_test,
                  is_interrupt ? "want AUTH_ERR without connecting, the signal still pending, the mask unchanged"
                               : "a pending SIGUSR1 is not an interrupt: want SUCCESS, the signal still pending");
            struct timespec zero = {0, 0};
            sigtimedwait(&one, NULL, &zero);
            pthread_sigmask(SIG_SETMASK, &before, NULL);
        }
    }
    {
        /* A real SIGINT arriving while the shim waits after NOTICE: found by
         * the periodic check, left pending, and the mask left as it was. */
        static const struct step raise_after_notice[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                         WAIT_SHOWN, SLEEP(50), RAISE_SIGINT, END};
        sigset_t one, before, after, pending;
        sigemptyset(&one);
        sigaddset(&one, SIGINT);
        pthread_sigmask(SIG_BLOCK, &one, &before);
        begin_test("real_sigint_during_wait");
        hooks_reset(&h);
        o = base; o.real_interrupt = 1;
        attempt(&r, &h, raise_after_notice, &o);
        pthread_sigmask(SIG_BLOCK, NULL, &after);
        sigpending(&pending);
        int64_t took = r.returned_at - h.interrupt_at;
        int ok = r.rc == PAM_AUTH_ERR && clean(&r) && received_is(&r, want, frames(want, IID, "begin_basic", NULL))
                 && h.interrupt_at > 0 && took >= 0 && took <= INTERRUPT_BOUND_MS
                 && sigismember(&pending, SIGINT) == 1 && sigismember(&after, SIGINT) == 1
                 && sigismember(&after, SIGALRM) == sigismember(&before, SIGALRM);
        snprintf(msg, sizeof(msg), "want AUTH_ERR with BEGIN only within %d ms, SIGINT still pending and blocked; "
                 "rc %d, took %lld ms", INTERRUPT_BOUND_MS, r.rc, (long long)took);
        check(ok, current_test, msg);
        struct timespec zero = {0, 0};
        sigtimedwait(&one, NULL, &zero);
        pthread_sigmask(SIG_SETMASK, &before, NULL);
    }

    /* ---- shim edge-case regression tests ---- */
    {
        /* SHIM-01: an approval already waiting when PREPARED is read was sent
         * before COMMIT: no COMMIT, PAM_AUTH_ERR. */
        static const struct step early_approval[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                     WAIT_SHOWN, FRAME("prepared+result_approved"), SEND_EOF, END};
        begin_test("approved_before_commit");
        hooks_reset(&h);
        attempt(&r, &h, early_approval, &base);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "want AUTH_ERR and no COMMIT when RESULT(APPROVED) precedes it");
    }
    /* SHIM-02: deadlines are checked again after each read. */
    begin_test("greeting_completed_at_g");
    hooks_reset(&h);
    h.clock_jump_at_got = PPAM3_HEADER_LEN;
    h.clock_jump_to = FAKE_BASE + 300; /* G */
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "a GREETING completed at G: want UNAVAIL, nothing sent");

    begin_test("eof_at_t");
    hooks_reset(&h);
    h.clock_at_eof = FAKE_BASE + 1200; /* T */
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", "commit"),
            "EOF after RESULT(APPROVED) seen at T: want AUTH_ERR");

    /* SHIM-03: an EINTR retry goes through the rule 8 and deadline checks. */
    begin_test("eintr_then_interrupt_during_final_read");
    hooks_reset(&h);
    {
        uint8_t tmp[64];
        h.recv_eintr_at_got = (long)(PPAM3_HEADER_LEN + frames(tmp, IID, "result_not_dispatched", NULL));
    }
    h.eintr_sets_interrupt = 1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
            "an interrupt raised by an EINTR'd read: want AUTH_ERR, not the fallback");

    begin_test("eintr_then_interrupt_before_commit");
    hooks_reset(&h);
    h.send_eintr_at_sent = (long)begin_len;
    h.eintr_sets_interrupt = 1;
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
            "an interrupt raised by an EINTR'd COMMIT write: want AUTH_ERR, no COMMIT");

    /* SHIM-04: a short write fails even if the rest could follow. */
    begin_test("begin_short_write");
    hooks_reset(&h);
    h.send_chunk = 10;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL) - begin_len + 10,
            "want AUTH_ERR after a 10-byte short write of BEGIN");

    /* SHIM-05: a clock that cannot be read fails closed. */
    begin_test("clock_fails");
    hooks_reset(&h);
    h.clock_fails = 1;
    attempt(&r, &h, fallback, &base);
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "no clock: want UNAVAIL, nothing sent");

    begin_test("clock_fails_after_begin");
    hooks_reset(&h);
    h.clock_fails_at_sent = (long)begin_len;
    attempt(&r, &h, approve, &base);
    verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
            "the clock fails after BEGIN: want AUTH_ERR, no COMMIT");

    /* SHIM-06: each frame is read as its header, then exactly its body. */
    begin_test("reads_header_then_body");
    hooks_reset(&h);
    attempt(&r, &h, approve, &base);
    snprintf(msg, sizeof(msg), "want no read request above one frame body (260 bytes); largest %ld",
             h.max_recv_request);
    check(r.rc == PAM_SUCCESS && clean(&r) && h.max_recv_request <= 260, current_test, msg);

    /* ---- additional shim edge-case regression tests ---- */
    {
        /* SHIM-01 (retry): the COMMIT write would block, and RESULT(APPROVED)
         * and EOF arrive before the retry; they were sent before COMMIT, so
         * no COMMIT and PAM_AUTH_ERR. */
        static const struct step prepared_only[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                    WAIT_SHOWN, FRAME("prepared"), END};
        begin_test("approved_during_commit_retry");
        hooks_reset(&h);
        h.send_eagain_at_sent = (long)begin_len;
        h.eagain_injects = "result_approved";
        attempt(&r, &h, prepared_only, &base);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "RESULT(APPROVED) arriving while COMMIT would block: want AUTH_ERR, no COMMIT");
        check(h.eintr_fired, current_test, "the EAGAIN was never injected");
    }
    {
        /* SHIM-07: a signal that becomes pending as the EOF after
         * RESULT(NOT_DISPATCHED) wakes the wait still wins (rule 8 until COMMIT). */
        static const struct step late_eof[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("result_not_dispatched"),
                                               SLEEP(40), SEND_EOF, END};
        uint8_t tmp[64];
        begin_test("interrupt_as_final_eof_wakes");
        hooks_reset(&h);
        h.interrupt_when_readable = 1;
        h.interrupt_readable_got = (long)(PPAM3_HEADER_LEN + frames(tmp, IID, "result_not_dispatched", NULL));
        attempt(&r, &h, late_eof, &base);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "an interrupt pending when the final EOF wakes the wait: want AUTH_ERR, not UNAVAIL");

        begin_test("interrupt_with_final_eof_read");
        hooks_reset(&h);
        h.interrupt_at_eof = 1;
        attempt(&r, &h, fallback, &base);
        verdict(&r, current_test, PAM_AUTH_ERR, want, frames(want, IID, "begin_basic", NULL),
                "an interrupt pending once the final EOF is read: want AUTH_ERR, not UNAVAIL");

        begin_test("no_interrupt_check_after_commit_at_eof");
        hooks_reset(&h);
        h.interrupt_at_eof = 1;
        attempt(&r, &h, approve, &base);
        verdict(&r, current_test, PAM_SUCCESS, want, frames(want, IID, "begin_basic", "commit"),
                "an interrupt after COMMIT is not checked: want SUCCESS");
    }

    /* ---- hooks: a partial table uses the real calls for the rest ---- */

    begin_test("smoke_partial_hook_table");
    hooks_reset(&h);
    o = base; o.id = ID_REAL; o.partial_hooks = 1; o.g_ms = 5000; o.t_ms = 10000;
    attempt(&r, &h, approve, &o);
    {
        static const uint8_t zero[16];
        int ok = r.rc == PAM_SUCCESS && clean(&r) && r.d.received_len == begin_len + commit_len
                 && memcmp(r.d.id, zero, 16) != 0;
        if (ok) {
            frames(want, r.d.id, "begin_basic", "commit");
            ok = memcmp(r.d.received, want, begin_len + commit_len) == 0;
        }
        check(ok, current_test, "want SUCCESS with a real, non-zero CSPRNG ID in BEGIN and COMMIT");
    }

    /* A NULL hook table: ppam3_client_run with real calls on a connected socket, which it must not close. */
    begin_test("smoke_client_run_no_hooks");
    hooks_reset(&h);
    o = base; o.client_run_no_hooks = 1; o.g_ms = 5000; o.t_ms = 10000;
    attempt(&r, &h, approve, &o);
    check(r.rc == PAM_SUCCESS && !r.d.rescued && r.fd_open_after
          && received_is(&r, want, frames(want, IID, "begin_basic", "commit")),
          current_test, "want SUCCESS, BEGIN and COMMIT, and the caller's socket left open");

    /* ---- params API display: PAM_SILENT (T2) ---- */

    begin_test("params_silent");
    hooks_reset(&h);
    o = base; o.pam_silent = 1;
    attempt(&r, &h, approve, &o);
    check(r.rc == PAM_SUCCESS && clean(&r) && g_shown.notices == 1 && g_shown.results == 0, current_test,
          "want SUCCESS, NOTICE shown, RESULT text hidden");
    begin_test("params_deny_silent");
    hooks_reset(&h);
    {
        static const struct step deny_text[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_basic"),
                                                FRAME("result_control_chars"), SEND_EOF, END};
        o = base; o.pam_silent = 1;
        attempt(&r, &h, deny_text, &o);
        check(r.rc == PAM_ABORT && clean(&r) && g_shown.notices == 1 && g_shown.results == 1, current_test,
              "want ABORT, NOTICE and the denial text both shown despite PAM_SILENT (revision 36)");
    }
    begin_test("params_not_silent");
    hooks_reset(&h);
    o = base;
    attempt(&r, &h, approve, &o);
    check(r.rc == PAM_SUCCESS && clean(&r) && g_shown.notices == 1 && g_shown.results == 1
          && shown_is_bytes(1, "Approved"),
          current_test, "want RESULT text 'Approved' shown");

    /* ---- T2: through the real PAM conversation ---- */

    static const struct step approve_ctl[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_control_chars"),
                                              FRAME("prepared"), EXPECT_COMMIT, FRAME("result_approved"),
                                              SEND_EOF, END};
    static const struct step deny_ctl[] = {FRAME("greeting"), EXPECT_BEGIN, FRAME("notice_control_chars"),
                                           FRAME("result_control_chars"), SEND_EOF, END};
    struct pam_conv pc = {conv, NULL};
    pam_handle_t *pamh = NULL;
    struct {
        const char *name;
        const struct step *script;
        int flags;
        int conv_fails;
        int rc;
        int shown;             /* expected conversation messages */
        const char *second;    /* display vector of the second message, or bytes when second_raw */
        int second_raw;
        const char *after;     /* frame after BEGIN, or NULL */
    } conv_cases[] = {
        {"conv_approve_silent", approve_ctl, PAM_SILENT, 0, PAM_SUCCESS, 1, NULL, 0, "commit"},
        {"conv_approve_not_silent", approve_ctl, 0, 0, PAM_SUCCESS, 2, "Approved", 1, "commit"},
        /* Revision 36 (ADR 0012): a valid DENIED returns PAM_ABORT, and its
         * text is shown even with PAM_SILENT. */
        {"conv_deny_not_silent", deny_ctl, 0, 0, PAM_ABORT, 2, "result_text_control_chars", 0, NULL},
        {"conv_deny_silent", deny_ctl, PAM_SILENT, 0, PAM_ABORT, 2, "result_text_control_chars", 0, NULL},
        {"conv_failure_ignored", approve_ctl, 0, 1, PAM_SUCCESS, 2, "Approved", 1, "commit"},
    };
    for (size_t i = 0; i < ARRAY_LEN(conv_cases); i++) {
        begin_test(conv_cases[i].name);
        pamh = start_pam("alice", &pc);
        pam_set_item(pamh, PAM_RUSER, "alice");
        hooks_reset(&h);
        g_conv_fails = conv_cases[i].conv_fails;
        o = base; o.id = ID_HOOK; o.pamh = pamh; o.flags = conv_cases[i].flags;
        attempt(&r, &h, conv_cases[i].script, &o);
        g_conv_fails = 0;
        int ok = r.rc == conv_cases[i].rc && clean(&r)
                 && received_is(&r, want, frames(want, ID5A, "begin_basic", conv_cases[i].after))
                 && g_shown.n == conv_cases[i].shown && shown_is(0, "notice_text_control_chars");
        if (ok && conv_cases[i].second)
            ok = conv_cases[i].second_raw ? shown_is_bytes(1, conv_cases[i].second)
                                          : shown_is(1, conv_cases[i].second);
        snprintf(msg, sizeof(msg), "want rc %d and %d sanitized PAM_TEXT_INFO message(s); got rc %d, %d message(s)",
                 conv_cases[i].rc, conv_cases[i].shown, r.rc, g_shown.n);
        check(ok, current_test, msg);
        pam_end(pamh, PAM_SUCCESS);
    }

    /* PAM items: PAM_RUSER unset is sent as length 0; an unobtainable or empty user is rule 1. */
    begin_test("conv_ruser_unset");
    pamh = start_pam("alice", &pc);
    hooks_reset(&h);
    o = base; o.id = ID_HOOK; o.pamh = pamh; o.flags = PAM_SILENT; o.begin_name = "begin_empty_ruser";
    attempt(&r, &h, approve, &o);
    verdict(&r, current_test, PAM_SUCCESS, want, frames(want, ID5A, "begin_empty_ruser", "commit"),
            "want SUCCESS with ruser_len 0");
    pam_end(pamh, PAM_SUCCESS);

    begin_test("conv_user_unobtainable");
    pamh = start_pam(NULL, &pc);
    hooks_reset(&h);
    g_conv_fails = 1;
    o = base; o.id = ID_HOOK; o.pamh = pamh;
    attempt(&r, &h, fallback, &o);
    g_conv_fails = 0;
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    pam_end(pamh, PAM_SUCCESS);

    /* An invalid PAM_SERVICE (empty, or 65 bytes: §3.3 allows 1-64) is rule 1.
     * PAM_SERVICE cannot be unset through pam_set_item. */
    static const char *bad_services[] = {"", "sssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssss"};
    static const char *bad_service_names[] = {"conv_service_empty", "conv_service_65"};
    for (size_t i = 0; i < ARRAY_LEN(bad_services); i++) {
        begin_test(bad_service_names[i]);
        pamh = start_pam("alice", &pc);
        pam_set_item(pamh, PAM_SERVICE, bad_services[i]);
        pam_set_item(pamh, PAM_RUSER, "alice");
        hooks_reset(&h);
        o = base; o.id = ID_HOOK; o.pamh = pamh;
        attempt(&r, &h, fallback, &o);
        verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
        pam_end(pamh, PAM_SUCCESS);
    }

    begin_test("conv_user_empty");
    pamh = start_pam(NULL, &pc);
    pam_set_item(pamh, PAM_USER, "");
    hooks_reset(&h);
    g_conv_fails = 1;
    o = base; o.id = ID_HOOK; o.pamh = pamh;
    attempt(&r, &h, fallback, &o);
    g_conv_fails = 0;
    verdict(&r, current_test, PAM_AUTHINFO_UNAVAIL, want, 0, "want UNAVAIL, nothing sent");
    pam_end(pamh, PAM_SUCCESS);

    remove_confdir();
    printf("fault injection        %3d/%3d passed\n", checks - failures, checks);
    if (failures) {
        printf("RED: %d of %d IPC v3 fault-injection checks failed\n", failures, checks);
        return 1;
    }
    printf("GREEN: all %d IPC v3 fault-injection checks passed\n", checks);
    return 0;
}

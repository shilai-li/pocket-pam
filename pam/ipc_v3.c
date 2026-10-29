/*
 * IPC v3 client (docs/protocol_v2.md §3): the shim side of auth.sock.
 *
 * The shim decides nothing about authentication. It reports the PAM account,
 * service, and requester to the root daemon, relays the daemon's NOTICE text,
 * sends COMMIT for a PREPARED that arrives in time, and maps the daemon's
 * RESULT to one of five PAM codes (PAM_SUCCESS, PAM_AUTH_ERR, PAM_ABORT,
 * PAM_AUTHINFO_UNAVAIL, PAM_USER_UNKNOWN), failing closed under §3.6. It never
 * parses CBOR, holds keys, or retries (§3.6 rule 7).
 *
 * The behaviour is fixed by tests/vectors/ipc_v3.json (tests/test_ipc_v3.c)
 * and the fault-injection suite (tests/test_ipc_v3_faults.c); the reference
 * model is tools/reference/protocol_v2_reference.py (shim_run).
 */
#define _GNU_SOURCE
#include "ipc_v3.h"

#include <errno.h>
#include <poll.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SOCKET_PATH "/run/pocket-pam/auth.sock"

/* Frame types (§3.3). */
enum {
    T_BEGIN = 0x01,
    T_NOTICE = 0x02,
    T_PREPARED = 0x03,
    T_COMMIT = 0x04,
    T_ABORT = 0x05,
    T_RESULT = 0x06,
    T_GREETING = 0x07,
};

/* RESULT statuses (§3.5). */
enum {
    S_APPROVED = 0x00,
    S_DENIED = 0x01,
    S_NOT_DISPATCHED = 0x02,
    S_NO_ENROLLMENT = 0x03,
    S_INTERNAL_ERROR = 0x04,
    S_FAILED_AFTER_DISPATCH = 0x05,
    S_USER_CHOSE_PASSWORD = 0x06,
};

/* §3.6 rule 8: how often a wait looks for a pending interrupt, in ms. */
#define INTERRUPT_SLICE_MS 100

static const uint8_t MAGIC[4] = {'P', 'P', 'A', 'M'};
static const uint8_t ZERO_ID[16];

const char *ppam3_err_name(int err)
{
    switch (err) {
    case PPAM3_OK: return "ok";
    case PPAM3_ERR_TRUNCATED: return "truncated";
    case PPAM3_ERR_BAD_MAGIC: return "bad_magic";
    case PPAM3_ERR_BAD_VERSION: return "bad_version";
    case PPAM3_ERR_BAD_TYPE: return "bad_type";
    case PPAM3_ERR_BAD_FLAGS: return "bad_flags";
    case PPAM3_ERR_BAD_IPC_ID: return "bad_ipc_id";
    case PPAM3_ERR_BODY_TOO_LONG: return "body_too_long";
    case PPAM3_ERR_BAD_LENGTH: return "bad_length";
    case PPAM3_ERR_BAD_FIELD_LENGTH: return "bad_field_length";
    case PPAM3_ERR_BAD_UTF8: return "bad_utf8";
    case PPAM3_ERR_BAD_CHARACTERS: return "bad_characters";
    case PPAM3_ERR_BUFFER_TOO_SMALL: return "buffer_too_small";
    case PPAM3_ERR_NOT_IMPLEMENTED: return "not_implemented";
    default: return "unknown";
    }
}

/* ---- text rules (§3.3) ---- */

/* Strict UTF-8, as Python's strict decoder: no overlong forms, surrogates, or
 * code points above U+10FFFF. Returns 0 and advances *i, or -1. */
static int utf8_next(const uint8_t *s, size_t len, size_t *i, uint32_t *cp)
{
    uint8_t c = s[*i];
    size_t n;
    uint32_t min;
    if (c < 0x80) {
        *cp = c;
        *i += 1;
        return 0;
    }
    if (c >= 0xC2 && c <= 0xDF) {
        n = 1;
        *cp = c & 0x1F;
        min = 0x80;
    } else if (c >= 0xE0 && c <= 0xEF) {
        n = 2;
        *cp = c & 0x0F;
        min = 0x800;
    } else if (c >= 0xF0 && c <= 0xF4) {
        n = 3;
        *cp = c & 0x07;
        min = 0x10000;
    } else {
        return -1;
    }
    if (n >= len - *i)
        return -1;
    for (size_t k = 1; k <= n; k++) {
        uint8_t b = s[*i + k];
        if ((b & 0xC0) != 0x80)
            return -1;
        *cp = (*cp << 6) | (b & 0x3F);
    }
    if (*cp < min || *cp > 0x10FFFF || (*cp >= 0xD800 && *cp <= 0xDFFF))
        return -1;
    *i += n + 1;
    return 0;
}

static int utf8_valid(const uint8_t *s, size_t len)
{
    size_t i = 0;
    uint32_t cp;
    while (i < len)
        if (utf8_next(s, len, &i, &cp) != 0)
            return 0;
    return 1;
}

/* C0, DEL, and C1 are not allowed in user, service, or ruser. */
static int identity_char_ok(uint32_t cp)
{
    return !(cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F));
}

/* §3.3: length, then UTF-8 (whole field), then characters. */
static int validate_identity(const uint8_t *s, size_t len, size_t min, size_t max)
{
    if (len < min || len > max)
        return PPAM3_ERR_BAD_FIELD_LENGTH;
    if (!utf8_valid(s, len))
        return PPAM3_ERR_BAD_UTF8;
    size_t i = 0;
    uint32_t cp;
    while (i < len) {
        utf8_next(s, len, &i, &cp);
        if (!identity_char_ok(cp))
            return PPAM3_ERR_BAD_CHARACTERS;
    }
    return PPAM3_OK;
}

static int validate_msg(const uint8_t *s, size_t len)
{
    if (len > 256)
        return PPAM3_ERR_BAD_FIELD_LENGTH;
    return utf8_valid(s, len) ? PPAM3_OK : PPAM3_ERR_BAD_UTF8;
}

/* ---- frames (§3.2-§3.3) ---- */

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void put16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t max_body(uint8_t type)
{
    switch (type) {
    case T_BEGIN: return 582;
    case T_NOTICE: return 258;
    case T_RESULT: return 260;
    default: return 0;
    }
}

static int type_allowed(uint8_t type, enum ppam3_direction dir)
{
    if (dir == PPAM3_DAEMON_TO_SHIM)
        return type == T_GREETING || type == T_NOTICE || type == T_PREPARED || type == T_RESULT;
    return type == T_BEGIN || type == T_COMMIT || type == T_ABORT;
}

/* The checks that need only the header, in §3.3 order. expected_id, when not
 * NULL, is the connection's ipc_id (checked before body_len). */
static int decode_header(const uint8_t *buf, size_t len, enum ppam3_direction dir,
                         const uint8_t *expected_id, uint8_t *type_out, size_t *body_len_out)
{
    if (len < PPAM3_HEADER_LEN)
        return PPAM3_ERR_TRUNCATED;
    if (memcmp(buf, MAGIC, 4) != 0)
        return PPAM3_ERR_BAD_MAGIC;
    if (buf[4] != 0x03)
        return PPAM3_ERR_BAD_VERSION;
    uint8_t type = buf[5];
    if (!type_allowed(type, dir))
        return PPAM3_ERR_BAD_TYPE;
    if (buf[6] != 0 || buf[7] != 0)
        return PPAM3_ERR_BAD_FLAGS;
    const uint8_t *id = buf + 8;
    int zero = memcmp(id, ZERO_ID, 16) == 0;
    if (type == T_GREETING ? !zero : zero)
        return PPAM3_ERR_BAD_IPC_ID;
    if (expected_id && type != T_GREETING && memcmp(id, expected_id, 16) != 0)
        return PPAM3_ERR_BAD_IPC_ID;
    size_t body_len = be16(buf + 24);
    if (body_len > max_body(type))
        return PPAM3_ERR_BODY_TOO_LONG;
    *type_out = type;
    *body_len_out = body_len;
    return PPAM3_OK;
}

int ppam3_decode_frame(const uint8_t *buf, size_t len, enum ppam3_direction dir,
                       struct ppam3_frame *out, size_t *consumed)
{
    uint8_t type;
    size_t body_len;
    int rc = decode_header(buf, len, dir, NULL, &type, &body_len);
    if (rc != PPAM3_OK)
        return rc;
    if (len < PPAM3_HEADER_LEN + body_len)
        return PPAM3_ERR_TRUNCATED;
    const uint8_t *body = buf + PPAM3_HEADER_LEN;
    memset(out, 0, sizeof(*out));
    out->type = type;
    memcpy(out->ipc_id, buf + 8, 16);
    if (type == T_BEGIN) {
        if (body_len < 6)
            return PPAM3_ERR_BAD_LENGTH;
        size_t ul = be16(body), sl = be16(body + 2), rl = be16(body + 4);
        if (6 + ul + sl + rl != body_len)
            return PPAM3_ERR_BAD_LENGTH;
        const uint8_t *user = body + 6, *service = user + ul, *ruser = service + sl;
        if ((rc = validate_identity(user, ul, 1, 256)) != PPAM3_OK)
            return rc;
        if ((rc = validate_identity(service, sl, 1, 64)) != PPAM3_OK)
            return rc;
        if (rl && (rc = validate_identity(ruser, rl, 1, 256)) != PPAM3_OK)
            return rc;
        out->user = user;
        out->user_len = ul;
        out->service = service;
        out->service_len = sl;
        out->ruser = ruser;
        out->ruser_len = rl;
    } else if (type == T_NOTICE) {
        if (body_len < 2)
            return PPAM3_ERR_BAD_LENGTH;
        size_t ml = be16(body);
        if (2 + ml != body_len)
            return PPAM3_ERR_BAD_LENGTH;
        if ((rc = validate_msg(body + 2, ml)) != PPAM3_OK)
            return rc;
        out->msg = body + 2;
        out->msg_len = ml;
    } else if (type == T_RESULT) {
        if (body_len < 4)
            return PPAM3_ERR_BAD_LENGTH;
        size_t ml = be16(body + 2);
        if (4 + ml != body_len)
            return PPAM3_ERR_BAD_LENGTH;
        if ((rc = validate_msg(body + 4, ml)) != PPAM3_OK)
            return rc;
        out->status = body[0];
        out->reason = body[1];
        out->msg = body + 4;
        out->msg_len = ml;
    } else if (body_len != 0) {
        return PPAM3_ERR_BAD_LENGTH; /* unreachable: bounded to 0 above */
    }
    *consumed = PPAM3_HEADER_LEN + body_len;
    return PPAM3_OK;
}

static int encode_header(uint8_t type, const uint8_t ipc_id[16], size_t body_len, uint8_t *out, size_t cap)
{
    if (cap < PPAM3_HEADER_LEN + body_len)
        return PPAM3_ERR_BUFFER_TOO_SMALL;
    memcpy(out, MAGIC, 4);
    out[4] = 0x03;
    out[5] = type;
    out[6] = out[7] = 0;
    memcpy(out + 8, ipc_id, 16);
    put16(out + 24, body_len);
    return PPAM3_OK;
}

int ppam3_encode_begin(const uint8_t ipc_id[16],
                       const uint8_t *user, size_t user_len,
                       const uint8_t *service, size_t service_len,
                       const uint8_t *ruser, size_t ruser_len,
                       uint8_t *out, size_t cap, size_t *out_len)
{
    int rc;
    if (memcmp(ipc_id, ZERO_ID, 16) == 0)
        return PPAM3_ERR_BAD_IPC_ID;
    if ((rc = validate_identity(user, user_len, 1, 256)) != PPAM3_OK)
        return rc;
    if ((rc = validate_identity(service, service_len, 1, 64)) != PPAM3_OK)
        return rc;
    /* An unset or invalid PAM_RUSER is sent as length 0 (§3.6 rule 1). */
    if (!ruser || ruser_len == 0 || validate_identity(ruser, ruser_len, 1, 256) != PPAM3_OK)
        ruser_len = 0;
    size_t body_len = 6 + user_len + service_len + ruser_len;
    if ((rc = encode_header(T_BEGIN, ipc_id, body_len, out, cap)) != PPAM3_OK)
        return rc;
    uint8_t *b = out + PPAM3_HEADER_LEN;
    put16(b, user_len);
    put16(b + 2, service_len);
    put16(b + 4, ruser_len);
    memcpy(b + 6, user, user_len);
    memcpy(b + 6 + user_len, service, service_len);
    if (ruser_len)
        memcpy(b + 6 + user_len + service_len, ruser, ruser_len);
    *out_len = PPAM3_HEADER_LEN + body_len;
    return PPAM3_OK;
}

int ppam3_encode_commit(const uint8_t ipc_id[16], uint8_t *out, size_t cap, size_t *out_len)
{
    int rc = encode_header(T_COMMIT, ipc_id, 0, out, cap);
    if (rc == PPAM3_OK)
        *out_len = PPAM3_HEADER_LEN;
    return rc;
}

int ppam3_encode_abort(const uint8_t ipc_id[16], uint8_t *out, size_t cap, size_t *out_len)
{
    int rc = encode_header(T_ABORT, ipc_id, 0, out, cap);
    if (rc == PPAM3_OK)
        *out_len = PPAM3_HEADER_LEN;
    return rc;
}

int ppam3_sanitize_display(const uint8_t *msg, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!utf8_valid(msg, len))
        return PPAM3_ERR_BAD_UTF8;
    size_t i = 0, n = 0;
    while (i < len) {
        size_t start = i;
        uint32_t cp;
        utf8_next(msg, len, &i, &cp);
        if (cp != '\n' && !identity_char_ok(cp))
            continue;
        if (n + (i - start) > cap)
            return PPAM3_ERR_BUFFER_TOO_SMALL;
        memcpy(out + n, msg + start, i - start);
        n += i - start;
    }
    *out_len = n;
    return PPAM3_OK;
}

/* ---- the client (§3.4-§3.6) ---- */

/* Milliseconds on CLOCK_BOOTTIME, or -1 if the clock cannot be read. A
 * negative time is a failure everywhere: every deadline counts as passed. */
static int64_t real_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0)
        return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

struct io {
#ifdef PPAM3_TESTING
    const struct ppam3_hooks *h;
#else
    int unused;
#endif
};

static int64_t io_now(const struct io *io)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->now_ms)
        return io->h->now_ms(io->h->ctx);
#else
    (void)io;
#endif
    return real_now_ms();
}

/* Whether a deadline has passed (or the clock failed). */
static int passed(const struct io *io, int64_t deadline)
{
    int64_t now = io_now(io);
    return now < 0 || now >= deadline;
}

static int io_random(const struct io *io, uint8_t *out, size_t len)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->random_bytes)
        return io->h->random_bytes(io->h->ctx, out, len);
#else
    (void)io;
#endif
    size_t got = 0;
    while (got < len) {
        ssize_t n = getrandom(out + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static long io_send(const struct io *io, int fd, const uint8_t *buf, size_t len)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->send)
        return io->h->send(io->h->ctx, fd, buf, len);
#else
    (void)io;
#endif
    return send(fd, buf, len, MSG_NOSIGNAL);
}

static long io_recv(const struct io *io, int fd, uint8_t *buf, size_t len)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->recv)
        return io->h->recv(io->h->ctx, fd, buf, len);
#else
    (void)io;
#endif
    return recv(fd, buf, len, 0);
}

static int real_connect(int *fd_out)
{
    /* Non-blocking throughout: a full accept backlog is a refusal, not a
     * wait, and every read and write below is bounded by poll. */
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, SOCKET_PATH, sizeof(SOCKET_PATH));
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    *fd_out = fd;
    return 0;
}

static int io_connect(const struct io *io, int *fd_out)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->connect)
        return io->h->connect(io->h->ctx, fd_out);
#else
    (void)io;
#endif
    return real_connect(fd_out);
}

static int io_peer_uid(const struct io *io, int fd, uint32_t *uid)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->peer_uid)
        return io->h->peer_uid(io->h->ctx, fd, uid);
#else
    (void)io;
#endif
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || len != sizeof(cred))
        return -1;
    *uid = (uint32_t)cred.uid;
    return 0;
}

/* §3.6 rule 8: SIGINT, SIGQUIT, SIGHUP, or SIGTERM pending (blocked by the
 * caller). A failed check counts as pending. Nothing is consumed. */
static int io_interrupt_pending(const struct io *io)
{
#ifdef PPAM3_TESTING
    if (io->h && io->h->interrupt_pending)
        return io->h->interrupt_pending(io->h->ctx) != 0;
#else
    (void)io;
#endif
    sigset_t pending;
    if (sigpending(&pending) != 0)
        return 1;
    return sigismember(&pending, SIGINT) == 1 || sigismember(&pending, SIGQUIT) == 1
           || sigismember(&pending, SIGHUP) == 1 || sigismember(&pending, SIGTERM) == 1;
}

enum step_result { ST_OK, ST_EOF, ST_DEADLINE, ST_INTERRUPT, ST_ERROR, ST_PARTIAL };

/*
 * Waits until fd is ready for `events`, checking rule 8 (when check_interrupt)
 * and the deadline first on every pass. The wait is sliced so that a frozen or
 * slow clock, or a pending signal, is noticed within 100 ms of real time.
 */
static enum step_result wait_ready(const struct io *io, int fd, short events, int64_t deadline, int check_interrupt)
{
    for (;;) {
        if (check_interrupt && io_interrupt_pending(io))
            return ST_INTERRUPT;
        int64_t now = io_now(io);
        if (now < 0 || now >= deadline)
            return ST_DEADLINE;
        int64_t left = deadline - now;
        int slice = left > INTERRUPT_SLICE_MS ? INTERRUPT_SLICE_MS : (int)left;
        struct pollfd pfd = {fd, events, 0};
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR)
                continue; /* not an error (§3.6 rule 2): check and wait again */
            return ST_ERROR;
        }
        if (pr > 0) {
            /* A signal that arrived with the data or EOF still wins (rule 8). */
            if (check_interrupt && io_interrupt_pending(io))
                return ST_INTERRUPT;
            return ST_OK;
        }
    }
}

/*
 * Reads until buf holds `need` bytes (*have counts them). Every read waits
 * through wait_ready; EINTR and EAGAIN go back to it, so rule 8 and the
 * deadline are checked again before any retry, and the deadline is checked
 * once more after every read that returns data.
 */
static enum step_result read_exact(const struct io *io, int fd, uint8_t *buf, size_t need, size_t *have,
                                   int64_t deadline, int check_interrupt)
{
    while (*have < need) {
        enum step_result w = wait_ready(io, fd, POLLIN, deadline, check_interrupt);
        if (w != ST_OK)
            return w;
        long n = io_recv(io, fd, buf + *have, need - *have);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return ST_ERROR;
        }
        if (n == 0)
            return ST_EOF;
        *have += (size_t)n;
        if (passed(io, deadline))
            return ST_DEADLINE;
    }
    return ST_OK;
}

/* Whether anything (data or EOF) is already waiting to be read. */
static int input_pending(int fd)
{
    struct pollfd pfd = {fd, POLLIN, 0};
    return poll(&pfd, 1, 0) != 0; /* an error counts as pending: fail closed */
}

/*
 * Writes one whole frame. A write that stores only part of it is a failure
 * (ST_PARTIAL, §3.6 rule 2) even if the rest could follow; ST_OK means every
 * byte was written. Other results mean nothing was written. With
 * check_input (COMMIT, rule 3), input already waiting before any send
 * attempt, including a retry, fails with ST_ERROR.
 */
static enum step_result write_frame(const struct io *io, int fd, const uint8_t *buf, size_t len, int64_t deadline,
                                    int check_interrupt, int check_input)
{
    for (;;) {
        if (check_interrupt && io_interrupt_pending(io))
            return ST_INTERRUPT;
        if (passed(io, deadline))
            return ST_DEADLINE;
        if (check_input && input_pending(fd))
            return ST_ERROR;
        long n = io_send(io, fd, buf, len);
        if (n == (long)len)
            return ST_OK;
        if (n > 0)
            return ST_PARTIAL;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            enum step_result w = wait_ready(io, fd, POLLOUT, deadline, check_interrupt);
            if (w != ST_OK)
                return w;
            continue;
        }
        return ST_ERROR;
    }
}

static int status_allowed(uint8_t status, int seen_notice, int seen_prepared)
{
    if (seen_prepared)
        return status == S_APPROVED || status == S_INTERNAL_ERROR || status == S_FAILED_AFTER_DISPATCH;
    if (seen_notice)
        return status == S_DENIED || status == S_INTERNAL_ERROR || status == S_FAILED_AFTER_DISPATCH
               || status == S_USER_CHOSE_PASSWORD;
    return status == S_DENIED || status == S_NOT_DISPATCHED || status == S_NO_ENROLLMENT;
}

static int status_pam(uint8_t status)
{
    switch (status) {
    case S_APPROVED: return PAM_SUCCESS;
    /* Revision 36 (ADR 0012): sudo retries PAM_AUTH_ERR up to passwd_tries
     * but stops at once on PAM_ABORT (measured). Only a DENIED in a valid
     * position gets here; one out of place is PAM_AUTH_ERR (rule 2). */
    case S_DENIED: return PAM_ABORT;
    case S_NOT_DISPATCHED: return PAM_AUTHINFO_UNAVAIL;
    case S_NO_ENROLLMENT: return PAM_USER_UNKNOWN;
    case S_USER_CHOSE_PASSWORD: return PAM_AUTHINFO_UNAVAIL;
    default: return PAM_AUTH_ERR; /* INTERNAL_ERROR, FAILED_AFTER_DISPATCH */
    }
}

static void show(void (*cb)(void *, const uint8_t *, size_t), void *ctx, const uint8_t *msg, size_t len)
{
    uint8_t text[256];
    size_t n = 0;
    if (cb && ppam3_sanitize_display(msg, len, text, sizeof(text), &n) == PPAM3_OK)
        cb(ctx, text, n);
}

/* The attempt after connect; the origin of G and T is `origin`. */
static int run(int fd, const struct ppam3_client_params *p, const struct io *io, int64_t origin,
               const uint8_t ipc_id[16], const uint8_t *begin, size_t begin_len)
{
    if (origin < 0)
        return PAM_AUTHINFO_UNAVAIL; /* no clock: no deadlines */
    const int64_t g_deadline = origin + p->greeting_timeout_ms;
    const int64_t t_deadline = origin + p->total_timeout_ms;

    /* GREETING (§3.6 rule 1): exactly 26 bytes, nothing more is read, and it
     * must be complete before G. */
    uint8_t buf[PPAM3_MAX_FRAME];
    size_t have = 0;
    enum step_result r = read_exact(io, fd, buf, PPAM3_HEADER_LEN, &have, g_deadline, 1);
    if (r == ST_INTERRUPT)
        return PAM_AUTH_ERR;
    if (r != ST_OK)
        return PAM_AUTHINFO_UNAVAIL;
    uint8_t type;
    size_t body_len;
    if (decode_header(buf, PPAM3_HEADER_LEN, PPAM3_DAEMON_TO_SHIM, NULL, &type, &body_len) != PPAM3_OK
        || type != T_GREETING || body_len != 0)
        return PAM_AUTHINFO_UNAVAIL;

    /* BEGIN: nothing written is still rule 1; any part written is rule 2. */
    r = write_frame(io, fd, begin, begin_len, t_deadline, 1, 0);
    if (r == ST_PARTIAL || r == ST_INTERRUPT)
        return PAM_AUTH_ERR;
    if (r != ST_OK)
        return PAM_AUTHINFO_UNAVAIL;

    /* From here every failure is PAM_AUTH_ERR (§3.6 rule 2). Each frame is
     * read as its header, checked, and then exactly its body (§3.3 order). */
    int seen_notice = 0, seen_prepared = 0, committed = 0;
    for (;;) {
        have = 0;
        if (read_exact(io, fd, buf, PPAM3_HEADER_LEN, &have, t_deadline, !committed) != ST_OK)
            return PAM_AUTH_ERR; /* EOF (a partial frame counts too), T, interrupt, or error */
        if (decode_header(buf, have, PPAM3_DAEMON_TO_SHIM, ipc_id, &type, &body_len) != PPAM3_OK
            || type == T_GREETING)
            return PAM_AUTH_ERR;
        if (read_exact(io, fd, buf, PPAM3_HEADER_LEN + body_len, &have, t_deadline, !committed) != ST_OK)
            return PAM_AUTH_ERR;
        struct ppam3_frame f;
        size_t used = 0;
        if (ppam3_decode_frame(buf, have, PPAM3_DAEMON_TO_SHIM, &f, &used) != PPAM3_OK)
            return PAM_AUTH_ERR;

        if (f.type == T_NOTICE) {
            if (seen_notice || seen_prepared)
                return PAM_AUTH_ERR;
            seen_notice = 1;
            show(p->notice_cb, p->notice_ctx, f.msg, f.msg_len);
        } else if (f.type == T_PREPARED) {
            if (!seen_notice || seen_prepared)
                return PAM_AUTH_ERR;
            seen_prepared = 1;
            uint8_t commit[PPAM3_HEADER_LEN];
            size_t clen = 0;
            ppam3_encode_commit(ipc_id, commit, sizeof(commit), &clen);
            /* Rules 3 and 8: before T, with no interrupt pending, and with
             * nothing waiting to be read before any send attempt (an approval
             * counts only if its RESULT is received after COMMIT). */
            if (write_frame(io, fd, commit, clen, t_deadline, 1, 1) != ST_OK)
                return PAM_AUTH_ERR;
            committed = 1;
        } else { /* RESULT */
            if (!status_allowed(f.status, seen_notice, seen_prepared))
                return PAM_AUTH_ERR;
            uint8_t status = f.status;
            uint8_t text[256];
            size_t text_len = f.msg_len;
            memcpy(text, f.msg, f.msg_len);
            /* The RESULT counts only if EOF follows before T: any byte after it,
             * T, an interrupt (before COMMIT), or an error fails. */
            uint8_t extra[1];
            size_t got = 0;
            if (read_exact(io, fd, extra, 1, &got, t_deadline, !committed) != ST_EOF)
                return PAM_AUTH_ERR;
            if (passed(io, t_deadline))
                return PAM_AUTH_ERR;
            /* Rule 8 until COMMIT, including at the final EOF. */
            if (!committed && io_interrupt_pending(io))
                return PAM_AUTH_ERR;
            /* Rule 5: a denial's text is shown even with PAM_SILENT (it says
             * why sudo stops); other RESULT text honours it. */
            if ((!p->pam_silent || status == S_DENIED) && text_len > 0)
                show(p->result_text_cb, p->notice_ctx, text, text_len);
            return status_pam(status);
        }
    }
}

/* Draws (or in tests takes) the ipc_id and encodes BEGIN. Returns 0 or -1 (rule 1). */
static int prepare_begin(const struct ppam3_client_params *p, const struct io *io, uint8_t ipc_id[16],
                         uint8_t *begin, size_t cap, size_t *begin_len)
{
#ifdef PPAM3_TESTING
    if (p->fixed_ipc_id) {
        memcpy(ipc_id, p->fixed_ipc_id, 16);
    } else if (io_random(io, ipc_id, 16) != 0) {
        return -1;
    }
#else
    if (io_random(io, ipc_id, 16) != 0)
        return -1;
#endif
    /* An all-zero draw is refused, never drawn again (rule 1, rule 7). */
    return ppam3_encode_begin(ipc_id, p->user, p->user_len, p->service, p->service_len, p->ruser,
                              p->ruser_len, begin, cap, begin_len) == PPAM3_OK ? 0 : -1;
}

int ppam3_client_run(int fd, const struct ppam3_client_params *p)
{
#ifdef PPAM3_TESTING
    struct io io = {p->hooks};
#else
    struct io io = {0};
#endif
    int64_t origin = io_now(&io);
    uint8_t ipc_id[16], begin[PPAM3_MAX_FRAME];
    size_t begin_len = 0;
    if (io_interrupt_pending(&io))
        return PAM_AUTH_ERR;
    if (prepare_begin(p, &io, ipc_id, begin, sizeof(begin), &begin_len) != 0)
        return PAM_AUTHINFO_UNAVAIL;
    return run(fd, p, &io, origin, ipc_id, begin, begin_len);
}

int ppam3_authenticate(const struct ppam3_client_params *p)
{
#ifdef PPAM3_TESTING
    struct io io = {p->hooks};
#else
    struct io io = {0};
#endif
    uint8_t ipc_id[16], begin[PPAM3_MAX_FRAME];
    size_t begin_len = 0;
    /* §3.6 rule 8 before connecting; then rule 1 before any BEGIN byte. */
    if (io_interrupt_pending(&io))
        return PAM_AUTH_ERR;
    if (prepare_begin(p, &io, ipc_id, begin, sizeof(begin), &begin_len) != 0)
        return PAM_AUTHINFO_UNAVAIL;
    int fd = -1;
    if (io_connect(&io, &fd) != 0)
        return PAM_AUTHINFO_UNAVAIL;
    int64_t origin = io_now(&io); /* G and T run from connect */
    uint32_t uid = 1;
    int rc;
    if (io_peer_uid(&io, fd, &uid) != 0 || uid != 0)
        rc = PAM_AUTHINFO_UNAVAIL;
    else
        rc = run(fd, p, &io, origin, ipc_id, begin, begin_len);
    close(fd);
    return rc;
}

/* ---- the PAM entry point's body ---- */

struct conv_ctx {
    pam_handle_t *pamh;
};

static void pam_show(void *ctx, const uint8_t *text, size_t len)
{
    struct conv_ctx *c = ctx;
    char line[257];
    if (len == 0 || len >= sizeof(line))
        return;
    memcpy(line, text, len);
    line[len] = '\0';
    (void)pam_info(c->pamh, "%s", line); /* a conversation failure changes nothing */
}

#ifdef PPAM3_TESTING
int ppam3_pam_authenticate(struct pam_handle *pamh, int flags, int greeting_timeout_ms,
                           int total_timeout_ms, const struct ppam3_hooks *hooks)
#else
int ppam3_pam_authenticate(struct pam_handle *pamh, int flags, int greeting_timeout_ms,
                           int total_timeout_ms)
#endif
{
    const char *user = NULL;
    const void *service = NULL, *ruser = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user)
        return PAM_AUTHINFO_UNAVAIL;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || !service)
        return PAM_AUTHINFO_UNAVAIL;
    if (pam_get_item(pamh, PAM_RUSER, &ruser) != PAM_SUCCESS)
        ruser = NULL;
    struct conv_ctx cc = {pamh};
    struct ppam3_client_params p = {
        .user = (const uint8_t *)user, .user_len = strlen(user),
        .service = (const uint8_t *)service, .service_len = strlen(service),
        .ruser = ruser ? (const uint8_t *)ruser : NULL, .ruser_len = ruser ? strlen(ruser) : 0,
#ifdef PPAM3_TESTING
        .fixed_ipc_id = NULL,
#endif
        .greeting_timeout_ms = greeting_timeout_ms,
        .total_timeout_ms = total_timeout_ms,
        /* NOTICE is shown even with PAM_SILENT (§3.6 rule 5, ADR 0009). */
        .notice_cb = pam_show, .notice_ctx = &cc,
        .pam_silent = (flags & PAM_SILENT) != 0,
        .result_text_cb = pam_show,
#ifdef PPAM3_TESTING
        .hooks = hooks,
#endif
    };
    return ppam3_authenticate(&p);
}

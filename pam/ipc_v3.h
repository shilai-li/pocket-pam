#ifndef PPAM3_IPC_V3_H
#define PPAM3_IPC_V3_H

/*
 * IPC v3 client side (docs/protocol_v2.md §3): frame codec, display
 * sanitization, and the bounded auth.sock client used by pam_pocketpam_v3.so.
 * Tested against tests/vectors/ipc_v3.json in tests/test_ipc_v3.c and
 * tests/test_ipc_v3_faults.c.
 */

#include <stddef.h>
#include <stdint.h>

#define PPAM3_HEADER_LEN 26
#define PPAM3_MAX_FRAME 608

enum ppam3_err {
    PPAM3_OK = 0,
    PPAM3_ERR_TRUNCATED,
    PPAM3_ERR_BAD_MAGIC,
    PPAM3_ERR_BAD_VERSION,
    PPAM3_ERR_BAD_TYPE,
    PPAM3_ERR_BAD_FLAGS,
    PPAM3_ERR_BAD_IPC_ID,
    PPAM3_ERR_BODY_TOO_LONG,
    PPAM3_ERR_BAD_LENGTH,
    PPAM3_ERR_BAD_FIELD_LENGTH,
    PPAM3_ERR_BAD_UTF8,
    PPAM3_ERR_BAD_CHARACTERS,
    PPAM3_ERR_BUFFER_TOO_SMALL,
    PPAM3_ERR_NOT_IMPLEMENTED = 99
};

enum ppam3_direction {
    PPAM3_DAEMON_TO_SHIM = 0, /* GREETING, NOTICE, PREPARED, RESULT */
    PPAM3_SHIM_TO_DAEMON = 1  /* BEGIN, COMMIT, ABORT */
};

/* Decoded frame. Pointers refer into the caller's input buffer. */
struct ppam3_frame {
    uint8_t type;
    uint8_t ipc_id[16];
    uint8_t status; /* RESULT */
    uint8_t reason; /* RESULT */
    const uint8_t *msg; /* NOTICE, RESULT */
    size_t msg_len;
    const uint8_t *user; /* BEGIN */
    size_t user_len;
    const uint8_t *service;
    size_t service_len;
    const uint8_t *ruser;
    size_t ruser_len;
};

/* Vector error class for an error code ("bad_magic", ...), or "ok". */
const char *ppam3_err_name(int err);

/* Strictly decodes one frame from the start of buf (§3.2-§3.3). */
int ppam3_decode_frame(const uint8_t *buf, size_t len, enum ppam3_direction dir,
                       struct ppam3_frame *out, size_t *consumed);

/* BEGIN (§3.3, §3.6 rule 1). ruser NULL means PAM_RUSER is unset; an invalid
 * ruser is encoded with length 0. An invalid user or service, or an all-zero
 * ipc_id, is an error: the caller then returns PAM_AUTHINFO_UNAVAIL. */
int ppam3_encode_begin(const uint8_t ipc_id[16],
                       const uint8_t *user, size_t user_len,
                       const uint8_t *service, size_t service_len,
                       const uint8_t *ruser, size_t ruser_len,
                       uint8_t *out, size_t cap, size_t *out_len);

int ppam3_encode_commit(const uint8_t ipc_id[16], uint8_t *out, size_t cap, size_t *out_len);
int ppam3_encode_abort(const uint8_t ipc_id[16], uint8_t *out, size_t cap, size_t *out_len);

/* §3.6 rule 5: removes C0 except LF, DEL, and C1 from valid UTF-8 text. */
int ppam3_sanitize_display(const uint8_t *msg, size_t len, uint8_t *out, size_t cap, size_t *out_len);

#define PPAM3_CLIENT_NOT_IMPLEMENTED (-99)

#ifdef PPAM3_TESTING
/*
 * Test hooks (§15 T1-T2). Compiled only when PPAM3_TESTING is defined for the
 * unit/fault-injection test targets; never compiled into pam_pocketpam_v3.so.
 * A NULL table, or any NULL member, uses the real call. Failing hooks return
 * -1 and set errno: EINTR means "call again" (not a protocol retry, §3.6
 * rule 7); any other errno is a failure of that step.
 */
struct ppam3_hooks {
    void *ctx;
    /* Milliseconds on CLOCK_BOOTTIME (or a fake clock); never decreases; a
     * negative value means the clock failed, which counts as every deadline
     * having passed. G and T run from connect (§3.6 rule 3). The shim reads this clock after
     * connecting, to bound each wait, and after each wake to check the
     * deadlines; it never relies on a wait's own timeout alone. */
    int64_t (*now_ms)(void *ctx);
    /* Fills out with random bytes; 0 on success, -1 on failure. */
    int (*random_bytes)(void *ctx, uint8_t *out, size_t len);
    /* Like send(fd, buf, len, MSG_NOSIGNAL): bytes written, or -1. */
    long (*send)(void *ctx, int fd, const uint8_t *buf, size_t len);
    /* Like recv(fd, buf, len, 0): bytes read, 0 at EOF, or -1. */
    long (*recv)(void *ctx, int fd, uint8_t *buf, size_t len);
    /* Opens the daemon connection; 0 and *fd_out on success, -1 if the
     * socket is missing or the connection is refused. On success the shim
     * owns *fd_out and closes it on every return path. */
    int (*connect)(void *ctx, int *fd_out);
    /* The connected peer's SO_PEERCRED uid; 0 on success, -1 on failure. */
    int (*peer_uid)(void *ctx, int fd, uint32_t *uid_out);
    /* §3.6 rule 8: 1 if SIGINT, SIGQUIT, SIGHUP, or SIGTERM is pending for
     * the calling thread, 0 if none is, -1 if the check failed (handled as
     * pending). The real call uses sigpending() and consumes nothing. */
    int (*interrupt_pending)(void *ctx);
};
#endif /* PPAM3_TESTING */

struct ppam3_client_params {
    const uint8_t *user;
    size_t user_len;
    const uint8_t *service;
    size_t service_len;
    const uint8_t *ruser; /* NULL: PAM_RUSER unset */
    size_t ruser_len;
#ifdef PPAM3_TESTING
    const uint8_t *fixed_ipc_id; /* test hook; NULL: CSPRNG, and an all-zero draw is refused (§3.6 rule 1) */
#endif
    int greeting_timeout_ms;     /* G */
    int total_timeout_ms;        /* T */
    void (*notice_cb)(void *ctx, const uint8_t *text, size_t len); /* sanitized NOTICE text */
    void *notice_ctx;
    /* PAM_SILENT from the caller: NOTICE and DENIED RESULT text are shown
     * regardless; other RESULT text is shown only when pam_silent is 0
     * (§3.6 rule 5). */
    int pam_silent;
    void (*result_text_cb)(void *ctx, const uint8_t *text, size_t len); /* sanitized, when shown */
#ifdef PPAM3_TESTING
    const struct ppam3_hooks *hooks; /* NULL: real system calls */
#endif
};

/*
 * Full client attempt: connect, require the peer to be uid 0, then run as
 * ppam3_client_run. Closes the connection before returning. Any failure
 * before a BEGIN byte is written returns PAM_AUTHINFO_UNAVAIL (§3.6 rule 1).
 */
int ppam3_authenticate(const struct ppam3_client_params *p);

/*
 * Runs one authentication attempt over a connected socket whose peer has
 * already been checked (§3.1). Reads exactly one GREETING before writing
 * BEGIN, then applies §3.4-§3.6. Returns PAM_SUCCESS, PAM_AUTH_ERR,
 * PAM_ABORT (for a valid DENIED), PAM_AUTHINFO_UNAVAIL, or PAM_USER_UNKNOWN,
 * and never closes fd.
 */
int ppam3_client_run(int fd, const struct ppam3_client_params *p);

struct pam_handle;

/*
 * The body of pam_sm_authenticate for IPC v3 (§3.6). Reads the user with
 * pam_get_user and PAM_SERVICE, PAM_RUSER, and PAM_CONV with pam_get_item;
 * draws the ipc_id from the CSPRNG; shows sanitized NOTICE text and DENIED
 * RESULT text through PAM_TEXT_INFO even when flags has PAM_SILENT, and other
 * RESULT text only when it does not (rule 5). A conversation failure never
 * changes the result. Returns the five codes of ppam3_client_run.
 */
#ifdef PPAM3_TESTING
int ppam3_pam_authenticate(struct pam_handle *pamh, int flags, int greeting_timeout_ms,
                           int total_timeout_ms, const struct ppam3_hooks *hooks);
#else
int ppam3_pam_authenticate(struct pam_handle *pamh, int flags, int greeting_timeout_ms,
                           int total_timeout_ms);
#endif

#endif /* PPAM3_IPC_V3_H */

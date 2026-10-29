/*
 * IPC v3 vector tests for the shim (docs/protocol_v2.md §3, §15 T1-T2).
 * Data: tests/ipc_v3_vectors.h, generated from tests/vectors/ipc_v3.json.
 * Expected to FAIL (RED) until pam/ipc_v3.c is implemented.
 */
#define _GNU_SOURCE
#include "ipc_v3.h"
#include "ipc_v3_vectors.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_REPORTED 3

struct group {
    const char *name;
    int checks;
    int failures;
};

static void fail(struct group *g, const char *vector, const char *what)
{
    g->failures++;
    if (g->failures <= MAX_REPORTED)
        printf("  FAIL %s/%s: %s\n", g->name, vector, what);
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
{
    if (!hex)
        return 0;
    size_t n = strlen(hex) / 2;
    if (n > cap) {
        fprintf(stderr, "vector larger than test buffer\n");
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1)
            exit(2);
        out[i] = (uint8_t)byte;
    }
    return n;
}

static int equal_hex(const uint8_t *got, size_t got_len, const char *want_hex)
{
    uint8_t want[4096];
    size_t want_len = hex_to_bytes(want_hex, want, sizeof(want));
    return got_len == want_len && (want_len == 0 || memcmp(got, want, want_len) == 0);
}

static int type_code(const char *name)
{
    static const struct { const char *name; int code; } types[] = {
        {"BEGIN", 0x01}, {"NOTICE", 0x02}, {"PREPARED", 0x03}, {"COMMIT", 0x04},
        {"ABORT", 0x05}, {"RESULT", 0x06}, {"GREETING", 0x07},
    };
    for (size_t i = 0; i < ARRAY_LEN(types); i++)
        if (strcmp(types[i].name, name) == 0)
            return types[i].code;
    return -1;
}

static int pam_code(const char *name)
{
    if (strcmp(name, "PAM_SUCCESS") == 0) return PAM_SUCCESS;
    if (strcmp(name, "PAM_AUTH_ERR") == 0) return PAM_AUTH_ERR;
    if (strcmp(name, "PAM_ABORT") == 0) return PAM_ABORT;
    if (strcmp(name, "PAM_AUTHINFO_UNAVAIL") == 0) return PAM_AUTHINFO_UNAVAIL;
    if (strcmp(name, "PAM_USER_UNKNOWN") == 0) return PAM_USER_UNKNOWN;
    return -1000;
}

static void test_frames(struct group *g)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_frames); i++) {
        const struct ppam3_vec_frame *v = &ppam3_vec_frames[i];
        uint8_t buf[1024];
        size_t len = hex_to_bytes(v->bytes_hex, buf, sizeof(buf));
        enum ppam3_direction dir = strcmp(v->direction, "daemon_to_shim") == 0
            ? PPAM3_DAEMON_TO_SHIM : PPAM3_SHIM_TO_DAEMON;
        struct ppam3_frame f;
        size_t used = 0;
        memset(&f, 0, sizeof(f));
        int rc = ppam3_decode_frame(buf, len, dir, &f, &used);
        g->checks++;
        if (v->error) {
            if (rc == PPAM3_OK)
                fail(g, v->name, "invalid frame accepted");
            else if (strcmp(ppam3_err_name(rc), v->error) != 0)
                fail(g, v->name, ppam3_err_name(rc));
            continue;
        }
        if (rc != PPAM3_OK) {
            fail(g, v->name, ppam3_err_name(rc));
            continue;
        }
        if (used != len || f.type != type_code(v->type) || !equal_hex(f.ipc_id, 16, v->ipc_id_hex))
            fail(g, v->name, "header fields differ");
        else if (v->user_hex && (!equal_hex(f.user, f.user_len, v->user_hex)
                 || !equal_hex(f.service, f.service_len, v->service_hex)
                 || !equal_hex(f.ruser, f.ruser_len, v->ruser_hex)))
            fail(g, v->name, "BEGIN fields differ");
        else if (v->msg_hex && !equal_hex(f.msg, f.msg_len, v->msg_hex))
            fail(g, v->name, "msg differs");
        else if (v->status >= 0 && (f.status != v->status || f.reason != v->reason))
            fail(g, v->name, "status or reason differs");
    }
}

static void test_begins(struct group *g)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_begins); i++) {
        const struct ppam3_vec_begin *v = &ppam3_vec_begins[i];
        uint8_t id[16], user[512], service[128], ruser[512], out[1024];
        hex_to_bytes(v->ipc_id_hex, id, sizeof(id));
        size_t ul = hex_to_bytes(v->user_hex, user, sizeof(user));
        size_t sl = hex_to_bytes(v->service_hex, service, sizeof(service));
        size_t rl = hex_to_bytes(v->ruser_hex, ruser, sizeof(ruser));
        size_t out_len = 0;
        int rc = ppam3_encode_begin(id, user, ul, service, sl, v->ruser_hex ? ruser : NULL, rl,
                                    out, sizeof(out), &out_len);
        g->checks++;
        if (v->expected_hex) {
            if (rc != PPAM3_OK)
                fail(g, v->name, ppam3_err_name(rc));
            else if (!equal_hex(out, out_len, v->expected_hex))
                fail(g, v->name, "bytes differ");
        } else if (rc == PPAM3_OK) {
            fail(g, v->name, "refusal expected");
        } else if (strcmp(ppam3_err_name(rc), v->error) != 0) {
            fail(g, v->name, ppam3_err_name(rc));
        }
    }
}

static void test_commit_abort(struct group *g)
{
    static const uint8_t id[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t out[64];
    size_t n = 0;
    g->checks++;
    if (ppam3_encode_commit(id, out, sizeof(out), &n) != PPAM3_OK
        || !equal_hex(out, n, "5050414d030400000102030405060708090a0b0c0d0e0f100000"))
        fail(g, "commit", "COMMIT bytes differ");
    g->checks++;
    if (ppam3_encode_abort(id, out, sizeof(out), &n) != PPAM3_OK
        || !equal_hex(out, n, "5050414d030500000102030405060708090a0b0c0d0e0f100000"))
        fail(g, "abort", "ABORT bytes differ");
}

static void test_sanitize(struct group *g)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_sanitizes); i++) {
        const struct ppam3_vec_sanitize *v = &ppam3_vec_sanitizes[i];
        uint8_t in[512], out[512];
        size_t n = hex_to_bytes(v->msg_hex, in, sizeof(in));
        size_t out_len = 0;
        int rc = ppam3_sanitize_display(in, n, out, sizeof(out), &out_len);
        g->checks++;
        if (rc != PPAM3_OK)
            fail(g, v->name, ppam3_err_name(rc));
        else if (!equal_hex(out, out_len, v->expected_hex))
            fail(g, v->name, "sanitized text differs");
    }
}

/* ---- sequences: a fake daemon on the other end of a socket pair ---- */

struct fake_daemon {
    int fd;
    uint8_t stream[2048];
    size_t stream_len;
    int bytewise;
    int end_is_eof;
    uint8_t received[4096];
    size_t received_len;
};

/* The end of the first PREPARED frame in the daemon's stream, or 0. */
static size_t prepared_end(const uint8_t *s, size_t len)
{
    size_t pos = 0;
    while (pos + 26 <= len && memcmp(s + pos, "PPAM", 4) == 0) {
        size_t next = pos + 26 + (size_t)((s[pos + 24] << 8) | s[pos + 25]);
        if (s[pos + 5] == 0x03)
            return next < len ? next : len;
        pos = next;
    }
    return 0;
}

static void send_range(struct fake_daemon *d, size_t from, size_t to)
{
    size_t sent = from;
    while (sent < to) {
        size_t chunk = d->bytewise ? 1 : to - sent;
        ssize_t n = send(d->fd, d->stream + sent, chunk, MSG_NOSIGNAL);
        if (n <= 0)
            return;
        sent += (size_t)n;
        if (d->bytewise)
            usleep(1000); /* frames arrive in pieces */
    }
}

/* Receives until the shim has written BEGIN and a 26-byte frame after it
 * (its COMMIT), closed, or 2 s passed. */
static void wait_for_commit(struct fake_daemon *d)
{
    for (;;) {
        size_t begin_total = d->received_len >= 26
            ? 26 + (size_t)((d->received[24] << 8) | d->received[25]) : SIZE_MAX;
        if (begin_total != SIZE_MAX && d->received_len >= begin_total + 26)
            return;
        struct pollfd pfd = {d->fd, POLLIN, 0};
        if (poll(&pfd, 1, 2000) <= 0)
            return;
        ssize_t n = recv(d->fd, d->received + d->received_len, sizeof(d->received) - d->received_len, 0);
        if (n <= 0)
            return;
        d->received_len += (size_t)n;
    }
}

static void *fake_daemon_main(void *arg)
{
    struct fake_daemon *d = arg;
    /* Like a real daemon (§4.4, I3), nothing after PREPARED is sent before the
     * shim's COMMIT arrives: the shim accepts an approval only if its RESULT
     * is received after COMMIT (§3.6 rule 3). */
    size_t hold = prepared_end(d->stream, d->stream_len);
    if (hold) {
        send_range(d, 0, hold);
        wait_for_commit(d);
        send_range(d, hold, d->stream_len);
    } else {
        send_range(d, 0, d->stream_len);
    }
    if (d->end_is_eof)
        shutdown(d->fd, SHUT_WR); /* the shim sees EOF; its writes still succeed */
    for (;;) {
        ssize_t n = recv(d->fd, d->received + d->received_len, sizeof(d->received) - d->received_len, 0);
        if (n <= 0)
            break;
        d->received_len += (size_t)n;
    }
    return NULL;
}

struct notices {
    size_t count;
    uint8_t first[512];
    size_t first_len;
};

static void collect_notice(void *ctx, const uint8_t *text, size_t len)
{
    struct notices *n = ctx;
    if (n->count == 0 && len <= sizeof(n->first)) {
        memcpy(n->first, text, len);
        n->first_len = len;
    }
    n->count++;
}

static void test_sequences(struct group *g)
{
    for (size_t i = 0; i < ARRAY_LEN(ppam3_vec_sequences); i++) {
        const struct ppam3_vec_sequence *v = &ppam3_vec_sequences[i];
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            perror("socketpair");
            exit(2);
        }
        struct fake_daemon d;
        memset(&d, 0, sizeof(d));
        d.fd = sv[1];
        d.stream_len = hex_to_bytes(v->daemon_hex, d.stream, sizeof(d.stream));
        d.bytewise = v->bytewise;
        d.end_is_eof = v->end_is_eof;
        pthread_t thread;
        pthread_create(&thread, NULL, fake_daemon_main, &d);

        uint8_t id[16], user[512], service[128], ruser[512];
        struct notices seen;
        memset(&seen, 0, sizeof(seen));
        hex_to_bytes(v->ipc_id_hex, id, sizeof(id));
        struct ppam3_client_params p = {
            .user = user, .user_len = hex_to_bytes(v->user_hex, user, sizeof(user)),
            .service = service, .service_len = hex_to_bytes(v->service_hex, service, sizeof(service)),
            .ruser = v->ruser_hex ? ruser : NULL, .ruser_len = hex_to_bytes(v->ruser_hex, ruser, sizeof(ruser)),
            /* Byte-at-a-time delivery takes about 1 ms per byte: give it room so a
             * correct shim on a slow machine is not cut off by its own deadlines. */
            .fixed_ipc_id = id,
            .greeting_timeout_ms = v->bytewise ? 2000 : 200,
            .total_timeout_ms = v->bytewise ? 5000 : 600,
            .notice_cb = collect_notice, .notice_ctx = &seen,
        };
        int rc = ppam3_client_run(sv[0], &p);
        close(sv[0]);
        pthread_join(thread, NULL);
        close(sv[1]);

        g->checks++;
        char what[160];
        if (rc != pam_code(v->expected_pam)) {
            snprintf(what, sizeof(what), "returned %d, expected %s", rc, v->expected_pam);
            fail(g, v->name, what);
        } else if (!equal_hex(d.received, d.received_len, v->shim_writes_hex)) {
            fail(g, v->name, "bytes written by the shim differ");
        } else if (seen.count != v->notice_count
                   || (v->notice_hex && !equal_hex(seen.first, seen.first_len, v->notice_hex))) {
            fail(g, v->name, "NOTICE display text differs");
        }
    }
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    struct group groups[] = {
        {"frames", 0, 0}, {"begin_encoding", 0, 0}, {"commit_abort", 0, 0},
        {"display_sanitization", 0, 0}, {"shim_sequences", 0, 0},
    };
    test_frames(&groups[0]);
    test_begins(&groups[1]);
    test_commit_abort(&groups[2]);
    test_sanitize(&groups[3]);
    test_sequences(&groups[4]);

    int checks = 0, failures = 0;
    for (size_t i = 0; i < ARRAY_LEN(groups); i++) {
        printf("%-22s %3d/%3d passed\n", groups[i].name, groups[i].checks - groups[i].failures, groups[i].checks);
        checks += groups[i].checks;
        failures += groups[i].failures;
    }
    if (failures) {
        printf("RED: %d of %d IPC v3 vector checks failed\n", failures, checks);
        return 1;
    }
    printf("GREEN: all %d IPC v3 vector checks passed\n", checks);
    return 0;
}

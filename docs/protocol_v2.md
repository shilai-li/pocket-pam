# PocketPAM protocol v2 (revision 44)

The byte-level contract for PocketPAM version 1: IPC v3 between the PAM module
and the daemon, the Noise IKpsk2 wire channel to the phone, enrollment, and the
same-LAN Wi-Fi, Bluetooth LE, and Tailscale tailnet carriers. The design and
the decisions behind it (ADR numbers cited below) are summarized in
[architecture.md](architecture.md). Implementations follow this document and
the vectors in `tests/vectors/`; a change here needs updated vectors.

Conventions: integers big-endian unless CBOR; sizes in bytes; durations in
seconds measured on `CLOCK_BOOTTIME` (which keeps counting during suspend)
unless marked "unix"; "MUST" is a requirement for every implementation.

---

## 1. Components and trust boundaries

```text
sudo → Linux-PAM → pam_pocketpam_v3.so ──IPC v3 (/run/pocket-pam/auth.sock)──┐
                   (C shim, root)                                             │
                                                                              ▼
  phone ◀──TCP or BLE──▶ pocket-pam-transport ──opaque bytes──▶ pocket-pam-daemon (root)
  (Kotlin app,           (unprivileged helper,  (/run/pocket-pam/   Noise responder,
   Noise initiator)       no keys, no plaintext) transport.sock)    policy, verification
                                                                              ▲
                          pocket-pam-ctl (root) ──admin IPC (/run/pocket-pam/admin.sock)
```

| Component | Trusted for | Must never |
|---|---|---|
| C shim | Reporting the PAM account, service, and requester; enforcing §3.6 | Parse CBOR, hold keys or a radio, infer success from anything but a valid `APPROVED` after `COMMIT` |
| Daemon (root) | Policy, enrollment store, Noise session, signature verification, request state | Emit fallback after dispatch (§4), trust helper-supplied data, copy phone text into IPC |
| Transport helper | Moving bytes | See keys or plaintext; it is untrusted by the daemon |
| Phone app | Showing the request, collecting the user's decision, signing approvals | Approve from a notification or lock screen (ADR 0006) |
| ctl (root) | Starting enrollment and revocation | Put invitation secrets in argv, files, or logs |

The daemon runs as root (ADR 0002 requires the shim to check
`SO_PEERCRED.uid == 0`) under systemd hardening, and all enrollment state,
including public keys, lives in `/var/lib/pocket-pam/` because the same records
hold secret PSKs (§7).

## 2. Constants

| Name | Value | Enforced by |
|---|---|---|
| Greeting wait `G` | 2 s from connect | shim |
| `BEGIN` read bound `B` | 2 s after `GREETING` is written | daemon |
| Pre-dispatch bound `E` | 2 s after `BEGIN` is complete | daemon |
| Phone decision deadline `D` | 30 s after dispatch | daemon (phone countdown is display only) |
| Commit window `C` | 5 s after `PREPARED` is written | daemon |
| Shim total deadline `T` | 45 s from connect (module argument `timeout=N`, bounded 40–120 s) | shim |
| Password window / deny window `W` | 60 s per account (ADR 0007, ADR 0009; a Deny sent as decision 5 starts none, ADR 0013; "Use password" sent as decision 6 starts none, ADR 0015) | daemon memory |
| Session freshness `F` | last valid phone message ≤ 20 s ago (valid: decrypted and strictly parsed on the current session, whether or not its state accepts it; the session becoming ready counts as one) | daemon |
| Approval session | 300 s after strong biometric (ADR 0006) | phone Keystore |
| Rate limit | ≤ 20 dispatches per 60 s and ≤ 200 per 3600 s per account (ADR 0016; ≤ 5 and ≤ 20 before revision 41; a dispatch is a successful `NOTICE` write, I1, and counts while the clock is before its time + 60 s, respectively + 3600 s; attempts answered before dispatch do not count) | daemon |
| Invitation lifetime | 120 s, single use | daemon |
| Pending enrollment lifetime | 60 s after `ENROLL_ACCEPT` | daemon |
| Ping interval / idle close | 15 s / 45 s without a valid message | both ends |
| Message 1 wait / readiness wait | 10 s after connection open / 10 s after message 2 | daemon |
| `HELLO` clock window / replay cache | `sent_at` within ±120 s of the daemon's wall clock / each message-1 ephemeral that decrypted is remembered for 300 s (forgotten once `CLOCK_BOOTTIME` reaches first sight + 300 s; in memory only) | daemon |
| Connection limits | ≤ 16 transport connections (the 17th is closed at once); ≤ 2 non-ready sessions per enrollment or invitation (a newer one replaces the oldest non-ready one, never a ready one, §5.2); ≤ 20 message-1 decryptions in any 1 s, a sliding window (a decryption counts while the clock is before its time + 1 s; an excess message 1 is not decrypted and its connection is closed) | daemon |
| Bluetooth LE service | service UUID `f997571b-730a-46cd-af84-91ca427168e4`; the phone's LE L2CAP server uses a dynamic PSM in `0x0080`–`0x00FF`; the phone writes at most the socket's reported transmit packet size per write; the phone closes a Bluetooth connection after 45 s without a frame (§5.3), as TCP does | phone (§9.3) |
| Bluetooth LE dialling | initial values, to be set by the A7 measurements: ≤ 1 dial in progress; connect timeout 5 s; ≤ 10 dial attempts in any 60 s; per-device backoff 1 s doubling to 60 s; ≤ 32 devices tracked, forgotten 10 min after last seen; discovery runs only while `WANT = 1`, in windows of at most 10 s followed by a pause of at least 20 s (§9.3); the first window after `WANT` becomes 1 starts at once and holds TCP dials back for at most 15 s from its start (revision 44) | helper |
| IPC admission | ≤ 32 concurrent `auth.sock` connections, each holding its admission from accept until it is closed; the excess is closed before `GREETING` (so the shim falls back, §3.6 rule 1) | daemon |
| Lookup pool | ≤ 4 account-lookup workers, queue ≤ 32, queued lookups start in arrival order; a full queue gives `NOT_DISPATCHED(5)` at once; a timed-out lookup keeps its worker until it returns and is never replaced | daemon |
| Actor ingress | ≤ 32 queued events per enrollment actor; overflow from IPC gives `NOT_DISPATCHED(5)` (pre-dispatch) or closes that IPC connection; overflow from the phone closes the session | daemon |
| Phone message rate | ≤ 20 messages per second per session (a message counts while the clock is before its arrival + 1 s); the 21st closes the session; enforced by the session task before the actor | daemon |
| Health tick `H` / stall bound `S` | health event every 2 s through a reserved one-slot mailbox per component; a component is stalled once the clock reaches its last answer (or its start) + 10 s (§4.1) | supervisor |
| Watchdog and restart | fed every 2 s while no component is stalled; `WatchdogSec` 5 s, `TimeoutAbortSec` 5 s, `RestartSec` 1 s, `StartLimitBurst` 5 per `StartLimitIntervalSec` 300 s (a sixth start within 300 s is refused and the unit stays failed); core dumps disabled | systemd unit |
| Per-connection buffer | 64 KiB | helper and daemon |
| Helper socket (§9.1) | ≤ 16 connections open or closing; `CLOSED` due 5 s after `CLOSE`; daemon output buffer ≤ 1 MiB with write progress within 5 s; helper output buffer ≤ 1 MiB; helper reconnects after 1 s | daemon and helper |
| Helper dialling (§9.2) | ≤ 4 resolutions and ≤ 4 dials in progress; connect timeout 5 s; ≤ 30 dial attempts in any 60 s; per-endpoint backoff 1 s doubling to 60 s; ≤ 32 endpoints, forgotten 10 min after last seen | helper |
| Tailnet (§9.4) | phone port 47861 (TCP, on its tailnet address only); a peer address is IPv4 in `100.64.0.0/10` other than `100.100.100.100`; peer file `/etc/pocket-pam/tailnet_peers`, ≤ 4 addresses, owned by root and not writable by group or others, read by the helper at each daemon connection and every 30 s; tailnet dials wait 3 s after the LAN may dial (`WANT` becoming 1, or the end of Bluetooth's first chance, revision 44) and while a LAN dial or a LAN connection not yet ready is open (revision 43) | helper and phone |
| Session send queue | 8 messages | daemon |
| Tombstones | dispatched request IDs only, ≥ 600 s, cap 256 per enrollment (oldest evicted; the rate limit allows at most 200 dispatches in any 600 s, so the cap never evicts a younger one) | daemon |
| Approve cut-off | Approve disabled 2 s before the phone countdown ends | phone |

## 3. IPC v3 (shim ↔ daemon)

Version byte `0x03` is distinct from protocol v1 (`0x01`) and the retired
one-shot experiment (`0x02`). Neither side accepts or falls back to another
version.

### 3.1 Socket and peers

`/run/pocket-pam/auth.sock`, created by the daemon itself (no systemd socket
activation, §12), mode `0600`, `root:root`. Both sides require
`SO_PEERCRED.uid == 0`; the daemon trusts the in-band account, service, and
requester only because the peer is root; all writes use `MSG_NOSIGNAL`. One
connection carries exactly one authentication attempt. Neither side half-closes
(`shutdown`).

**EOF** means `read()` returned 0 after every earlier byte on the stream was
parsed. `POLLHUP`/`EPOLLRDHUP` or a separate watcher are not EOF. A partial
frame followed by EOF counts as EOF.

### 3.2 Frame header (26 bytes)

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | `magic` | `"PPAM"` |
| 4 | 1 | `version` | `0x03` |
| 5 | 1 | `type` | §3.3 |
| 6 | 2 | `flags` | `0x0000`; any other value is invalid |
| 8 | 16 | `ipc_id` | all zero in `GREETING`; chosen by the shim from a CSPRNG (not all zero) for `BEGIN`; every later frame carries that value |
| 24 | 2 | `body_len` | must not exceed the type's maximum; checked before reading the body |
| 26 | `body_len` | `body` | §3.3 |

### 3.3 Frame types

| Type | Name | Direction | Body | Max `body_len` |
|---|---|---|---|---|
| `0x07` | `GREETING` | daemon → shim | empty | 0 |
| `0x01` | `BEGIN` | shim → daemon | `user_len:u16` (1–256) · `service_len:u16` (1–64) · `ruser_len:u16` (0–256) · `user` · `service` · `ruser` | 582 |
| `0x02` | `NOTICE` | daemon → shim | `msg_len:u16` (0–256) · `msg` | 258 |
| `0x03` | `PREPARED` | daemon → shim | empty | 0 |
| `0x04` | `COMMIT` | shim → daemon | empty | 0 |
| `0x05` | `ABORT` | shim → daemon | empty | 0 |
| `0x06` | `RESULT` | daemon → shim | `status:u8` · `reason:u8` · `msg_len:u16` (0–256) · `msg` | 260 |

`user` is `PAM_USER`, `service` is `PAM_SERVICE`, `ruser` is `PAM_RUSER`
(length 0 if unset). All three are UTF-8 with no C0, DEL, or C1 characters. The
shim never sends command arguments, environment variables, or TTY paths. `msg`
is written by the daemon from its own fixed texts, never from phone-supplied
text. Lengths are in bytes.

Each body consists of exactly its listed fields: the length fields must add up
to `body_len`, otherwise the frame is invalid (F6). Decoders check, in order:
header length, magic, version, type for the direction, flags, the `ipc_id` rule,
the `body_len` maximum, that the body is present, then the body's fields; a
frame with several faults is reported as the first failing check (F7). The
`ipc_id` rule is: all zero in `GREETING`, non-zero otherwise, and, once `BEGIN`
is written (shim) or received (daemon), equal to the connection's `ipc_id`, so a
frame with another `ipc_id` is rejected before its `body_len` is checked or its
body read. Within a body, the length fields' sum (F6) is checked before any
field; in `BEGIN` the fields are then checked user, service, ruser, each by
length, then UTF-8, then characters.

### 3.4 Allowed sequences

```text
S0 (no daemon, wrong version):  connect → [nothing valid within G]           → shim falls back
S1 (no dispatch):               GREETING → BEGIN → RESULT(first-frame status)
S2 (failure after dispatch):    GREETING → BEGIN → NOTICE → RESULT(≠ APPROVED)
S3 (approval used):             GREETING → BEGIN → NOTICE → PREPARED → COMMIT → RESULT(APPROVED)
S4 (approval not used):         GREETING → BEGIN → NOTICE → PREPARED → ABORT or close
S5 (commit too late/revoked):   GREETING → BEGIN → NOTICE → PREPARED → RESULT(FAILED_AFTER_DISPATCH)
```

The daemon closes the connection after `RESULT`. `ABORT` and EOF are equivalent
for the daemon.

### 3.5 `RESULT` statuses and PAM mapping

| Status | Name | Valid position | Shim returns | Reasons (`reason` byte, for audit) |
|---|---|---|---|---|
| `0x00` | `APPROVED` | only after the shim sent `COMMIT` | `PAM_SUCCESS` | 0 |
| `0x01` | `DENIED` | before `PREPARED` | `PAM_ABORT` (revision 36: sudo does not retry it) | 1 denied on phone (after `NOTICE`) · 2 deny window (first frame) |
| `0x02` | `NOT_DISPATCHED` | first frame after `BEGIN` only | `PAM_AUTHINFO_UNAVAIL` | 1 no fresh ready session · 2 busy · 3 rate limited · 4 password window · 5 daemon could not evaluate within `E` |
| `0x03` | `NO_ENROLLMENT` | first frame after `BEGIN` only | `PAM_USER_UNKNOWN` | 1 no active enrollment · 2 requester missing or not the account · 3 service not enabled · 4 account unknown or UID changed · 5 root account |
| `0x04` | `INTERNAL_ERROR` | after `NOTICE` only | `PAM_AUTH_ERR` | 0 |
| `0x05` | `FAILED_AFTER_DISPATCH` | after `NOTICE` | `PAM_AUTH_ERR` | 1 no answer by `D` · 2 session lost · 3 phone cannot approve · 4 commit window expired · 5 invalid phone decision · 6 enrollment revoked |
| `0x06` | `USER_CHOSE_PASSWORD` | after `NOTICE`, before `PREPARED` | `PAM_AUTHINFO_UNAVAIL` | 0 |
| other | — | — | `PAM_AUTH_ERR` | — |

`NOTICE` is written exactly when the daemon marks the request dispatched (I1),
so a fallback status after `NOTICE` is a protocol violation, except
`USER_CHOSE_PASSWORD`.

### 3.6 Shim rules

1. **Before any `BEGIN` byte is written, return `PAM_AUTHINFO_UNAVAIL`** on:
   `pam_get_user` failure; missing `PAM_SERVICE`; a user or service string that
   is empty, too long, or not valid per §3.3 (an invalid `PAM_RUSER` is sent as
   length 0 instead); CSPRNG failure, including an all-zero `ipc_id` (the shim
   does not draw again, rule 7); socket missing; connect refused; peer not
   root; no complete, valid `GREETING` within `G` (EOF, timeout, wrong magic,
   version, type, flags, non-zero `ipc_id`, or `body_len`); write error with 0
   bytes written. The shim reads exactly one 26-byte `GREETING` and then writes
   `BEGIN`; it does not inspect any later bytes before that, and handles them
   under rule 2 (F2).
2. **After any `BEGIN` byte may have been written, return `PAM_AUTH_ERR`** on:
   partial write (a write that stores part of a frame, even if the rest could
   follow); EOF; deadline `T`; poll/read error (`EINTR` is not an
   error: the shim applies rule 8 and waits again within `T`); bad magic, version,
   flags, `ipc_id`, type, or length; invalid UTF-8; a frame in a position §3.4
   does not allow; a second `NOTICE`, `PREPARED`, or `RESULT`; bytes after
   `RESULT`; no EOF after `RESULT` before `T`; an unknown status; a status in a
   position §3.5 does not allow.
3. On `PREPARED`: if any byte (or EOF) is already waiting to be read, it was
   sent before `COMMIT`, so close and return `PAM_AUTH_ERR` without `COMMIT`;
   otherwise, if `T` has not passed, send `COMMIT`, else close and return
   `PAM_AUTH_ERR`. `G` and `T` are measured on `CLOCK_BOOTTIME` from connect,
   and a deadline has passed once the clock reaches it: a `PREPARED`
   processed exactly at connect + `T` gets no `COMMIT`. Deadlines are checked
   before every wait and again after every read, so a `GREETING` completed at
   `G`, or the EOF after `RESULT` seen at `T`, fails; a clock that cannot be
   read counts as a passed deadline. The shim reads each frame's header,
   checks it (§3.3), and then reads exactly its body. Return `PAM_SUCCESS`
   only for `RESULT(APPROVED)` received after `COMMIT`, followed by EOF.
4. Return `PAM_AUTHINFO_UNAVAIL` or `PAM_USER_UNKNOWN` after `BEGIN` only for a
   complete, valid `RESULT` with status `0x02`, `0x03`, or `0x06` in an allowed
   position, followed by EOF.
5. `msg` is display text: remove every C0 control character except `\n` (so ESC
   is always removed), DEL, and C1 (U+0080–U+009F) before
   `pam_conv(PAM_TEXT_INFO)`; never use it in decision logic. **Show `NOTICE`
   even when `PAM_SILENT` is set** (ADR 0009: sudo sets it by default, and the
   cue is the only link between a phone prompt and the user's own command).
   **Show the `RESULT` text of a valid `DENIED` even when `PAM_SILENT` is
   set** (ADR 0012: it tells the user why sudo stops). Honour `PAM_SILENT` for
   every other `RESULT` text.
6. `pam_sm_authenticate` returns only the five codes named above:
   `PAM_SUCCESS`, `PAM_AUTH_ERR`, `PAM_ABORT` (a valid `DENIED` only),
   `PAM_AUTHINFO_UNAVAIL`, and `PAM_USER_UNKNOWN`.
   `pam_sm_setcred` returns `PAM_SUCCESS`. Other entry points return
   `PAM_IGNORE`.
7. Bounded memory (frames ≤ 608 bytes) and time (`T`); no retries inside the
   shim. Test-only module arguments (such as an alternative socket path or peer
   UID) are compiled out of product builds.
8. **Pending interrupt (revision 27, A8).** sudo calls `pam_authenticate`
   with SIGINT blocked (measured with sudo 1.9.17p2), so a Ctrl-C stays
   pending while the shim waits. The shim reads the calling thread's pending
   signals with `sigpending()` before connecting, before each wait and at
   least every 100 ms of real time during it, and immediately before writing
   `COMMIT`. If SIGINT, SIGQUIT, SIGHUP, or SIGTERM is pending, or the check
   itself fails, the shim closes the connection without writing anything more
   and returns `PAM_AUTH_ERR`. This takes precedence over rules 1-4 at every
   point until `COMMIT` is written; before `BEGIN` nothing was dispatched,
   and the caller is being interrupted anyway. The daemon sees EOF, which
   §4.3 and §4.4 treat as `ABORT`: the phone's request is cancelled, and a
   verified approval is discarded, never consumed (I4). Once `COMMIT` is
   written the shim stops checking, because the approval may already be
   consumed. A signal that arrives between the last check and the `COMMIT`
   write is not seen: the approval is consumed, as in I4's accepted limit,
   and sudo, holding the pending signal, ends before running the command
   (measured with a probe module). The shim never consumes a signal, changes
   the signal mask or handlers, or uses `signalfd`; the caller acts on the
   signal after PAM returns (measured with a probe module: sudo ended 0.1 s
   after Ctrl-C and ran no command). SIGINT blocking is measured; SIGQUIT,
   SIGHUP, and SIGTERM are included from reading sudo's source, not measured.

### 3.7 PAM stack (lab)

The disposable-VM lab places the module before the password module with:

```text
auth [success=done authinfo_unavail=ignore user_unknown=ignore module_unknown=ignore default=die] pam_pocketpam_v3.so
```

`PAM_AUTH_ERR`, `PAM_ABORT`, and every other code end the stack, except the
two fallback codes and `PAM_MODULE_UNKNOWN`, which Linux-PAM returns for a missing module
(Linux-PAM source reading; A6). The shim never returns
`PAM_MODULE_UNKNOWN` itself (§3.6 rule 6). If a supported distribution turns out
to report a missing module file as `open_err` or `symbol_err`, adding those is a
recorded, weaker exception, because the control line cannot tell a load failure
from the same code returned by a running shim. Note that `success=done` skips
any `auth` modules that follow it (such as `pam_faillock preauth`, `pam_env`,
or `auth required` MFA modules); see `packaging/README.md`. Distribution
integration is tested per distribution; no universal installation line is
published.

## 4. Daemon request state machine

### 4.1 Actors

Each account that has an active enrollment or an open enrollment transaction
has **one serialized actor** that owns its enrollment state (including the
transaction of §7.4), Noise session, in-flight request, password and deny
windows, rate state, and tombstones. IPC connection tasks only parse frames and forward them, plus EOF,
to that actor; phone messages reach it from the session. No decision is made
from a value read outside the actor. The pre-dispatch checks, the `NOTICE`
write, and the `REQUEST` enqueue happen in **one** actor step. (This closes the
archived check-to-consume race.)

Rows 1–4 below use no enrollment state and run in a **router** before an
attempt reaches an actor. The router then resolves the account's actor handle
from the actor registry (handles are registered when an enrollment transaction
opens and removed after revocation or a failed transaction); no handle means
`NO_ENROLLMENT(1)`. Rows 5–11 run inside the actor, against its own current
enrollment state. The router and then the actor own the attempt in turn; only
the current owner writes to its IPC connection. The IPC task never writes a
`RESULT` on its own after forwarding `BEGIN`.

**Supervision (ADR 0009).** Every `H` (2 s) the supervisor sets a flag in each
component's **reserved one-slot health mailbox**, separate from its bounded
ingress queue (setting an already-set flag does nothing, so health events are
never dropped and never queue behind work). The accept loop, the router, and
every actor, and the task that owns the helper socket (§9.1), check that
mailbox before taking each ingress event and whenever
idle, and answer from the same loop that processes their work. Waiting for a
future deadline (a 30 s phone decision, a 15 s ping) therefore stays healthy, a
saturated ingress queue delays an answer by at most one event's processing, and
a loop blocked in a call or spinning does not answer. A component whose last
answer (or start) is `S` (10 s) old or older is stalled, and the supervisor stops feeding the
systemd watchdog. **Timing:** detection within `S` + `H` (12 s); systemd then
aborts the daemon after `WatchdogSec` (5 s), kills it after at most
`TimeoutAbortSec` (5 s), and restarts it after `RestartSec` (1 s): a new,
greeting daemon within about 23 s plus startup. Core dumps are disabled
(`LimitCORE=0` and non-dumpable), so an abort writes no keys to disk. Lookup
workers are **not** supervised: a worker stuck in NSS only reduces pool
capacity, and a full pool answers `NOT_DISPATCHED(5)` (password), so slow
lookups cannot force restarts. After the start limit (a sixth start within
300 s), systemd leaves the daemon stopped; `auth.sock` is then absent and every
attempt falls back under §3.6 rule 1. Timers check absolute `CLOCK_BOOTTIME`
deadlines whenever events are processed, not only on timer delivery.

### 4.2 From `NEW` (after a complete, valid `BEGIN`)

If no complete `BEGIN` arrives within `B`, or it fails any §3.2-§3.3 check, the
daemon closes the connection without writing a frame (F1). Nothing is
dispatched, and the shim, having written `BEGIN`, fails closed under rule 2.

The first matching row sends the `RESULT` shown and closes. `E` is armed when
`BEGIN` is complete and disarmed only by the dispatch step (row 11). Before that
step, any error or timeout while evaluating rows 1–10, or `E` expiring, makes
the current owner perform the terminal transition `NOT_DISPATCHED` with reason
5; that attempt can never be dispatched afterwards, and late lookup results for
it are discarded. After dispatch, no error produces `NOT_DISPATCHED` (§4.3).
`E` has expired once the clock reaches it, and it takes precedence: a `BEGIN`
evaluated at or after `E` (by the router when its lookup returns or `E` fires,
or by the actor when it takes the event from its ingress) gets
`NOT_DISPATCHED(5)` before any row is checked. Rows 1–2 need the account
lookup, so the router waits for it even when row 3 or 4 would match; a lookup
error is `NOT_DISPATCHED(5)`. If the ingress of the account's actor is full, the
router answers `NOT_DISPATCHED(5)` itself. EOF from the shim before the router
has forwarded the attempt closes the connection with nothing written.

IPC sockets are non-blocking. A `NOTICE` or `RESULT` write that is partial,
returns `EAGAIN`, or fails is a failed write: the daemon closes that connection
(the shim then fails closed under rule 2).

| # | Check | `RESULT` |
|---|---|---|
| 1 | Router: account unknown to NSS | `NO_ENROLLMENT`, 4 |
| 2 | Router: account UID is 0 (by UID, whatever the name) | `NO_ENROLLMENT`, 5 |
| 3 | Router: `ruser` empty or not equal to the account, byte for byte (no case folding or Unicode normalization; ADR 0009) | `NO_ENROLLMENT`, 2 |
| 4 | Router: service not enabled (v2: `sudo` only) | `NO_ENROLLMENT`, 3 |
| 5 | Actor: no active enrollment (none, still in a transaction, or revoking), or the account's current UID differs from the record's | `NO_ENROLLMENT`, 1 or 4 |
| 6 | No ready session, or last valid phone message older than `F` | `NOT_DISPATCHED`, 1 |
| 7 | Deny window active (so it applies only while connected, ADR 0009) | `DENIED`, 2 |
| 8 | Password window active | `NOT_DISPATCHED`, 4 |
| 9 | Rate limit reached | `NOT_DISPATCHED`, 3 |
| 10 | A request of this enrollment is `DISPATCHED` or `CANDIDATE` | `NOT_DISPATCHED`, 2 (text says another request is pending) |
| 11 | Otherwise, in one actor step: confirm the attempt is still `NEW` and `E` has not expired; disarm `E`; generate `request_id` and `nonce`; write `NOTICE` in full | if the write fails → `ABORTED`, nothing sent; else enqueue `REQUEST` → `DISPATCHED` |

### 4.3 From `DISPATCHED`

| Event | Action → state |
|---|---|
| Valid approve (§6.4), processed before `D` | write `PREPARED`, start `C` → `CANDIDATE`; if the `PREPARED` write fails, close the connection and `CLOSE(approved_not_used)` → `ABORTED` |
| Any decision or timer event processed at or after `D` | deadline row below (deadline takes precedence) |
| Invalid decision for this request (bad signature, high-S) | `RESULT(FAILED_AFTER_DISPATCH, 5)`, `CLOSE(rejected)` → `FAILED` (a `DECISION` failing §6.1–§6.2 wire decoding — such as wrong keys for the decision kind, wrong length, or non-zero padding — closes the session per §5.3/§15 and ends `DISPATCHED` via the session-lost row below) |
| Deny (decision 2) | `RESULT(DENIED, 1)`, `CLOSE(denied)`, start deny window → `DENIED` |
| Deny without the deny window (decision 5) | `RESULT(DENIED, 1)`, `CLOSE(denied)`, no window → `DENIED` |
| Use password | `RESULT(USER_CHOSE_PASSWORD)`, `CLOSE(password_chosen)`, start password window → `PASSWORD_CHOSEN` |
| Use password without the password window (decision 6) | `RESULT(USER_CHOSE_PASSWORD)`, `CLOSE(password_chosen)`, no window → `PASSWORD_CHOSEN` |
| Cannot approve | `RESULT(FAILED_AFTER_DISPATCH, 3)`, `CLOSE(cancelled_by_host)`, start password window → `FAILED` |
| Deadline `D` | `RESULT(FAILED_AFTER_DISPATCH, 1)`, `CLOSE(expired)`, start password window → `FAILED` |
| Session lost (closed, replaced, or dropped for a full send queue) | `RESULT(FAILED_AFTER_DISPATCH, 2)`, start password window → `FAILED`; no `CLOSE` can be sent, and the tombstone records `cancelled_by_host` |
| Enrollment revoked | `RESULT(FAILED_AFTER_DISPATCH, 6)`, `CLOSE(cancelled_by_host)` → `FAILED` |
| Shim EOF or `ABORT` | `CLOSE(cancelled_by_host)` → `ABORTED` |
| Shim `COMMIT`, second `BEGIN`, or malformed/unknown shim frame | `RESULT(INTERNAL_ERROR)`, `CLOSE(cancelled_by_host)` → `FAILED` |
| `RECEIVED` | ignored (latency measurement only) |

### 4.4 From `CANDIDATE`

| Event | Action → state |
|---|---|
| `COMMIT` | consume the approval (tombstone), `RESULT(APPROVED)`, `CLOSE(approved_used)` → `APPROVED` |
| Shim EOF or `ABORT` | discard approval, `CLOSE(approved_not_used)` → `ABORTED` |
| Commit window `C` (any event processed at or after `C` takes this row first, so a `COMMIT` processed exactly at `C` is not consumed) | `RESULT(FAILED_AFTER_DISPATCH, 4)`, `CLOSE(approved_not_used)` → `FAILED` |
| Enrollment revoked | `RESULT(FAILED_AFTER_DISPATCH, 6)`, `CLOSE(approved_not_used)` → `FAILED` |
| Any shim frame other than `COMMIT` or `ABORT` (including a second `BEGIN`), or a malformed one | `RESULT(INTERNAL_ERROR)`, `CLOSE(approved_not_used)` → `FAILED` |
| Session lost or replaced, deadline `D`, further phone decisions for this request | ignored (the verified approval does not need the link) |

Closed states (`APPROVED`, `DENIED`, `PASSWORD_CHOSEN`, `FAILED`, `ABORTED`,
`NOT_DISPATCHED`) ignore every event.

### 4.5 Phone decisions not for the current request

This section applies only to request IDs other than the current `DISPATCHED`
or `CANDIDATE` request; decisions for the current `CANDIDATE` request are
ignored (§4.4). A `DECISION` whose `request_id` is tombstoned is answered with
`CLOSE` carrying the recorded outcome and changes no request or window state
(as a valid message it still refreshes `F`, §2). Any other `request_id` that is not the
current request is a protocol violation: `ERROR(BAD_MESSAGE)`, and the session
closes (a `DISPATCHED` request then ends as session lost; a `CANDIDATE` request
is unaffected).

Phone events from a session other than the enrollment's current ready session
(one already replaced, lost, or closed) are ignored and answered with nothing;
they neither refresh `F` nor act on any request. While the enrollment is
revoking (§8), a session that becomes ready is closed at once.

### 4.6 Invariants

- **I1 Dispatch is one-way.** `NOTICE` is written successfully before `REQUEST`
  is enqueued, in the same actor step. Nothing resets it. A queued, partially
  written, or unacknowledged `REQUEST` counts as dispatched.
- **I2 Fallback only before dispatch.** `NOT_DISPATCHED` and `NO_ENROLLMENT` are
  emitted only from `NEW`. After dispatch the only fallback is
  `USER_CHOSE_PASSWORD`, for an authenticated, request-bound phone decision.
- **I3 Consume once.** An approval is consumed only by `COMMIT` processed in
  `CANDIDATE` before `C` expires; consumption and `RESULT(APPROVED)` happen in
  one actor step.
- **I4 Close wins before commit.** If EOF or `ABORT` is processed before
  `COMMIT`, the approval is never consumed. Accepted limit (ADR 0005): if
  `COMMIT` is processed and the shim dies before reading `RESULT`, the approval
  is consumed without a PAM success.
- **I5 Decisions are bound** to the session that carried the `REQUEST`, to a
  request in `DISPATCHED`, and to the time before `D` (§6.4).
- **I6 Tombstones** hold dispatched request IDs (§2), so replayed or late
  decisions cannot act.
- **I7 One at a time** per enrollment, enforced by the enrollment actor.
- **I8 Windows** (ADR 0007, ADR 0009): the password window starts on
  `FAILED_AFTER_DISPATCH` reasons 1–3 and on `USER_CHOSE_PASSWORD` from decision 3
  (not from decision 6, ADR 0015); the deny
  window starts on `DENIED` reason 1 from decision 2 (not from decision 5,
  ADR 0013) and is checked only while a fresh ready session exists. Both are per account, last `W`, and live in memory only. A
  window starts at the actor step that makes its transition and is active
  while the clock is before start + `W` (so it has ended exactly at start +
  `W`). Attempts it answers (`DENIED(2)`, `NOT_DISPATCHED(4)`) neither extend
  nor restart it, and neither a new session nor session loss clears it. No
  other transition starts a window: not `FAILED_AFTER_DISPATCH` reasons 4–6,
  `INTERNAL_ERROR`, `APPROVED`, or `ABORTED` (EOF, `ABORT`, a failed `NOTICE`
  or `PREPARED` write).
- **I9 Restart** loses all requests: the shim sees EOF and fails that attempt;
  phone sessions are re-established with new channel bindings.
- **I10 Non-blocking sends.** Actor writes to the session go through the bounded
  send queue; if it is full, the session is dropped in that actor step, and a
  `DISPATCHED` request ends as session lost in the same step (also when the
  full queue refused its own `REQUEST`, which still counts as dispatched, I1).
  The actor never blocks on the transport, an IPC write, or an NSS lookup.
- **I11 Bounded pre-dispatch.** `NEW` ends within `E` with a result or dispatch.

## 5. Wire channel

### 5.1 Stream framing

Over any reliable ordered byte stream (TCP; an LE L2CAP channel, §9.3): `len:u16` (big-endian) followed by exactly one Noise message of that
length. Caps on the Noise message: message 1 ≤ 256; message 2 ≤ 128; transport
messages ≤ 2064 on a `mode = 1` session and ≤ 16400 on a `mode = 2` session
(the §6.1 plaintext cap + 16; the per-type cap is checked after decryption).
The receiver rejects a larger `len` before allocating.

### 5.2 Handshake

`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, prologue = ASCII
`"PocketPAM-wire-v2"`. Phone = initiator, daemon = responder (ADR 0008).

```text
<- s                      (host static, known from enrollment)
-> e, es, s, ss           message 1, payload HELLO
<- e, ee, se, psk         message 2, payload HELLO_ACK
```

Daemon processing of message 1 (in order; any failure closes the connection
without sending message 2):

1. Within 10 s of connection open; within the §2 connection limits.
2. Decrypt; parse `HELLO` strictly (§6). `sent_at` must be within 120 s of the
   daemon's wall clock (`CLOCK_REALTIME`, whole Unix seconds): accepted if and
   only if |now − `sent_at`| ≤ 120, a span of under 241 s. **Replay cache**, in
   the same step: if message 1 decrypted and its ephemeral public key (its
   first 32 bytes) equals that of a message 1 that decrypted less than 300 s
   ago (by `CLOCK_BOOTTIME`, from first sight; a replay does not refresh it),
   close without message 2; otherwise remember it. Only messages that decrypt
   enter the cache, so a corrupted copy of a genuine frame cannot poison it;
   entries are bounded by the decryption limit (≤ 20 per second, so ≤ 6000).
   Guarantee: within one daemon run, while `CLOCK_REALTIME` advances with
   `CLOCK_BOOTTIME`, a captured message 1 cannot start a second session. After
   a daemon restart (the cache is in memory) or a backward wall-clock step, a
   message 1 captured shortly before can start one more **non-ready** session,
   which can never become ready (readiness below); §13 records this.
3. `mode = 1`: the enrollment ID is active and the phone static key revealed by
   message 1 equals the enrolled one; PSK = the enrollment PSK. `mode = 2`: the
   invitation ID is open and unexpired and no *ready* session exists for it;
   PSK = the invitation secret.
4. Set the PSK, write message 2.

`channel_binding` = the Noise handshake hash after message 2 (32 bytes).

**Small-order keys.** Both sides fail the handshake if any X25519 result in it
is all zero (a small-order ephemeral or static public key), before using that
result. The Noise specification leaves this optional, and `snow` 0.9.6 does not
check it, so PocketPAM adds the check on both sides, for each of `es`, `ss`,
`ee`, and `se`; the phone also refuses to start a handshake with a small-order
host key. The `low_order_*` cases in `tests/vectors/noise_v2.json` are
otherwise correctly authenticated.

**Readiness.** The daemon treats a session as authenticated only after it has
decrypted the phone's first transport message: `PING` with `seq = 0` for
`mode = 1`, `ENROLL_OFFER` for `mode = 2`, within 10 s of message 2. This lifts
IK message 1's key-compromise-impersonation and replay limits. Until then the
session has no effect on any state: it cannot replace a ready session, consume
an invitation, or receive a `REQUEST`. When a third non-ready session for the
same enrollment or invitation is accepted, it replaces the oldest non-ready
one; it never replaces a ready one. Both waits have passed once the clock
reaches them: a message 1 arriving exactly 10 s after the connection opened,
or a first transport message exactly 10 s after message 2 was written, closes
the connection. The first transport message must be the one named above for
the session's mode; anything else closes it.

### 5.3 Session rules

- One ready session per enrollment; a newer ready session replaces the older
  one. A `DISPATCHED` request on the older one ends as session lost; a
  `CANDIDATE` request is unaffected (§4.4).
- The daemon sends `PING` every 15 s; either side closes after 45 s without a
  valid message. The daemon dispatches only on a session whose last valid phone
  message is at most `F` old.
- Any decryption, framing, or strict-parse failure closes the session. A new
  connection performs a new handshake.

### 5.4 Phone-side connection rules

- v2 phones hold at most **one enrollment** (one host, one account; ADR 0009),
  so an inbound connection always uses that enrollment's host key and PSK.
- The phone keeps its ready session until a new handshake with its host
  succeeds (message 2 decrypted); an inbound connection alone never drops it.
- At most 2 pending inbound connections, each closed once 10 s pass without
  completing the handshake (a handshake completing after that is ignored); a
  third is closed at once, and the pending ones are kept.
- The phone listens only on Wi-Fi networks the user approved (by default the
  one used for pairing), and advertises its listener as §9.2 describes. It
  identifies the Wi-Fi network from the best Wi-Fi network Android reports
  (a request for Wi-Fi transport, which excludes VPNs), never from the default
  network, so a VPN such as Tailscale coming up or going down is not a Wi-Fi
  change (revision 42).
- When the phone's Wi-Fi network changes (another address, subnet, gateway, or
  Android network; Wi-Fi switched off), its **Wi-Fi** connections end with the
  old network. Its **tailnet** connections (§9.4) end when the tailnet network
  is lost or its address or Android network changes, and not on a Wi-Fi
  change. Its **Bluetooth** connections run over no IP network and are kept
  (revision 39). A network is known only when Android has reported both its
  capabilities and its link properties for that same network; halves of two
  networks are never combined.

## 6. Wire messages

### 6.1 Encoding

Each Noise transport payload, and each handshake payload, is one canonical
CBOR map (RFC 8949 §4.2.1). Key `0` holds the message type. Receivers reject:
duplicate keys; keys not strictly ascending; tags; floating-point and simple
values; indefinite lengths; non-shortest integer or length encodings; invalid
UTF-8; nesting deeper than 2; unknown, missing, or out-of-range keys and values.
Any rejection closes the session; new fields require a new `wire_version`.

**Text fields** (every tstr) contain no C0, DEL, C1 (U+0080–U+009F), bidi
controls (U+202A–U+202E, U+2066–U+2069), or U+FFFD; others are rejected. ctl and
logs still escape anything outside printable ASCII, exactly so: U+0020–U+007E
stay, except that a backslash becomes two; every other character becomes
`\u{X}` with its code point in upper-case hexadecimal without leading zeros
(for example `José` → `Jos\u{E9}`). The result is printable ASCII and
unambiguous; `display_escape` in `tests/vectors/wire_v2.json` fixes it. The
input is always text that already passed §6.1 (valid UTF-8, so Unicode scalar
values with no lone surrogates, and bounded by its field's length); code
iterating UTF-16, as on Android, must escape by code point. Escaping is not log
serialization: quotes and delimiters stay literal, so logs still need their own
structured format.

Plaintext cap: 16384 bytes for `ENROLL_OFFER`, 2048 bytes otherwise.

### 6.2 Message table

| Type | Name | Dir. | Keys (all required unless marked) |
|---|---|---|---|
| `0x20` | `HELLO` (message 1 payload) | P→H | 1 `wire_version` = 2 · 2 `mode` (1 session, 2 enrollment) · 3 `id` bstr 16 (enrollment ID or invitation ID) · 4 `sent_at` uint (the phone's Unix time in seconds when it wrote message 1, §5.2) |
| `0x21` | `HELLO_ACK` (message 2 payload) | H→P | 1 `wire_version` = 2 · 2 `host_label` tstr ≤ 64 (display during enrollment only) |
| `0x01` | `REQUEST` | H→P | 1 `request_id` bstr 16 · 2 `nonce` bstr 32 · 3 `account` tstr 1–256 · 4 `service` tstr 1–64 · 5 `deadline_s` uint 1–120 · 6 `issued_at` uint (unix, display only) |
| `0x02` | `RECEIVED` | P→H | 1 `request_id` |
| `0x03` | `DECISION` | P→H | 1 `request_id` · 2 `decision` (1 approve, 2 deny, 3 use_password, 4 cannot_approve, 5 deny without the deny window, ADR 0013, 6 use_password without the password window, ADR 0015) · 3 `sig` bstr 64, **only** for approve · 4 `reason` uint, **only** for cannot_approve (1 key stale or invalidated, 2 no strong biometric, 3 other) · 5 `pad` bstr of `0x00` bytes, sized so the whole encoded `DECISION` is exactly 144 bytes (other lengths are rejected) |
| `0x04` | `CLOSE` | H→P | 1 `request_id` · 2 `outcome` (1 approved_used, 2 approved_not_used, 3 denied, 4 password_chosen, 5 expired, 6 cancelled_by_host, 7 rejected) |
| `0x05` | `PING` | both | 1 `seq` uint |
| `0x06` | `PONG` | both | 1 `seq` uint (echo) |
| `0x07` | `ERROR` | both | 1 `code` uint (§10) · 2 `detail` tstr ≤ 128 (optional); sender then closes |
| `0x10` | `ENROLL_OFFER` | P→H | 1 `approval_pub` bstr 91 (§6.3) · 2 `device_label` tstr ≤ 64 · 3 `pop_sig` bstr 64 · 4 `attestation` array of bstr, 0–3 entries each ≤ 4096 (optional, recorded, not trusted in v2) |
| `0x11` | `ENROLL_CONFIRMED` | P→H | none besides type |
| `0x12` | `ENROLL_ACCEPT` | H→P | 1 `enrollment_id` bstr 16 · 2 `psk` bstr 32 · 3 `account` tstr 1–256 (F4) · 4 `host_label` tstr ≤ 64 |
| `0x13` | `ENROLL_DONE` | P→H | 1 `enrollment_id` |
| `0x14` | `ENROLL_REJECT` | H→P | 1 `reason` (1 expired, 2 cancelled or competing session, 3 invalid offer or message, 4 code mismatch, 5 host storage error) |
| `0x15` | `ENROLL_ACTIVE` | H→P | 1 `enrollment_id`; sent once the enrollment is logically active (the activation rename succeeded, §7.4), including when durability is unconfirmed (`DONE(7)`); then the daemon closes the session. Only `DONE(1)` to ctl requires confirmed durability |

`HELLO`/`HELLO_ACK` are valid only as handshake payloads. Enrollment messages
are valid only on a `mode = 2` session; its first transport message must be
`ENROLL_OFFER`, which is what makes it ready, and the others are valid only
after that; `REQUEST`/`DECISION`/`CLOSE` only on a ready
`mode = 1` session. The daemon generates `request_id` and `nonce` from a CSPRNG,
independently of the shim's `ipc_id`, which never leaves the host. The
`DECISION` padding hides which button was pressed from anyone who sees only
ciphertext lengths.

### 6.3 Signing inputs and keys

Approval (by the phone's P-256 approval key after the app session check):

```text
approval_input = "PocketPAM-approval-v2" || 0x00 || canonical_cbor({
   1: 2,                  ; wire_version
   2: host_id,            ; bstr 32 = SHA-256(host static public key, 32 raw bytes)
   3: enrollment_id,      ; bstr 16
   4: channel_binding,    ; bstr 32, from §5.2
   5: request_id,         ; bstr 16
   6: nonce,              ; bstr 32
   7: account,            ; tstr
   8: service,            ; tstr
   9: deadline_s,         ; uint
  10: issued_at           ; uint
})
```

Enrollment proof of possession (requires the fingerprint once at enrollment):

```text
pop_input = "PocketPAM-enroll-pop-v2" || 0x00 || canonical_cbor({
   1: 2, 2: host_id, 3: invitation_id, 4: channel_binding, 5: approval_pub })
```

Signatures are ECDSA P-256 over SHA-256, sent as raw 64-byte `r || s` with
low-S. The phone converts Android's DER output (`SEQUENCE { INTEGER r,
INTEGER s }`) strictly: a 33-byte component must be `0x00` followed by a byte
with its high bit set, and the `0x00` is stripped; anything longer than 33
bytes, or a 33-byte component that is not minimal, is rejected; a component
shorter than 32 bytes is left-padded with zeros. A high-S value is
**normalized to n − s, not rejected** (a signer that does not normalize S
returns high-S about half the time; that Android Keystore is such a signer is
assumption A10). The authoritative cases are `phone_der_to_raw` in
`tests/vectors/approval_v2.json`. The daemon
rejects any raw signature with s > n/2. The daemon rebuilds both inputs from **its own**
state (pending request, enrollment record, session), never from phone fields.

`approval_pub` is exactly the 26-byte P-256 SubjectPublicKeyInfo prefix
`3059301306072a8648ce3d020106082a8648ce3d030107034200` followed by `04 || X || Y`,
and the point must be on the curve. At enrollment the daemon also rejects a
phone static key for which X25519 with the host key yields all zeros.

### 6.4 Daemon validation of `DECISION`

For the current `DISPATCHED` request (other IDs: §4.5), accept only if: the
session is ready and is the one that carried the `REQUEST`; `D` has not passed
when the actor processes it; the keys match the decision kind; for approve, the
signature verifies with the enrolled approval key over `approval_input` and
`s ≤ n/2`. Deny (decisions 2 and 5), use_password (decisions 3 and 6), and
cannot_approve are authenticated by the Noise session alone; they cannot grant
access. Decision 5 carries exactly the keys of decision 2, and decision 6 exactly
those of decision 3.

### 6.5 Phone obligations

1. Show the host label **stored at enrollment**, the account, the service, and
   a countdown; one pending request at a time. A second `REQUEST` while one is
   pending, or a `REQUEST` whose `account` differs from the enrolled account, is
   answered `ERROR(BAD_MESSAGE)` and the session closes.
2. Approve only inside the app, with the app session open, and sign
   `approval_input`; never from a notification or the lock screen. Without an
   open app session, Approve first asks for the strong-biometric prompt and
   sends nothing. The countdown starts when the `REQUEST` arrives and lasts
   `deadline_s`; Approve is disabled once 2 s or less remain.
3. Deny, "Use password instead", and cannot_approve need no fingerprint. A
   Deny is sent as decision 2, or as decision 5 when the user has turned off
   the pause after a Deny (ADR 0013; off by default since 2026-10-03). "Use
   password instead" is sent as decision 3, or as decision 6 when the user has
   turned off the pause after "Use password" (ADR 0015; off by default).
4. Discard a pending request when its session closes (or is replaced) or
   `CLOSE` for it arrives on that session; a `CLOSE` on another session does
   nothing. Never answer it on another session, and send at most one decision
   per request.
5. When the Keystore refuses a signature shortly after a successful in-app
   strong-biometric prompt, treat the key as stale (measured on a test phone): send
   `DECISION(cannot_approve, 1)` and ask the user to pair again. Any other
   signing failure sends `DECISION(cannot_approve, 3)`.
6. Never reject based on `issued_at` or `expires_at_unix`; they are display
   values and phone clocks may differ.
7. Generate a new Noise static key for each enrollment. Store it and the PSK
   excluded from backup and device transfer.

## 7. Enrollment

### 7.1 Authority

Pairing requires only root authority (ADR 0009): whoever can run
`sudo pocket-pam-ctl` could already change the host's authentication, so v2
does not demand a freshly typed password, and a `sudo` credential cache is
acceptable. `pocket-pam-ctl enroll --account <name>` pairs that account; if it
differs from the invoking user (`SUDO_USER`, compared byte for byte), ctl also
requires `--other-account`; without `SUDO_USER` (a root shell) every account
needs it. UID 0 is refused.

### 7.2 Admin protocol (ctl ↔ daemon)

`/run/pocket-pam/admin.sock`, created by the daemon, `0600 root:root`, peer
must be UID 0, one client at a time (a second client gets `FAILED(6)` and is
closed). Frames: `len:u16` (1–2048) followed by one canonical CBOR map with the
§6.1 rules; key `0` is the type.

| Type | Name | Dir. | Keys and bounds |
|---|---|---|---|
| `0x01` | `ENROLL_START` | ctl→d | 1 `account` tstr 1–256, §3.3 characters |
| `0x02` | `ENROLL_CODE` | ctl→d | 1 `code` tstr, exactly 6 ASCII digits |
| `0x03` | `CANCEL` | ctl→d | none |
| `0x04` | `REVOKE` | ctl→d | 1 `account` (as above) |
| `0x05` | `STATUS` | ctl→d | 1 `account` (as above) |
| `0x81` | `INVITATION` | d→ctl | 1 `qr` tstr ≤ 1024, ASCII (§7.3) · 2 `expires_in_s` uint 1–120 |
| `0x82` | `CODE_NEEDED` | d→ctl | 1 `device_label` tstr ≤ 64 (§6.1 rules; ctl escapes it) |
| `0x83` | `DONE` | d→ctl | 1 `outcome` (1 activated, 2 revoked, 3 active enrollment exists, 4 no enrollment, 5 enrollment in progress, 6 cancelled, 7 activated but durability not confirmed) |
| `0x84` | `FAILED` | d→ctl | 1 `code` (1 account invalid or root, 2 already enrolled, 3 expired, 4 code mismatch, 5 invalid offer or phone message, 6 busy, 7 internal or storage error, 8 invalid request or sequence, 9 phone disconnected, 10 competing phone session: QR code leaked) |

Each connection carries exactly one operation:

```text
ENROLL_START → INVITATION → [CODE_NEEDED → ENROLL_CODE] → DONE(1) | DONE(6) | DONE(7) | FAILED
               (CANCEL is allowed at any point before the final frame)
REVOKE       → DONE(2) | DONE(4) | FAILED(6 | 7)
STATUS       → DONE(3) | DONE(4) | DONE(5)
```

Decoders check, in order: a 2-byte header, `len` of 1–2048 (`len` 0 is
`bad_length`; more is `too_large`, refused before the body is read), the body
present, strict CBOR (§6.1, including text rules), a map with a type, a known
type, the direction (`wrong_direction` for a type the other side sends), then
keys and values; `tests/vectors/admin_v2.json` fixes the classes. `ENROLL_CODE`
is exactly six ASCII digits `0`–`9`; `qr` is printable ASCII. `CANCEL` is
accepted at any point of an enrollment operation until the final frame. After
an admin error or the final frame nothing more on the connection is processed.

**Admin errors** — any other frame, a frame in the wrong position (including
`ENROLL_CODE` before `CODE_NEEDED` or a second `ENROLL_CODE`), or a
wrong-direction type — always give `FAILED(8)`; an open transaction then ends
with `ENROLL_REJECT(2)` to the phone if a session exists. Phone-side errors are
mapped in §7.4. The daemon closes the connection after `DONE` or `FAILED`.

### 7.3 Steps

1. ctl sends `ENROLL_START`. The daemon answers, checking in this order:
   `FAILED(1)` for an account name that is not 1–256 bytes of §3.3 text, an
   account unknown to NSS, or UID 0 (by UID, whatever the name); `FAILED(7)` if
   the lookup itself fails; `FAILED(2)` if the account has an active record;
   and `FAILED(6)` if it already has an open transaction or a revocation in
   progress.
2. The daemon creates the host static key if absent, an `invitation_id` (16
   bytes) and an `invitation_secret` (32 bytes) from a CSPRNG, and a 120 s
   single-use expiry, and replies `INVITATION` with
   `qr = "PPAM2:" || base64url_nopad(canonical_cbor({1: 2, 2: host_static_pub,
   3: invitation_id, 4: invitation_secret, 5: host_label, 6: account,
   7: expires_at_unix}))`. ctl draws the QR on the terminal's alternate screen
   and clears it when the handshake completes or the invitation ends. The secret
   never appears in argv, files, or logs. The phone parses the payload strictly
   (F3): the `"PPAM2:"` prefix; canonical unpadded base64url (no `=`, only the
   base64url alphabet, zero unused bits); §6.1 CBOR and text rules at depth 1;
   exactly keys 1–7 with key 1 = 2, `host_static_pub` bstr 32, `invitation_id`
   bstr 16, `invitation_secret` bstr 32, `host_label` tstr ≤ 64, `account` tstr
   1–256, and `expires_at` uint (display only).
3. The phone, which must have no enrollment (§5.4), scans the QR, shows host
   label and account, generates a new Noise static key and a new approval key
   (ADR 0006 policy), and starts listening and advertising on the transport the user chose (§9.2 for Wi-Fi, §9.3 for Bluetooth). The tailnet (§9.4) is not offered for pairing.
4. `mode = 2` handshake with PSK = `invitation_secret`; the phone's first
   transport message is `ENROLL_OFFER` with `pop_sig` (fingerprint required).
5. The phone shows a 6-digit code: the first 4 bytes of
   HKDF-SHA256(IKM = `channel_binding`, salt = empty,
   info = `"PocketPAM-enroll-sas-v2"`), read as `u32`, modulo 10^6, zero-padded.
   The user confirms on the phone (`ENROLL_CONFIRMED`) and types the code into
   ctl (`ENROLL_CODE`); ctl never displays the code.
6. With both confirmations, the daemon generates a fresh `enrollment_id` (16
   bytes) and enrollment `psk` (32 bytes) from a CSPRNG, independent of the
   invitation values, writes a **pending** record (account name and UID, phone
   static key, approval key, PSK, device label, creation time) and sends
   `ENROLL_ACCEPT`.
7. The phone stores the enrollment durably (§7.5) and sends `ENROLL_DONE`; the
   daemon makes the record **active** (the commit point, §7.4), sends
   `ENROLL_ACTIVE`, closes the session, and replies `DONE(1)` (or `DONE(7)` if
   durability could not be confirmed, §7.4).

### 7.4 Host enrollment transaction

The account's actor (§4.1) owns the transaction and processes its events one at
a time; each storage operation is a single actor step.

**Durable storage.** A durable write creates a temporary file in
`/var/lib/pocket-pam/`, writes and `fsync`s it, renames it over the target, and
`fsync`s the directory. A durable delete unlinks the file (a missing file counts
as unlinked) and `fsync`s the directory; it is idempotent, so a retry repeats
both steps. No success frame (`DONE(1)`, `DONE(2)`) is sent before the directory
`fsync` returns. A failure **before the rename** leaves the old file in force; a
failure **after the rename** (the directory `fsync`) leaves the outcome uncertain
until a later directory `fsync` succeeds or the host restarts, and is handled
as stated for each operation below and in §8. The crash reasoning here
assumes, of the filesystem holding `/var/lib/pocket-pam/`, that each rename is
atomic, that a successful directory `fsync` makes every earlier rename and
unlink in that directory durable, and that a change not yet covered by one may
or may not survive a crash. Filesystems or mount options that break these
assumptions are unsupported.

**Session binding.** The transaction binds to the first `mode = 2` session for
the invitation that becomes ready (§5.2); message 1 for the invitation is then
refused for any other connection. If a second session for the invitation
becomes ready anyway (both were admitted before either was ready), the daemon
closes it and ends the transaction with `ENROLL_REJECT(2)` on the bound session
and `FAILED(10)`: two phones holding the invitation means the QR code leaked.
`PING` and `PONG` are session maintenance (§5.3): they are handled by the
session in every state and never reach the transaction. Phone events from any
session other than the bound one are ignored; such a session can only become
ready as a competing session, which ends the transaction. **Phone errors** — any
other phone message not listed for the current state (a duplicate
`ENROLL_CONFIRMED`, a second `ENROLL_OFFER`, `ENROLL_DONE` before `PENDING` or
with another ID, or any non-enrollment message) — end the transaction with
`ENROLL_REJECT(3)` and `FAILED(5)`. Admin errors are mapped in §7.2.

**Precedence and retirement.** Events are processed strictly in arrival order;
the first event that ends the transaction or commits it (`ACTIVE`) wins. At that
point the transaction is **retired**: its timers are cancelled, and any later
event for it (a queued phone message, the readiness of another session for the
invitation, an admin frame, a timer) is discarded without changing state; a
late session for the consumed invitation is closed without a reply.

| State | Event | Action → next state |
|---|---|---|
| `OPEN` | ready `mode = 2` session with a valid `ENROLL_OFFER` (§6.3 `approval_pub` and `pop_sig` checks) | `CODE_NEEDED` → `OFFERED` |
| `OPEN` | invalid `ENROLL_OFFER` | `ENROLL_REJECT(3)`, `FAILED(5)` → end |
| `OPEN`, `OFFERED` | invitation deadline (120 s) | `ENROLL_REJECT(1)` if a session exists, `FAILED(3)` → end |
| `OFFERED` | `ENROLL_CONFIRMED` from the phone; `ENROLL_CODE` equal to the §7.3 code | record each; when both are recorded → step 6 → `PENDING` |
| `OFFERED` | `ENROLL_CODE` not equal | `ENROLL_REJECT(4)`, `FAILED(4)` → end |
| `OFFERED` | session lost | `FAILED(9)` → end |
| `OFFERED` | writing the pending record fails (step 6) at any sub-operation, including its directory `fsync` (not retried) | `ENROLL_REJECT(5)`, `FAILED(7)` → end |
| `PENDING` | `ENROLL_DONE` on the bound session with the pending `enrollment_id` | durable write of the record as active → `ACTIVE` |
| `PENDING` | `ENROLL_DONE` with another ID | `ENROLL_REJECT(3)`, `FAILED(5)` → end |
| `PENDING` | pending deadline (60 s after `ENROLL_ACCEPT`; the invitation deadline no longer applies) | `ENROLL_REJECT(1)` if possible, `FAILED(3)` → end |
| `PENDING` | session lost | no change; the pending deadline ends it (mode 1 needs an active record, so the phone cannot complete elsewhere) |
| `OPEN`, `OFFERED`, `PENDING` | `CANCEL` or admin EOF | `ENROLL_REJECT(2)` if a session exists, `DONE(6)` if ctl is connected → end |
| `PENDING` | activation write fails **before the rename** | `ENROLL_REJECT(5)`, `FAILED(7)` → end (the file is still pending) |
| `PENDING` | activation rename succeeds but the directory `fsync` fails (retried once) | → `ACTIVE`; send `ENROLL_ACTIVE`; reply `DONE(7)` instead of `DONE(1)` |
| `ACTIVE` | — | the commit point, reached when the activation rename succeeds; irreversible until revocation (§8). `ENROLL_ACTIVE`, `DONE(1)`, and `DONE(7)` are best effort; their failure, admin EOF, or `CANCEL` changes nothing. |

After `DONE(7)` the record may survive a host crash as either pending (deleted
at startup) or active. If the record is lost, the phone's state depends on
whether it confirmed activation before the crash (§7.5), through `ENROLL_ACTIVE`
**or** a `mode = 1` handshake whose message 2 decrypted: a phone that did not
stays `ACCEPTED` and shows "pairing not confirmed"; a phone that did stays
`ACTIVE` and shows "cannot reach or confirm the computer". In either case the
user checks `pocket-pam-ctl status --account <name>`, and revokes (if needed)
and enrolls again.

`ENROLL_ACCEPT` is sent only after the pending record's durable write,
including its directory `fsync`, has succeeded.

**End** (never reached after an activation rename) consumes the invitation,
durably deletes any pending record before the final `FAILED` or `DONE` frame
(it performs this delete whenever the transaction attempted the pending write,
even if that write failed before its rename),
and removes the actor handle unless an active record exists. If that delete
fails, the transaction still ends (with `FAILED(7)`); the file can only be a
pending record, which is never loaded as active, and a later `ENROLL_START` for
the account first retries the idempotent delete (and answers `FAILED(7)` if it
fails again).

**Restart:** invitations and transactions are memory only. At startup the
daemon removes temporary files, durably deletes every pending record and every
record marked revoked, and loads only records marked active. A record for UID 0
can only come from tampering or a bug: it is never loaded, is deleted like a
pending record, and is logged.

### 7.5 Phone enrollment lifecycle

- **`ACCEPTED`:** on `ENROLL_ACCEPT` the phone durably stores its Noise static
  key, the approval key alias, `enrollment_id`, PSK, host static key, host
  label, and account, marked `ACCEPTED`, and only then sends `ENROLL_DONE`. If
  it cannot store them it does not send `ENROLL_DONE` (the host's pending
  deadline then ends the transaction).
- **`ACTIVE`:** set and stored on `ENROLL_ACTIVE` carrying the phone's own
  `enrollment_id` (another ID is ignored), or on the first `mode = 1` handshake
  whose message 2 decrypts (the daemon answers message 1 only for an active
  record). Only once stored: if storing fails the phone stays `ACCEPTED`, and a
  later handshake tries again.
- **No automatic deletion.** The phone never deletes an enrollment by itself.
  While `ACCEPTED`, it keeps trying `mode = 1`; after 10 min without
  confirmation (measured from when `ACCEPTED` was stored on the phone's
  elapsed-time clock, restarted from zero after an app restart or reboot; display
  only) it shows "pairing not confirmed" with **Try again** and **Remove
  pairing**. **Try again** keeps trying and starts a new 10-minute period; it
  does nothing on any other screen. An `ACTIVE` phone whose handshakes fail shows "cannot reach or
  confirm the computer"; a missing message 2 is not proof of revocation.
- **When the two sides disagree** (for example the host is active but the phone
  pairing was removed): `pocket-pam-ctl status --account <name>` shows the host
  state; revoke, then enroll again.

Storage: `/var/lib/pocket-pam/` (root, `0700`), holding the host static key and
one file per enrollment, each `0600`. It contains secrets; §12 covers backups.
v2 supports one active enrollment per account and per phone; replacing it
requires revocation first.

## 8. Revocation and re-enrollment

- `pocket-pam-ctl revoke --account <name>` (admin `REVOKE`) reaches the account's
  actor. It answers, in this order: `FAILED(6)` if an enrollment transaction is
  open; otherwise it resumes a revocation already in progress (even if the file
  is already gone); otherwise `DONE(4)` only if the account has neither an
  enrollment in memory nor a record file. Otherwise, in one step, it marks the enrollment **revoking** (from then
  on row 5 answers `NO_ENROLLMENT(1)` and `mode = 1` handshakes for it are
  refused), fails any `DISPATCHED` or `CANDIDATE` request (§4.3, §4.4), and
  closes the session. It then (1) durably rewrites the record as revoked, (2)
  durably deletes it, (3) removes the actor handle, and (4) replies `DONE(2)`.
- If step 1 or 2 fails at any sub-operation (§7.4 durable storage), the daemon
  replies `FAILED(7)` and the enrollment stays **revoking** in memory. A retried
  `REVOKE` repeats from the first step whose directory `fsync` has not yet
  succeeded; both steps are idempotent. Persistence boundary: once step 1's
  directory `fsync` has succeeded, a restart deletes the record (§7.4) and never
  loads it; before that boundary, a restart may load the record as active, so
  the user must retry until `DONE(2)`.
- The daemon never replaces or re-activates keys on its own. A phone reporting
  `cannot_approve` reason 1 is logged as "needs re-pairing" and nothing more.
- Phone-side **Remove pairing** deletes local keys; the host record stays until
  revoked. It deletes the Noise static key and the approval key, then the
  enrollment record; the record is kept until both keys are gone, so a failed
  removal can be retried. While an enrollment exists (`ACCEPTED` or `ACTIVE`),
  the phone refuses another `ENROLL_ACCEPT` without changing anything.
- A fingerprint change, app reinstall, or new phone means revoke and enroll again.

## 9. Transport helper boundary

`pocket-pam-transport` runs as a dedicated unprivileged system user and connects
to `/run/pocket-pam/transport.sock`; the daemon requires that UID via
`SO_PEERCRED`. The helper opens TCP or BLE connections and relays §5.1 frames,
tagged with a connection number, plus open/close notices. It never blocks on one
peer: a peer whose 64 KiB buffer fills is dropped. The daemon treats everything
from the helper as attacker-controlled: bounded buffers, the §2 connection
limits keyed only on daemon-observable facts, and no trust in addresses or
device names. Revision 29 specifies the TCP transport (A5); revision 38
specifies Bluetooth LE (§9.3, ADR 0014).

### 9.1 Helper socket

`/run/pocket-pam/transport.sock` is created by the daemon, mode `0660`, owner
root, group `pocket-pam-transport`. The daemon accepts one helper connection at
a time, from the helper's UID only (`SO_PEERCRED`); a second connection is
closed at once. Neither side half-closes. The socket is non-blocking on both
sides.

**Lifetime.** When the helper connection ends, for any reason, the daemon
treats every transport connection it carried as closed (sessions lost, §5.3),
and the helper closes every TCP connection and pending dial and discards their
queued bytes. The helper reconnects after 1 s and starts from nothing: new
connections, new handshakes. A daemon restart ends the helper connection the
same way.

**Frames**, in both directions: `type:u8 · conn:u32 · len:u16 · body`
(big-endian; a 7-byte header). Each side checks, in order: a complete header;
a known type for its direction; the `conn` rule; `len` within the type's
bound, checked before any body byte is read; the complete body; the body's
value. Any failure is fatal: the receiver closes the helper connection. So is
any frame the rules below do not allow.

| Type | Name | Direction | `conn` | Body | `len` |
|---|---|---|---|---|---|
| `0x01` | `OPENED` | helper → daemon | the new connection | `kind:u8` (1 TCP; 2 Bluetooth LE, §9.3) | 1 |
| `0x02` | `DATA` | helper → daemon | an open connection | one Noise message (the §5.1 payload, without its length) | 1–16400 |
| `0x03` | `CLOSED` | helper → daemon | an open or closing connection | `reason:u8` (1 peer closed or `CLOSE` done, 2 I/O error, 3 buffer full, 4 frame over the §5.1 caps) | 1 |
| `0x81` | `SEND` | daemon → helper | an open connection | one Noise message | 1–16400 |
| `0x82` | `CLOSE` | daemon → helper | an open connection | empty | 0 |
| `0x83` | `READY` | daemon → helper | an open connection | empty: it now carries a ready session (§5.2) | 0 |
| `0x84` | `WANT` | daemon → helper | always 0 | `want:u8` (0 or 1) | 1 |

The `conn` rule: 0 for `WANT`, non-zero for every other type.

**Connection numbers.** The helper numbers its connections 1, 2, 3, … in the
order it sends their `OPENED`, within one helper connection; a helper that
would need a number above `0xFFFFFFFF` closes the helper connection and starts
again. So each side keeps only its live connections and the highest number
opened: a `conn` at or below that number and not live is **forgotten**, one
above it is **never opened**.

**Daemon side.**

- `OPENED` must carry the next number (highest + 1); anything else is fatal.
  The daemon allows at most 16 connections that are open or closing (§2); an
  `OPENED` beyond that is fatal (the helper counts too, so only a faulty
  helper sends it). Processing `OPENED` is "connection open" for §5.2: the 10 s
  wait for message 1 starts then.
- `DATA` or `CLOSED` for a forgotten or never-opened `conn` is fatal.
- `DATA`: the daemon checks `len` against the cap for the connection's state
  before reading the body: 256 while it waits for message 1; 2064 or 16400,
  by the session's mode, afterwards (§5.1). Over the cap, the daemon reads the
  body into a fixed discard buffer, sends `CLOSE`, and the session is lost.
  After message 1 and before readiness, only the first transport message is
  expected (§5.2).
- Queuing message 2 as `SEND` is "message 2 written" for §5.2: the 10 s
  readiness wait starts then. The daemon's end of the socket reports every
  `SEND` it queues, with the time; a `SEND` for a closing or unknown
  connection, or without a helper connection, is dropped and not reported.
- After sending `CLOSE`, the daemon keeps the `conn` as **closing**, discards
  any `DATA` for it, and removes it when `CLOSED` arrives. No `CLOSED` within
  5 s of the `CLOSE` is fatal.
- **Output.** The daemon queues frames to the helper in a buffer of at most
  1 MiB and writes without blocking. If a frame does not fit, or 5 s pass with
  queued bytes and no write progress, the daemon closes the helper connection.
  A partly written frame is never followed by another frame's bytes.
- **Input.** The daemon reads one frame at a time into a buffer of 16407
  bytes and processes frames in arrival order; per-session work is bounded by
  the §2 phone message rate and the message-1 decryption limit.
- The task that owns the helper socket is supervised like the accept loop
  (§4.1): it answers its health mailbox between frames and while idle.

**Helper side.**

- It never has more than 16 connections that are open or not yet reported
  `CLOSED`, and opens no connection it cannot report.
- It parses §5.1 framing from the peer and forwards each Noise message as one
  `DATA`. A peer `len` of 0 or above 16400 closes that connection with
  `CLOSED(4)` before any byte of the message is buffered. For `SEND` it writes
  the 2-byte §5.1 length and the message.
- It answers `CLOSE` by first writing what earlier `SEND`s queued for that
  peer (for at most 2 s), reading nothing more from it, then closing the
  socket, and only then sending `CLOSED(1)`, so the daemon's last message
  (such as `ENROLL_ACTIVE` or `ERROR`) arrives; until then the connection
  still counts toward the 16, and `SEND`, `READY`, or `CLOSE` for it are
  ignored. When it closes a peer for any other reason (`CLOSED(3)`,
  `CLOSED(4)`, or the helper connection ending), the socket closes at once
  and the bytes queued for it are discarded. When a
  connection ends on its own it sends `CLOSED` with the reason and forgets
  the `conn`. `SEND`, `CLOSE`, or `READY` for a forgotten `conn` are races and
  are ignored; for a never-opened `conn` they are fatal.
- Per peer it buffers at most 64 KiB in each direction; a `SEND` that would
  take a peer's output past 64 KiB closes that connection with `CLOSED(3)`.
  Toward the daemon it queues at most 1 MiB, and reads from peers only while
  a maximal `DATA` frame (16 407 bytes) still fits. A message read from a
  peer counts against that peer's 64 KiB until it is in that queue, and is
  put there only while a maximal `DATA` frame still fits; a slow daemon
  pauses the peers, it never overflows the queue.
- `READY` gives the helper no authority. It uses it only to remember a good
  endpoint (§9.2).
- `WANT = 1` means the daemon would accept a new session: some active
  enrollment has no fresh ready session (`F`), or an invitation is open. The
  daemon sends `WANT` right after a helper connects and on every change. The
  helper dials only while `WANT = 1`, and never closes a connection because
  `WANT` became 0.
- It never inspects Noise messages, holds no keys, and writes no message
  contents, instance names, or TXT data to logs. The daemon never learns
  addresses from the helper.

### 9.2 Finding and dialling the phone (TCP)

The phone listens and the helper connects out; the phone is still the
Noise initiator (§5.2) and sends message 1 when it accepts a connection.

**Phone.** It listens on a TCP port the system picks and advertises it with
DNS-SD as `_pocketpam._tcp.local` (Android `NsdManager`), only on a Wi-Fi
network the user approved (§5.4) and only in these states:

- while it holds an enrollment, `ACCEPTED` or `ACTIVE` (§7.5);
- after scanning an invitation, until its `mode = 2` session ends, the user
  cancels, or 130 s pass without a completed `mode = 2` handshake (the
  invitation lasts 120 s). A scanned invitation is kept in memory only, so an
  app restart ends it. Once the phone is `ACCEPTED`, the first state applies.

The instance name is the 16 lowercase hex characters of 8 bytes drawn from
the CSPRNG each time the listener starts; the TXT record is empty. It carries no host hint, account, device name,
or key. The phone stops listening and advertising when it
leaves these states or the network is not approved.

**Helper: candidates.** It browses `_pocketpam._tcp.local` while connected to
the daemon, and resolves instances only while `WANT = 1`, at most 4 at a time. A resolution
lasts from its query until the record is answered or 1 s passes; the same
query is not sent again within 5 s, and the least recently tried goes first.
A resolution yields numeric **endpoints**: address, port, and the interface
index on which the answer arrived; names are never dialled or re-resolved at
connect time. An endpoint is kept only if it passes these checks, in this order
(the first failure names the reason): the interface exists; the port is not 0;
the address is not unspecified, loopback, multicast, or broadcast
(255.255.255.255 or the broadcast address of one of the interface's IPv4
subnets); it is not one of the host's own addresses; and it is on-link for
that interface. On-link means, for IPv4, inside a subnet assigned to that
interface; for IPv6, link-local on an interface that has an IPv6 address
(dialled with that interface as its scope), or inside an on-link prefix of
that interface. IPv4-mapped IPv6 addresses are refused.

At most 32 endpoints are kept, deduplicated by address, port, and interface;
when full, a new one replaces the oldest that is not the last good endpoint.
An endpoint is forgotten 10 min after it was last seen in DNS-SD.

**Helper: dialling.**

- **Last good endpoint.** When the daemon sends `READY` for a connection, the
  helper remembers that connection's endpoint (in memory only). While
  `WANT = 1`, it dials that endpoint first, then the others.
- Immediately before each dial, the helper checks the endpoint against the
  rules above on a fresh read of the interfaces, and asks the kernel for the
  route the connection will take (an `RTM_GETROUTE` lookup with the
  connection's context: bound to that interface, TCP, and the port, as
  `ip route get <address> oif <interface> ipproto tcp dport <port>`, so policy
  routing counts), and checks that it is a unicast route leaving through that
  interface with no gateway; otherwise the endpoint is dropped. The check runs
  off the helper's event loop. The socket is
  bound to that interface (`SO_BINDTODEVICE`, which an unprivileged helper may
  use on Linux 5.7 or later) before it connects.
- It never dials an endpoint that already has an open connection or a dial in
  progress.
- **Eagerly.** While `WANT = 1`, every eligible endpoint is dialled as soon as
  the bounds below allow; an endpoint whose route check fails is forgotten.
- **Bounds.** At most 4 dials in progress; a connect not completed after 5 s is
  abandoned; at most 30 dial attempts in any 60 s (a sliding window) across
  all endpoints; an endpoint whose dial fails, or whose connection closes
  before `READY`, waits 1 s before its next dial, doubling up to 60 s. Its
  backoff is kept while it is remembered (re-advertising does not reset it)
  and reset by a `READY` on it.

Each connection a dial produces is reported with `OPENED`, whatever the phone
turns out to be: a phone enrolled with another host fails at the daemon's
message 1 (§5.2), within the §2 limits.

### 9.3 Finding and dialling the phone (Bluetooth LE)

ADR 0014. The carrier is an LE L2CAP credit-based connection-oriented channel
(CoC) with **no bonding**: the host never pairs with the phone, and neither side
requires link-layer authentication. The §5.1 frames and the §5.2 Noise
handshakes are unchanged and are the only security; the link's own message
boundaries are never used (a write may reach the peer split or joined).

**Roles.** As for TCP (§9.2): the phone listens and the helper connects out; the
phone is still the Noise initiator and sends message 1 when it accepts a
connection. Enrollment (`mode = 2`) and sessions (`mode = 1`) both use it.

**Phone.** While it listens for Bluetooth, it:

1. opens an insecure LE L2CAP server socket (Android
   `BluetoothAdapter.listenUsingInsecureL2capChannel()`), whose dynamic PSM the
   system assigns. A PSM outside `0x0080`–`0x00FF` closes that socket and tries
   again, at most 3 times, then the phone logs it and does not advertise;
2. advertises, connectable, with exactly this and nothing else: in the
   advertising data one AD structure "Complete List of 128-bit Service Class
   UUIDs" (`0x07`) holding the service UUID (§2); in the scan response one AD
   structure "Service Data, 128-bit UUID" (`0x21`) holding the service UUID
   followed by the PSM as `u16` big-endian, so its data is 2 bytes. On the air
   the UUID is in the little-endian order the Bluetooth Core Specification uses
   for 128-bit UUIDs in AD structures (the canonical string read in reverse byte
   order); `tests/vectors/ble_v2.json` fixes the bytes. No local name, TX power,
   appearance, or manufacturer data, and nothing derived from the account, the
   host, or the enrollment. (The platform adds a Flags structure, type `0x01`,
   value `0x02`, "LE General Discoverable"; measured on an Android 16 test
   phone with a second phone's scanner.) A new server socket (and so a new PSM) replaces the
   advertisement;
3. treats each accepted connection as an inbound connection exactly as in §5.4
   and §9.2 (the same limits, the same first-message deadline), and closes a
   connection that has delivered no frame for 45 s.

*When it listens.* The §9.2 rules with the Wi-Fi condition replaced by the
Bluetooth condition: the user has switched Bluetooth on in the app, the runtime
permissions for advertising and connecting are granted, and the phone's
Bluetooth is on. An enrollment (`ACCEPTED` or `ACTIVE`) listens on every
transport that is switched on. A scanned invitation listens on the transport
the user chose for pairing only (Bluetooth, or Wi-Fi under §9.2), under the same
130 s rule, and pairing over Bluetooth records no Wi-Fi network (§5.4's default
approval of the pairing network applies to Wi-Fi pairing only).

**Helper.** It dials only while `WANT = 1` (§9.1) and:

1. scans through BlueZ (LE only, duplicates reported, **no UUID filter**: see
   below) and reads each device's `ServiceData` entry for the service UUID
   (BlueZ keys it by the UUID, so the value is the data after it). It accepts a device only if that value is
   exactly 2 bytes and its `u16` big-endian reading, the PSM, is in
   `0x0080`–`0x00FF`; every other device is ignored and never contacted;
2. opens an LE L2CAP socket to that device's address and PSM at the lowest
   security level, with the connect timeout and the caps of §2, reports
   `OPENED` with kind 2, and relays frames as for TCP;
3. never pairs or bonds, never calls a BlueZ method on a device that did not
   pass step 1, changes no adapter setting other than discovery, stops discovery
   when `WANT` becomes 0 or a connection is established, and writes no
   Bluetooth address, device name, or service data to logs (§11);
4. keeps no address across attempts (an LE address may be private and rotate):
   its backoff is keyed by the BlueZ device object only for the current scan.

*No UUID filter (revision 39).* The helper never sets `UUIDs` in
`SetDiscoveryFilter`. BlueZ 5.87, the newest published release, crashes
(`bluetoothd` SIGSEGV) in `is_filter_match()` (`src/adapter.c`) when any client
sets a UUID filter and a nearby device advertises a service UUID: the call
`queue_find(eir_data->services, m->data, g_strcmp)` has its function and match
data swapped. It was measured on virtual controllers (reproducible, six crashes
in one session) and found in the source; on a real host it would also drop the
host's paired devices. Selecting by `ServiceData` (point 1) needs no filter. The
choice is also safe on releases without the bug, so it is not conditional on a
version.

*Seen now (revision 39).* BlueZ keeps the objects of devices it has received
for some minutes after the last advertisement, and it clears a device's `RSSI`
property when discovery stops and sets it again when the device is next
received (measured with BlueZ 5.87 on virtual controllers, 2026-10-03). A
device counts as seen in a discovery window only if its `RSSI` property is
present after that window's discovery started: in an `InterfacesAdded` or
`PropertiesChanged` that arrived after `StartDiscovery` returned, or in the
snapshot of managed objects taken after it. A cached object without `RSSI` is
never contacted. BlueZ's `PropertiesChanged` carries `RSSI` and `ServiceData` but never
`Address`, so a device first heard in a signal (its object was created before its
service data was cached, or its private address rotated) has no address to dial: the
helper reads that one device's properties once per window (`GetAll`), a call on a
device that already passed point 1, and never one on a device that did not. The helper uses the first adapter BlueZ lists with
`Powered = true`, never changes `Powered`, and with none it does not use
Bluetooth (it logs that once).

*Windows.* A window starts with `StartDiscovery` (filter: LE only, duplicates
reported) and ends with `StopDiscovery` after 10 s, when `WANT` becomes 0,
or when a connection is established. The next window starts at least 20 s after
the end of the previous one. The table of devices belongs to one window and is
forgotten when it ends (point 4); the 32-device bound and the 10-minute
forgetting of §2 apply inside it. Dials are started while a window is open,
from devices seen in it.

*Dialling.* One dial at a time, at most 10 dial attempts in any 60 s (a sliding
window), a connect not completed after 5 s is abandoned, and a device whose dial
fails, or whose connection closes before `READY`, waits 1 s before its next dial
in the same window, doubling up to 60 s (§2). The socket is a non-blocking
`SOCK_STREAM` LE L2CAP socket with `BT_SECURITY_LOW`, connecting to the address
BlueZ reports for the device, with the address type BlueZ reports (`public` or
`random`).

*Bluetooth first (revision 44).* When `WANT` becomes 1, the helper decides at
its next evaluation whether Bluetooth goes first: if it was started with
Bluetooth and the 20 s pause since the last window has passed, it starts a
window then, before any TCP dial is started in that evaluation (the *first
window*). If the pause has not passed, Bluetooth does not go first this time,
and its windows follow the rule below. While Bluetooth goes first, no LAN or
tailnet dial is started as long as all of these hold:

1. `WANT` is still 1;
2. less than 15 s (the 10 s window plus the 5 s connect timeout) have passed
   since the first window started;
3. the back end has not reported Bluetooth unavailable since the first window
   started (no BlueZ, no powered adapter, or `StartDiscovery` refused). A back
   end that cannot reach BlueZ at all reports it at every window start, so
   each `WANT` tries Bluetooth first again and TCP waits only until the report
   arrives;
4. the first window is open, or a Bluetooth dial is in progress, or a
   Bluetooth connection is open that is not yet ready.

When any of them stops holding, Bluetooth's first chance is over until `WANT`
next becomes 1, and TCP dials as §9.2 and §9.4 say. If a window is still open
when `WANT` becomes 1 again (it went to 0 and back while the window lasted),
that window is the first window, and the 15 s count from its own start. A TCP dial already in
progress when the first chance starts is let finish. When the daemon sends
`READY` for a Bluetooth connection, the helper closes every TCP connection that
is not yet ready and reports each as `CLOSED` with reason 1; a TCP dial still
in progress is let finish and its connection is then closed without `OPENED`.
Neither adds backoff, and the endpoint's failure count is reset. A ready TCP
connection (another enrollment's session) is kept.

*Later windows (revision 39).* Every window but the first one of revision 44
waits for TCP. "TCP has found no endpoint for 3 s" is read as:
at least 3 s have passed since `WANT` became 1 and, at the moment a window would
start, the helper has no TCP connection open and no TCP dial in progress. A
remembered but unreachable endpoint (a stale DNS-SD record lasts up to 10 min)
therefore does not hold Bluetooth back, while a TCP attempt that is under way
does, until it ends. Once a window has started, a TCP endpoint or connection
appearing does not stop it. When the daemon sends `READY` for a TCP connection,
the helper closes its Bluetooth connections that are not yet ready and reports
each as `CLOSED` with reason 1. A ready Bluetooth connection is kept (revision
44; revision 39 closed it too): while `WANT` is 1 again it is stale, which the
45 s idle close and §5.3 end, or another enrollment's session.

*Writes (revision 39).* An LE L2CAP channel takes one `write` as one SDU, and the
kernel refuses one larger than the channel's outgoing MTU (`EMSGSIZE`; measured:
MTU 672 between BlueZ and BlueZ). The helper therefore writes at most the
socket's `BT_SNDMTU` at a time (23, the LE minimum, if it cannot be read) and
keeps the rest queued; §5.1 framing does not depend on how writes are split.

*BlueZ on the link (revision 39).* The helper does not pair, but `bluetoothd`
attaches its own ATT/GATT client and server to every LE connection of the host
adapter, ours included, and starts GATT discovery on it. If the other end's GATT
answers "Insufficient Encryption" or "Insufficient Authentication", BlueZ
requests security, and a peer that agrees ends in a bond, which §9.3 rules out,
while a peer that refuses ends in "Authentication Failure" and a closed link.
The Android phone has no GATT service beyond its stack's defaults and answered
without security in the phone-side measurements, but those clients were not
BlueZ: whether an Android phone ever triggers this was a host test (A7): on the
test Android 16 phone and Linux host controller, BlueZ read the phone's name
over GATT, the phone asked for no security, and no pairing or bond resulted.

*Switch (revision 39).* The helper uses Bluetooth only when it is started with
it (`pocket-pam-transport --bluetooth`); without it the helper does nothing
new. Enable it via the Bluetooth systemd drop-in (`packaging/README.md`, ADR
0014 point 9).

**Both carriers.** TCP (the LAN, and the tailnet of §9.4) and Bluetooth are ways to obtain a session while
`WANT = 1`. Bluetooth gets the first chance when `WANT` becomes 1 (revision 44);
after it, the helper starts Bluetooth discovery only after TCP has found no
endpoint for 3 s since `WANT` became 1. A session becoming ready on either
carrier closes the other carrier's connections that are not yet ready; ready
ones are kept (§5.3: for one enrollment, a newer ready session replaces the
older).

**Not authorization.** A Bluetooth address, a signal strength, a connection, or
the presence of the advertisement grants nothing (§13).

### 9.4 Finding and dialling the phone (Tailscale tailnet)

ADR 0017. TCP over a Tailscale tailnet, which carries IP between the host and
the phone over WireGuard, directly or through a relay. The §5.1 frames and the
§5.2 handshakes are unchanged and are the only security; a tailnet address, a
Tailscale identity, or the tailnet's ACLs grant nothing. The helper reports a
tailnet connection as `OPENED` kind 1 (TCP), and §9.2's dialling rules apply
except where this section says otherwise.

**Tailnet address.** An IPv4 address inside `100.64.0.0/10` other than
`100.100.100.100` (Tailscale's own service address). IPv6 tailnet addresses
are not used in version 2. `tests/vectors/tailnet_v2.json` fixes the rule.

**Roles.** The phone listens and the helper connects out; the phone is the
Noise initiator. Sessions only (`mode = 1`): pairing uses Bluetooth or Wi-Fi.

**Phone.** It listens on TCP port 47861, bound to its own tailnet address
only, while all of these hold: the user has switched "Receive requests over
Tailscale" on (off by default; "Remove pairing" turns it off again); it holds
an enrollment, `ACCEPTED` or `ACTIVE`; and Android reports a VPN network
(transport VPN) whose link properties have an IPv4 address that is a tailnet
address. It advertises nothing. It closes, before reading or writing
anything, an accepted connection whose peer is not a tailnet address or is
its own address, and otherwise treats it as an inbound connection under §5.4
(the same limits and first-message deadline). It shows its tailnet address in
Settings so that the user can enter it on the computer.

**Peer file.** `/etc/pocket-pam/tailnet_peers`, written by root
(`pocket-pam-ctl tailnet add|remove|list`; ctl writes it to a temporary file in
the same directory, `fsync`s it, renames it into place, and `fsync`s the
directory). UTF-8 text; one address per line in dotted-quad form without
leading zeros; blank lines and lines whose first non-blank character is `#`
are ignored; leading and trailing blanks are ignored; at most 4 addresses, no
duplicates, at most 4096 bytes. The helper reads it when it connects to the
daemon and every 30 s after. It refuses the whole file, and uses no tailnet
peer until a later read succeeds, when the file is not a regular file, is not
owned by root, is writable by group or others, is too large, or has any line
that is not a tailnet address; it logs the reason once per change, never an
address. No file means no tailnet peers.

**Helper: candidates.** Each address in the file is one endpoint with port
47861 and no interface (the kernel chooses it at dial time). It is
remembered, and so never forgotten as stale, while it is in the file; an
address removed from the file is forgotten at the next read (its open
connection, if any, is not closed by the helper).

**Helper: dialling.** As §9.2 (last good first, the shared 4-dial,
30-per-minute, and backoff bounds, only while `WANT = 1`), except the check
immediately before each dial: the address is still a tailnet address and not
one of the host's own; the kernel's route for it (an `RTM_GETROUTE` lookup
with TCP and port 47861 and no output interface, so policy routing counts) is
a unicast route with no gateway; and its output interface holds at least one
IPv4 address that is a tailnet address. The socket is then bound to that
interface (`SO_BINDTODEVICE`) before it connects. A failed check is a failed
dial (backoff), not a forgotten endpoint, because the file still lists it.

**Order: Bluetooth, then Wi-Fi, then the tailnet (revision 44; revision 43
had Wi-Fi, then the tailnet, then Bluetooth).**

0. Bluetooth gets the first chance (§9.3, "Bluetooth first"): while it lasts,
   neither LAN endpoints nor tailnet peers are dialled. "The LAN may dial"
   below means from when `WANT` last became 1, or from the end of that first
   chance if it ended later.
1. LAN (DNS-SD) endpoints are dialled as §9.2 says, as soon as the LAN may
   dial.
2. A tailnet peer is dialled only when at least 3 s have passed since the LAN
   may dial and, at that moment, no LAN endpoint has a dial in progress
   or a connection open that is not yet ready, counting dials started in the
   same evaluation. A ready LAN connection does not hold the tailnet back:
   while it is fresh the daemon wants no session, and once `WANT` is 1 again
   it is stale (for example, the phone left the Wi-Fi without closing it) or
   belongs to another enrollment. A remembered LAN endpoint in backoff (a
   stale DNS-SD record) does not hold the tailnet back either.
3. In each evaluation the helper first decides whether to start a Bluetooth
   window (so the first window starts before any TCP dial), then starts LAN
   and tailnet dials; a tailnet dial in progress or connection open counts as
   TCP for the later windows of §9.3 ("Bluetooth waits for TCP").
4. When the daemon sends `READY` for a LAN connection, the helper closes every
   tailnet connection that is not yet ready and reports each as `CLOSED` with
   reason 1; a tailnet dial still in progress is let finish and its
   connection is then closed without `OPENED`. Neither adds backoff, and the
   peer's failure count is reset. A ready tailnet connection (another
   enrollment's session) is kept. A `READY` for a tailnet connection closes
   Bluetooth connections not yet ready, as for any TCP one (§9.3).

So a tailnet session never replaces a LAN session that became ready while
it was being made, and the helper closes no ready Bluetooth connection when a
TCP one becomes ready. A session that is already ready is not switched when a
preferred carrier appears later (the helper dials only while `WANT = 1`);
the order applies whenever a session is being made. A ready LAN session that
has gone stale can be replaced by a tailnet one (§5.3).

**Not authorization.** A tailnet address, reachability, or a direct or relayed
path grants nothing (§13).

## 10. Wire error codes

| Code | Name | Use |
|---|---|---|
| 1 | `BAD_MESSAGE` | strict parse or state violation |
| 2 | `BAD_VERSION` | unsupported `wire_version` |
| 3 | `NOT_ENROLLED` | phone has no enrollment for this host |
| 4 | `INTERNAL` | local failure |

Errors are never decisions. The sender closes the session, so a `DISPATCHED`
request ends as session lost (`FAILED_AFTER_DISPATCH`, reason 2); a `CANDIDATE`
request is unaffected. `detail` is
never copied into IPC `msg` and is escaped in logs.

## 11. Logging and audit

- **Audit record per IPC attempt:** time, account, service, final status and
  reason, enrollment ID, transport kind (TCP or BLE; a tailnet connection is
  TCP), and whether dispatch happened.
- The helper logs the number of tailnet peers it loaded and why a peer file
  was refused, never the addresses.
- **Never logged:** `request_id`, `nonce`, `approval_input`, signatures, PSKs,
  private keys, the invitation ID or secret, the QR string, channel bindings,
  and phone-supplied text unless escaped.

## 12. Deployment, upgrade, and recovery

- The daemon creates `auth.sock` itself only when ready to serve; systemd socket
  activation is not used for it. The unit uses the systemd watchdog, fed only by
  the §4.1 supervisor, with the §2 timing and start limit, core dumps disabled,
  and restart on failure (A9).
- **Install order:** daemon running (it greets), then the shim, then the PAM
  line. **Uninstall:** PAM line first, then the shim, then the daemon.
- **Upgrade:** a v3 shim facing a daemon that does not greet (old version,
  stopped, or hung before accepting) falls back to the password under §3.6
  rule 1. A daemon that greets and then hangs makes each attempt fail after `T`
  until the watchdog restarts it; this residual is listed in §13.
- **Recovery without sudo**, rehearsed first on **Arch Linux** in a disposable
  VM, including a locked root account (ADR 0009): a root shell via `su -` where
  root has a password; with a locked root account, current systemd normally
  refuses `systemd.unit=rescue.target` (unless `SYSTEMD_SULOGIN_FORCE=1` is set
  for `rescue.service`), so recover with `init=/bin/bash` followed by
  `mount -o remount,rw /`, a filesystem snapshot rollback, or live media, then
  remove the PAM line (`tests/pam_vm_t14/README.md`).
- `/var/lib/pocket-pam/` holds the host private key and PSKs. Exclude it from
  system backups; a restored or cloned copy can impersonate the host to the
  phone, and requires revoking and enrolling again.

## 13. Security properties and accepted risks

Intended properties (to be checked by review):

1. `PAM_SUCCESS` requires a fresh approval signed by the enrolled approval key
   over this host, enrollment, session, request, account, and service,
   committed by the same live PAM attempt, once.
2. After dispatch, no network event, daemon crash, or malformed frame gives
   password fallback in the same attempt; only an authenticated phone choice
   does (ADR 0007).
3. Only an enrolled phone holding its static key and PSK can establish a
   session; the helper and the network see only Noise ciphertext.
4. An abandoned PAM attempt (Ctrl-C, timeout) never consumes an approval that
   arrives later. For Ctrl-C this rests on §3.6 rule 8, because sudo blocks
   SIGINT during PAM (A8).
5. Only the enrolled account's own `sudo` invocations reach its phone; other
   requesters and root always use the password (ADR 0009).
6. A daemon that is absent, outdated, or not greeting never blocks the password.

Accepted risks:

| Risk | Record |
|---|---|
| Code running as the user can start real `sudo` prompts; no number matching | ADR 0006 |
| The approval key accepts any strong biometric on the phone in the last 300 s, including the lock screen | ADR 0006 (measured) |
| An attacker who blocks the link after dispatch gets the user a password prompt on retry | ADR 0007 |
| `COMMIT` then shim death consumes an approval without success | ADR 0005, I4 |
| A Ctrl-C landing between the shim's last pending-signal check and its `COMMIT` write consumes the approval; sudo then ends from the pending signal without running the command | §3.6 rule 8, I4 |
| A compromised or stolen, unlocked phone can deny every request and, while connected, block the password for `W` after each Deny; escape: disconnect the phone or the host's Wi-Fi/Bluetooth, or revoke from a root shell | ADR 0009 |
| A phone with the pause after a Deny turned off (decision 5) lets each new `sudo` ask the phone again at once, within the rate limit, instead of refusing it for `W`; it grants nothing | ADR 0013 |
| A phone with the pause after "Use password" turned off (decision 6) lets each new `sudo`, and sudo's own retry after a mistyped password, ask the phone again within the rate limit instead of going to the password for `W`; it grants nothing | ADR 0015 |
| Stolen transport key and PSK alone (software keys if A2 fails) allow deny, use-password, and reading request metadata, but no approval | ADR 0008, A2 |
| Code running **inside the PocketPAM app** can call the approval key whenever the Keystore allows it (within 300 s of any strong biometric on the phone) and approve without the user's tap | ADR 0006 |
| A daemon that greets and then stalls blocks sudo, password included, for up to about 23 s plus startup, and fails attempts already waiting; once the start limit is reached it stays stopped and every attempt uses the password | §4.1, §12 |
| A revocation that answered `FAILED(7)` before its first durable step can be undone by a restart; the user is told and must retry | §8 |
| A phone whose clock is more than 120 s from the host's cannot connect (§5.2): the daemon closes after message 1 without saying why. The phone app tells the user to set its time automatically when handshakes fail this way; the password prompt always remains | §5.2, ADR 0003 point 5 |
| Message-1 replay limits (§5.2): after a daemon restart or a backward wall-clock step, a message 1 captured up to about 4 minutes earlier can start one more non-ready session, which can take a non-ready slot and evict a waiting handshake but never becomes ready. An on-path attacker can deliver a captured or forwarded message 1 before the genuine one, or drop traffic outright. Anyone on the network can spend the global budget of 20 message-1 decryptions per second with garbage, delaying every handshake. None of these grants access; each leaves only the password prompt | §2, §5.2, ADR 0003 point 5 |
| When the 32-connection IPC admission limit is reached, new attempts are closed before `GREETING` and fall back to the password without checking any deny window, for every account; a local user can cause this with many real `sudo` attempts. The deny window applies only to admitted attempts. Likewise, under load an attempt whose lookup or actor ingress is full, or that overruns `E`, gets `NOT_DISPATCHED(5)` before the deny window is checked (§4.2); it still needs the password | §2, §4.2, ADR 0003 point 5 |
| Anyone within Bluetooth range (about 10 m) can see that a PocketPAM phone is present (an LE advertisement with the service UUID and a PSM, no name or account) and can open an L2CAP connection to it; the connection gets no further than a Noise handshake the phone starts with its own host key, and pairing still needs the invitation secret and the typed code. The always-open link and the advertising cost phone battery, and a busy controller can degrade the computer's other Bluetooth devices, which is why discovery runs only while `WANT = 1` and in windows. A nearby device that advertises the service and accepts a connection but never completes the handshake delays a new TCP session by up to 15 s at each `WANT` while Bluetooth goes first (revision 44); it grants nothing, and the password works throughout. BlueZ 5.87 itself crashes (`bluetoothd` SIGSEGV, which also drops the host's paired devices) when any client sets a discovery filter with UUIDs and a nearby device advertises a service UUID, so the helper sets none; and `bluetoothd`'s own GATT client probes every LE link, which could start pairing if a peer demands security (§9.3) | §9.3, ADR 0014 |
| Anyone on the same LAN can see that a PocketPAM phone is present (a `_pocketpam._tcp` DNS-SD service with a random name and no TXT data) and can connect to its listener; the connection gets no further than a Noise handshake the phone starts with its own host key | §9.2 (no host hint) |
| Over a tailnet (§9.4) the phone can approve a `sudo` from anywhere the tailnet reaches, while the user is away from the computer; the prompt and the in-app session are unchanged, so the habitual-Approve risk of ADR 0006 grows with the reach. Through a Tailscale relay, Tailscale sees the timing and sizes of WireGuard packets carrying Noise ciphertext. Every tailnet device that the tailnet's ACLs let reach the phone can connect to port 47861 and get no further than a failing Noise handshake. If Tailscale is down, LAN, Bluetooth, and the password remain. The helper's interface check (an address in `100.64.0.0/10`, no gateway) does not identify Tailscale itself: with Tailscale down, a carrier link holding such an address can carry a dial to a listed address, which gets no further than a Noise handshake | ADR 0017 |
| A forged DNS-SD answer can make the helper dial an on-link address and port; dials are limited to validated on-link endpoints, 4 at a time and 30 a minute, with backoff, and each connection is only relayed | §9.2 |
| The helper (unprivileged, untrusted) learns which endpoint carries a ready session (`READY`) and whether the daemon currently wants a session (`WANT`), besides connection timing and sizes; it never sees keys, plaintext, accounts, or requests. A compromised helper can also drop or delay traffic, which leaves only the password | §9.1 |
| A QR code captured from the screen, scrollback, or a screen share lets an attacker try to enroll within 120 s; the typed code defeats it unless the user copies the attacker's code | §7 |
| One approval also starts sudo's credential cache (`timestamp_timeout`, default 5 min, per terminal) | sudoers(5) |
| No key attestation: the host cannot verify the phone's key policy | `docs/architecture.md` ("PAM semantics and limits") |
| Aggressive OEM background limits need a manual battery exemption; a frozen app with a stale session is dispatched to only while the session is fresh (`F`), then fails after `D` and the retry uses the password | measured on test phone |
| Host root, kernel, or daemon compromise defeats everything | `docs/architecture.md` ("PAM semantics and limits") |

## 14. Assumptions and what was measured

Measured on one Arch Linux host (sudo 1.9.17p2, Linux-PAM 1.7.2, systemd 261,
BlueZ 5.87) and one Android 16 phone.

| ID | Assumption | Result |
|---|---|---|
| A1 | `sudo` retries `pam_authenticate` after `PAM_AUTH_ERR` up to `passwd_tries`, printing "Sorry, try again." | holds; `passwd_tries` may be above sudo's default of 3 (10 on some configurations) |
| A2 | Android Keystore performs X25519 key agreement usable by the Noise library | holds in the TEE, not in StrongBox (which refuses X25519) |
| A3 | `java-noise` works on Android with the platform X25519 provider | holds with a four-cast source patch (`android/java_noise_android.patch`) and a key-agreement adapter; both `noise_v2.json` handshakes are byte-exact |
| A4 | `NOTICE` text is visible under sudo's default `PAM_SILENT` when the shim ignores it | holds |
| A5 | The helper can find the phone on the LAN without a host firewall change | DNS-SD plus the last good address (§9.2); needs inbound mDNS (UDP 5353) allowed on the host |
| A6 | Linux-PAM behaves as §3.7 says for every shim code, a missing or unloadable module, and `pam_sm_setcred` | holds on Linux-PAM 1.7.2; other distributions not measured |
| A7 | BLE: an LE L2CAP CoC between BlueZ and the phone works without bonding | holds: insecure LE L2CAP CoC, no pairing or bond created, real `sudo` approved and denied over Bluetooth. Not measured: long idle, real range loss, screen off, Doze, suspend, throughput |
| A8 | Ctrl-C during the wait ends the attempt promptly | sudo blocks SIGINT during PAM; §3.6 rule 8 (`sigpending()`) ends the wait within 0.1 s |
| A9 | systemd watchdog, `TimeoutAbortSec`, and start limits behave as §4.1 and §12 assume; directory `fsync` makes rename and unlink durable | systemd part holds; `fsync` durability not measured |
| A10 | Android Keystore ECDSA signatures are not low-S normalized | holds (about half are high-S); the phone normalizes either way |
| A11 | Tailnet (§9.4): Android delivers inbound TCP on the Tailscale VPN address; the Wi-Fi watcher and DNS-SD still work with Tailscale on; requests arrive with the screen off, in Doze, over mobile data | not yet measured on a phone |

## 15. Test plan and vectors

Vectors, generated and checked by `tools/reference/generate_vectors_v2.py`
(`--write` / `--check`) from `tools/reference/protocol_v2_reference.py`:
`tests/vectors/ipc_v3.json` (valid and invalid frames, two-fault precedence
frames, `BEGIN` encoding, display sanitizing, and shim sequences for T1-T2,
some delivered one byte at a time), `approval_v2.json` (host ID,
`approval_input`, `pop_input`, SAS, `DECISION` padding, `approval_pub` checks,
signatures rebuilt by `--check` from verified real-signature fixtures, phone DER
normalization, QR), `wire_v2.json` (CBOR rejections, text rules, valid and
invalid messages), `admin_v2.json` (§7.2 admin frames and check classes),
`transport_v2.json` (§9.1 helper-socket frames and check classes; revision 29),
`ble_v2.json` (§9.3 Bluetooth LE advertisement and PSM encoding; revision 38),
and `tailnet_v2.json` (§9.4 tailnet address rule and peer-file parsing;
revision 42). Noise handshake vectors in `tests/vectors/noise_v2.json` (§5,
T9) are generated and checked by `tools/reference/generate_noise_vectors_v2.py`
(`--write` / `--check`) from `tools/reference/noise_v2_reference.py`. Unsigned
integers from 2^53 up are decimal strings in the JSON; implementations use
unsigned 64-bit values. `pam/tests/ipc_v3_vectors.h` is the C form of
`ipc_v3.json`. Every implementation (C, Rust, Kotlin, Python reference)
consumes them. **Error classes and check order.** A vector's error class names
the first failing check, in this order (normative for vector comparison):

- **IPC frames:** §3.3.
- **CBOR (§6.1):** items in encoding order. For each head: major type 7
  `float_or_simple`, major type 6 `tag`, additional information 31
  `indefinite_length`, 28-30 `reserved_additional_info`, a short argument
  `truncated`, then `non_shortest`. Strings: `truncated`, `invalid_utf8`,
  `bad_text`. Containers: `too_deep` before their contents. Map entries: key not
  an unsigned integer `bad_key_type`, then `duplicate_key`, then
  `unsorted_keys`, then the value. After the item: `trailing_bytes`.
- **Wire messages (§6.2):** more than 16384 bytes `too_large`; CBOR; not a map
  or no key 0 `not_a_map`; `unknown_type`; any key not in the schema
  `unknown_key`; then each schema key in ascending order, `missing_key` or its
  `bad_value`; for `DECISION`, the sig and reason presence rules and a non-zero
  pad (`bad_value`), then `decision_length`; finally more than 2048 bytes for a
  type other than `ENROLL_OFFER` `too_large`.
- **QR (§7.3):** `bad_prefix`; `bad_base64` (alphabet, length, unused bits);
  `bad_cbor:<CBOR class>` at depth 1; `bad_fields` (key set, then each field).
- **`approval_pub` (§6.3):** `bad_length`, `bad_prefix`, `bad_point_format`,
  `coordinate_out_of_range`, `not_on_curve`.
- **Phone DER (§6.3):** outer tag 0x30, short-form length, and total length;
  then for r and s: tag 0x02 and a length of at least 1 inside the SEQUENCE,
  over 33 bytes `REJECT_OVERLONG_COMPONENT`, negative or redundant leading zero
  `REJECT_INVALID_DER`, magnitude over 32 bytes `REJECT_OVERLONG_COMPONENT`;
  nothing after s; `REJECT_OUT_OF_RANGE`; any other structural fault
  `REJECT_INVALID_DER`.

The test suites run with `make -C pam test`, `cargo test --workspace`,
`python3 -m unittest discover -s tests`,
`python3 tools/reference/generate_vectors_v2.py --check`,
`python3 tools/reference/generate_noise_vectors_v2.py --check`, and
`(cd android && ./gradlew :core:test)`. (T14 runs in a disposable VM via
`tests/pam_vm_t14/run_t14.sh`.)

| ID | Test |
|---|---|
| T1 | Shim: each §3.6 rule 1 case returns `PAM_AUTHINFO_UNAVAIL` (including no greeting, v1 daemon, socket-activated listener without a daemon); each rule 2 case returns `PAM_AUTH_ERR`. Beyond the `ipc_v3.json` sequences, this needs fault-injection hooks for: connect and peer-credential failures, CSPRNG failure, a zero-byte versus a partial `BEGIN` write, a failed `COMMIT` write, `PREPARED` arriving at `T` (no `COMMIT`), and elapsed-time bounds for `G` and `T`; a pending interrupt (rule 8) before connecting, during the `GREETING` wait, after `BEGIN`, after `NOTICE`, and with `PREPARED` (each `PAM_AUTH_ERR`, nothing more written, no `COMMIT`), not after `COMMIT`, and through the real `sigpending()` without consuming the signal |
| T2 | Shim: fallback status after `NOTICE` or `PREPARED`, `APPROVED` without `COMMIT`, `INTERNAL_ERROR` before `NOTICE`, trailing bytes, second `RESULT` → `PAM_AUTH_ERR`; a malformed or wrong-`ipc_id` `PREPARED` sends no `COMMIT`; frames split across reads; through the real PAM conversation, `NOTICE` shown with and without `PAM_SILENT` and `RESULT` text honouring it |
| T3 | Daemon: deterministic event order for `COMMIT` vs EOF in `CANDIDATE`; approval consumed if and only if `COMMIT` is processed first; EOF defined in-stream |
| T4 | Daemon: randomized interleavings (two concurrent `BEGIN`s per account included) never emit fallback after dispatch and never dispatch twice |
| T5 | Daemon: duplicate, late, and premature `COMMIT`; revocation in `DISPATCHED` and `CANDIDATE` |
| T6 | Windows: no answer or use-password → retry gets `NOT_DISPATCHED(4)`; deny → retry gets `DENIED(2)` while connected and `NOT_DISPATCHED(1)` when disconnected; both expire after `W`; deny as decision 5 → `DENIED(1)` and the retry is dispatched (no window); use-password as decision 6 → `USER_CHOSE_PASSWORD` and the retry is dispatched (no window) |
| T7 | Busy, rate limit, `E` overrun (slow NSS lookup) including a lookup that completes after `E` (never dispatched), lookup-pool exhaustion (password, no restart), actor-ingress exhaustion, IPC admission limit (falls back before `GREETING`) with a deny window active on another account, phone message flood with health events still answered (no false restart), blocked transport writer (send queue overflow drops the session) |
| T8 | Requester: `ruser` empty, different, or root → `NO_ENROLLMENT`; enrollment of UID 0 refused |
| T9 | Noise interop on the target phone: positive, wrong PSK, wrong host key, tampered messages, replayed message 1, readiness, non-ready session cannot replace a ready one |
| T10 | Decision validation: wrong session, tombstoned vs unknown request, after `D`, bad or high-S signature, wrong keys for the kind, wrong `DECISION` length |
| T11 | CBOR and text rules: every §6.1 rejection; control and bidi characters in `device_label` and `detail` |
| T12 | Enrollment: every §7.4 transition; expired or reused invitation; wrong PSK; wrong typed code; missing `ENROLL_DONE`; `ENROLL_DONE` with another ID; lost `ENROLL_ACTIVE` (phone activates when a `mode = 1` message 2 decrypts); daemon restart with a pending record; admin EOF before `PENDING`, during `PENDING`, and after `ACTIVE`; concurrent `ENROLL_START`, `REVOKE` during a transaction; revocation disables handshakes before deletion; `PING`/`PONG` in every transaction state (no effect); duplicate and out-of-state enrollment messages; competing ready session (`FAILED(10)`); storage failure at each step, including pending-record write, activation, End delete, and each revocation step, with retried `REVOKE` resuming; crash points around rename and directory `fsync`, judged by persistence boundary (after step 1's directory `fsync` a revoked record never loads as active; before it, loading the old active record is the documented outcome; `DONE(2)` is never sent before the boundary); activation rename followed by a directory `fsync` failure (`ENROLL_ACTIVE` still sent, `DONE(7)`, enrollment works; after a host crash the record is either pending or active, with the phone in `ACCEPTED` or `ACTIVE` depending on whether it confirmed activation first, including lost `ENROLL_ACTIVE` followed by a successful `mode = 1` handshake, which leaves the phone `ACTIVE`); events queued behind a commit or end (discarded); admin errors versus phone errors (`FAILED(8)` versus `FAILED(5)`); phone app restart and reboot while `ACCEPTED`; admin frame bounds, unknown and wrong-direction types, wrong sequences |
| T13 | Phone: stale-key detection, `CLOSE` handling, no approval outside the app session, inbound connections do not drop a ready session, one enrollment only |
| T14 | PAM VM (Arch first): approve, deny, no answer then password, use password, daemon absent, one actor stalled while another stays healthy (new daemon within about 23 s), a healthy request waiting the full 30 s (no restart), repeated stalls reaching the start limit (sixth start refused, password works), no core file after an abort, missing module, install/uninstall order, recovery rehearsal with a locked root account, suspend during a request, A1, A4, A6, A8 |
| T15 | Transport helper (§9): every frame and check class of `tests/vectors/transport_v2.json` in the daemon's and the helper's decoders; daemon side: `OPENED` numbering (next number only), the 16-connection limit (fatal beyond), `DATA`/`CLOSED` for forgotten or never-opened `conn` (fatal), the `DATA` cap by connection state with the body discarded, closing state and the 5 s `CLOSED` deadline, the 1 MiB output buffer and 5 s write-progress bound, `READY` once, `WANT` after connect and on every change, message-1 and readiness timing anchored at `OPENED` and at queuing message 2, all sessions lost when the helper connection ends; helper side: races on forgotten `conn` ignored, never-opened fatal, peer framing caps (`CLOSED(4)`), buffers, teardown and fresh start on reconnect; endpoint validation (own, loopback, multicast, off-link, IPv6 scope), the route re-check before each dial, no duplicate dials, the resolution, dial, rate, and endpoint caps, and backoff; on the phone, the listening states (enrolled, or after a scan until the `mode = 2` session ends, cancel, 130 s, or app restart), an approved network, a random instance name, and no TXT data |
| T16 | Bluetooth LE (§9.3): the service-data encoding and parsing of `tests/vectors/ble_v2.json` in every implementation that claims it (phone now, helper later); phone: listening conditions per transport and per pairing choice, the 45 s idle close, writes no larger than the packet size, §5.1 frames split and joined across reads and writes, pairing over Bluetooth recording no Wi-Fi network; helper: the same vectors parsed, the dialling rules, the windows, the revision 44 first window (started at once, TCP dials held while it or an attempt from it lasts and for at most 15 s, released by `WANT = 0` or an unavailable back end, skipped inside the 20 s pause) and the TCP-first rule of later windows, a Bluetooth `READY` closing TCP connections not yet ready and dropping TCP dials in progress without backoff, a TCP `READY` keeping ready Bluetooth connections, with a fake BlueZ, and, in the disposable VM with virtual controllers (no radio), discovery and an LE L2CAP connection through the real BlueZ with the real daemon and `sudo`; host controller (with approval): A7 |
| T17 | Tailnet (§9.4): the address rule of `tests/vectors/tailnet_v2.json` in the helper and the phone; helper: the peer file (format, size, count, duplicates, owner and mode, a refused file meaning no peers), removal forgetting the endpoint, the route rule (unicast, no gateway, an output interface holding a tailnet address) on parsed netlink replies, a failed route check backing off rather than forgetting, tailnet dials counting as TCP for §9.3; the revision 43 order with revision 44's start (the 3 s wait after the LAN may dial, LAN dials and LAN connections not yet ready holding the tailnet back while ready ones and LAN backoff do not, a LAN `READY` closing tailnet connections not yet ready and dropping tailnet dials in progress without backoff, ready tailnet connections kept); ctl: `tailnet add/remove/list` writing the file atomically with the rule enforced; phone: the listening gate (switch, enrollment, a VPN network with a tailnet address; never for pairing), the accept filter, which connections end on a Wi-Fi change and on a tailnet change, the Wi-Fi network identified with a VPN up; on a real phone: A11 |

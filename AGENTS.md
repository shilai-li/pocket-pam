# Working on PocketPAM

This file applies to the repository and its subdirectories. Read
[README.md](README.md) and, before changing the design,
[docs/architecture.md](docs/architecture.md) (including its table of design
decisions) and [docs/protocol_v2.md](docs/protocol_v2.md).

## Current state

Version 1 is implemented against `docs/protocol_v2.md` (revision 44): the C
module `pam_pocketpam_v3.so`, the Rust root daemon and `pocket-pam-ctl`, the
unprivileged transport helper (same-LAN Wi-Fi, Bluetooth LE, Tailscale
tailnet), and the native Kotlin app `dev.pocketpam.app` with its `:core`
library. It is a pilot, not a product: it has been measured on one phone and
one computer, and there has been no independent security review.

Some code comments cite earlier documents (protocol v1, review records,
`coordination/`) that are not part of this repository. Treat those citations
as provenance only.

## Product goal for version one

Use an Android phone to approve a Linux `sudo` request over Bluetooth LE, a
same-LAN Wi-Fi connection, or an optional Tailscale tailnet, so the
authenticated user gets `sudo` without typing a password, with the existing
password prompt retained as recovery. A fingerprint unlocks a short app
session; each request still needs its own Approve tap (ADR 0006 in
[docs/architecture.md](docs/architecture.md)).

Out of scope for version one: desktop unlock, polkit, watches, iOS, SSH login,
disk decryption, proximity or automatic approval, and any claim of
command-level authorization.

## Hard rules

- **Never change a real machine's authentication state while developing.** PAM
  work happens in a disposable VM.
- **Do not trust the login user in the trust path.** No login-user-owned daemon,
  socket, or key store may decide a privileged authentication.
- **The daemon verifies; the PAM shim decides nothing.** The shim is a bounded
  IPC client. It must never parse CBOR, hold a radio, or infer success from a
  substring.
- **Never log or commit** private keys, enrollment invitations, bootstrap
  secrets, request payloads, command arguments, or biometric data.
  The one exception: published test-vector keys (RFC 7748 §6.1) and keys
  derived from fixed public labels may be committed, only under
  `tests/vectors/` and `tools/reference/`, clearly marked test-only, and never
  used outside tests.
- **A response authorizes exactly one request.** Consume it once, bind it to the
  request ID, nonce, host, account, service, and deadline.
- **Proximity is not authorization.** A bond, RSSI, or connection state must
  never be treated as approval.
- **Do not claim command-level authorization.** The phone approves an
  authentication request, not the effects of the command that follows.

## Interfaces

`docs/protocol_v2.md` is the contract. Changing the protocol means changing it
first, in that file. Do not invent a local
variant of a field order, status code, or encoding.

- Byte-level behaviour is defined by `tests/vectors/*.json`. Every
  implementation consumes those vectors; a divergence is a failing test.
- New wire fields require a version bump, not a silent addition.
- Keep keys, status codes, and error codes semantically identical across C,
  Rust, Kotlin, and Python.

## Naming and documentation

- `snake_case` for files and directories, `kebab-case` for the repository name.
  Conventional names (`README.md`, `AGENTS.md`, `LICENSE`) are exceptions.
- Documentation and comments in clear English. State units, and separate
  measured facts from assumptions.
- Documentation-only changes do not need tests; security-relevant behaviour
  does, and it starts with a failing vector or test.

## Verification

- Prefer tests that fail for the right reason before the implementation exists.
- Report what you ran, not what you intended. A passing mock is not hardware
  evidence, and an unbuilt module is not an implemented module.
- Protocol changes must be accompanied by vectors, and by a round trip in every
  implementation that claims to support the change.
- PAM integration is verified in a disposable VM with the project-local service
  directory used by the test runner (`tests/pam_vm_t14/`). It covers password
  fallback, explicit denial, unavailable daemon, a missing module file, safe
  uninstall ordering, and cleanup after a catchable interruption. Never point
  the development harness at a real machine's `/etc/pam.d`.
- Never describe the project as finished, secure, or audited while a hardware
  or review gate is open (independent security review, hardware tests listed in
  `docs/protocol_v2.md` §14).

# PocketPAM architecture

PocketPAM lets an Android phone approve a Linux `sudo` authentication. This
document describes the current design (version 1). The byte-level contract is
[protocol_v2.md](protocol_v2.md); where the two differ, the protocol governs.

## Components and trust boundaries

```text
sudo -> Linux-PAM -> pam_pocketpam_v3.so          (C, no crypto, no radio)
                          |
            /run/pocket-pam/auth.sock (IPC v3, root peers only)
                          |
                 pocket-pam-daemon                 (Rust, root)
         policy, enrollment store, request state machine,
         Noise IKpsk2 responder, signature verification
                          |
                 opaque frames over a socket
                          |
              pocket-pam-transport                 (Rust, unprivileged)
          same-LAN TCP (DNS-SD) | Bluetooth LE L2CAP | Tailscale tailnet
                          |
                 Noise IKpsk2 channel
                          |
              PocketPAM Android app                (Kotlin, Compose)
       Keystore keys, strong-biometric app session, Approve/Deny screen
```

- **PAM module.** A bounded IPC client. It parses no CBOR, holds no radio, and
  infers nothing from text. It checks that the connected daemon peer runs as
  root (`SO_PEERCRED` uid 0) and maps each `RESULT` to a PAM code.
- **Daemon.** Runs as root, accepts only root peers on its socket, owns the
  enrollment store (`/var/lib/pocket-pam/`), verifies every phone decision, and
  enforces deadlines, rate limits, and single use. It opens no network socket.
- **Transport helper.** An unprivileged account that finds and dials the phone
  and relays opaque Noise messages. It never holds keys or sees plaintext. It
  reads optional tailnet peer addresses from `/etc/pocket-pam/tailnet_peers`.
- **`pocket-pam-ctl`.** Root-only pairing, status, revocation, and tailnet peer
  configuration (writing `/etc/pocket-pam/tailnet_peers`).
- **Android app.** Shows the pending request (host, account, service), and
  signs an approval with a P-256 Keystore key that works only within 300 s of a
  strong-biometric unlock while the device is unlocked.

## One request

1. sudo calls the module; the module sends `BEGIN` to the daemon.
2. If the phone is unreachable before dispatch, the daemon answers
   "not dispatched" and PAM continues to the password prompt.
3. Otherwise the daemon sends the request to the phone over the Noise session.
   The phone shows it; the user taps Approve (signed) or Deny.
4. A verified approval becomes a candidate. The daemon sends `PREPARED`; the
   module answers `COMMIT` only if the same attempt is still waiting; only then
   is the approval consumed and `PAM_SUCCESS` returned.
5. A Deny ends sudo at once (`PAM_ABORT`). No answer within 30 s, a lost
   session, or "Use password" on the phone sends the user to the password.

The phone approves an authentication request, not the command that follows.

## Design decisions

Code comments cite these by number.

| ADR | Decision |
|---|---|
| 0001 | A custom native Android companion, not a FIDO2/hybrid passkey backend: the app controls the confirmation screen and depends on no credential provider. |
| 0002 | Root-only IPC proxy model: the daemon socket accepts only `SO_PEERCRED` uid 0, and the module checks the daemon is root too. Its custom-wire points are superseded by 0008. |
| 0003 | Fallback policy: before dispatch, fall through to the password; after dispatch, a failure ends that attempt; network loss is never treated as a denial; no proximity-based approval. |
| 0004 | Fail-closed IPC rules (exact frames, EOF checks, no silent downgrade), carried into IPC v3. |
| 0005 | Two-phase approval: an approval is a candidate until the module's `COMMIT` wins against abort, close, and timeout. A close racing a `COMMIT` can still consume an approval; PAM never succeeds without `COMMITTED`. |
| 0006 | A strong-biometric unlock opens a 300 s Keystore-enforced app session; each request still needs its own Approve tap in the app; no approve action on notifications or the lock screen; transports are Bluetooth LE and same-LAN Wi-Fi, through an unprivileged helper. |
| 0007 | A 30 s decision deadline. No answer, a lost session, or "Use password" opens a 60 s password window for the account; a Deny opens a 60 s deny window. Windows live in daemon memory only. |
| 0008 | Wire channel `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, phone always the initiator, PSK from the pairing invitation then a per-enrollment secret; `snow` on the host, `java-noise` on the phone. |
| 0009 | The phone is used only when the requester is the enrolled account (never root); the "approve on your phone" notice is shown despite `PAM_SILENT`; the deny window applies only while the phone is connected; one pairing per phone; pairing needs root only. |
| 0010 | Version 1 is implemented against `protocol_v2.md`. |
| 0011 | Pilot installation procedure: `packaging/host_pilot.sh`, recovery rehearsed first, PAM line added last and removed first. |
| 0012 | A Deny makes the module return `PAM_ABORT`, so sudo stops after one attempt, and its message is shown despite `PAM_SILENT`. |
| 0013 | `DECISION` value 5: deny without starting the deny window; the app setting "Pause sudo after a Deny" is off by default. |
| 0014 | Bluetooth LE transport: an insecure LE L2CAP CoC with no pairing or bonding; the phone advertises one service UUID with the PSM in service data; the Noise channel is the only security. Bluetooth is the default for new pairings. |
| 0015 | `DECISION` value 6: use the password without starting the password window; the app setting "Pause sudo after Use password" is off by default. |
| 0016 | Rate limits of 20 dispatches per 60 s and 200 per 3600 s per account; up to 256 tombstones per enrollment. |
| 0017 | Tailscale tailnet transport: TCP to a root-configured tailnet address (`pocket-pam-ctl tailnet add`) on port 47861; carrier order Bluetooth, then LAN, then tailnet; a tailnet address is never approval. |

## PAM semantics and limits

- Phone approval **or** the password is an alternative path, not stronger MFA.
- A generic `auth sufficient` line cannot keep a Deny from reaching the
  password; use the tested line in [protocol_v2.md](protocol_v2.md) §3.7 and
  keep the rest of the stack (account restrictions, lockout, other MFA). Note
  that `success=done` short-circuits any `auth` modules placed *after*
  `pam_pocketpam_v3.so`: if placed ahead of `pam_faillock.so preauth`,
  `pam_env.so`, or `auth required` MFA modules, phone approval skips them.
  Position the line appropriately for your distribution's PAM stack (see
  [`packaging/README.md`](../packaging/README.md)).
- Residual risks: host root or kernel compromise bypasses PAM; a compromised
  daemon can forge approvals; a compromised phone app can undermine the
  confirmation screen; malware running as the user can start real `sudo`
  prompts, limited only by rate limits and the user's attention.

Out of scope for version one: desktop unlock, polkit, login managers, watches,
iOS, SSH login, disk decryption, proximity or automatic approval, and
command-level authorization.

## Before using it on a real machine

PocketPAM has been measured on one phone and one computer and has not had an
independent security review. Test every PAM change in a disposable VM first
(`tests/pam_vm_t14/`), keep a root shell open while adding the PAM line, and
rehearse recovery for a locked root account before installing.

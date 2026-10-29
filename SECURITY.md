# Security Policy

## Project Status

**PocketPAM is a pilot, not production-ready, and has not had an independent
security review.** It installs into the Linux PAM `sudo` authentication stack,
runs a root daemon, and signs approvals on an Android device. Test every change
in a disposable VM first and understand the documented risks before deploying it
on any machine you rely on.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

Instead, report them privately using GitHub Security Advisories (**Security ->
Advisories -> Report a vulnerability** in this repository). Include:

- Affected component (`pam_pocketpam_v3.so`, `pocket-pam-daemon`,
  `pocket-pam-ctl`, `pocket-pam-transport`, or the Android app / `:core`)
- Exact commit hash or build version, OS/distribution, and Android version
- Minimal steps to reproduce or proof of concept
- Assessment of impact and any suggested mitigation

Please wait for confirmation and a coordinated fix before disclosing details
publicly.

## Scope

In-scope security reports include:

- Authentication bypass, replay, signature or Noise handshake flaws, or
  single-use / binding violations in `crates/auth_core`, `crates/daemon`,
  `android/core`, or `android/pocketpam`
- Privilege escalation, memory safety bugs, fail-open paths, or IPC framing
  flaws in `pam/pam_pocketpam_v3.so` or `crates/daemon`
- Trust-boundary violations allowing the unprivileged `pocket-pam-transport`
  helper or login user to influence authentication decisions or leak secrets
- Secret leakage to logs, backups, temp files, or core dumps
- Bypass of Android Keystore strong-biometric / hardware-backed constraints or
  in-app confirmation boundaries

## Out of Scope and Accepted Risks

PocketPAM's threat model and accepted residual risks are documented in
[`docs/protocol_v2.md`](docs/protocol_v2.md) (§13) and
[`docs/architecture.md`](docs/architecture.md) ("PAM semantics and limits"). In
particular, the following are known design boundaries rather than vulnerabilities:

- **No command-level authorization:** the phone approves an authentication
  request (`sudo`), not the arguments or effects of the command that follows.
- **Alternative path, not MFA:** phone approval or the Linux password are
  alternative authentication paths; retaining password fallback is intentional.
- **Host root or kernel compromise:** root or kernel compromise on the Linux
  host bypasses PAM and defeats every host-side control.
- **300-second biometric app session (ADR 0006):** the Android Keystore approval
  key is unlocked for up to 300 s after a strong-biometric authentication on the
  phone (including lock-screen unlock); each request still requires an in-app
  **Approve** tap, and code running *inside* the PocketPAM app can call the key
  while that window is open.
- **No hardware key attestation in protocol v2:** the host cannot cryptographically
  verify the phone's Keystore policy.
- **Unprivileged local user triggering prompts:** malware running as the enrolled
  user can initiate real `sudo` prompts, bounded only by daemon rate limits and
  user attention.
- **Out-of-scope targets for version 1:** desktop unlock, polkit, login managers,
  SSH login, disk decryption, watches, iOS, and proximity or automatic approval.

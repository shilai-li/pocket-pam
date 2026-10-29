# Contributing to PocketPAM

Thank you for your interest in contributing to PocketPAM. Before making changes,
read [`README.md`](README.md), [`AGENTS.md`](AGENTS.md),
[`docs/architecture.md`](docs/architecture.md), and
[`docs/protocol_v2.md`](docs/protocol_v2.md).

To report a security vulnerability, follow [`SECURITY.md`](SECURITY.md) instead
of opening a public issue or pull request.

## Core Rules

1. **Never modify a real machine's `/etc/pam.d` during development.**
   All PAM and `sudo` integration testing happens in a disposable VM using the
   guarded harness in [`tests/pam_vm_t14/README.md`](tests/pam_vm_t14/README.md).
2. **Protocol-first and vector-first changes.**
   [`docs/protocol_v2.md`](docs/protocol_v2.md) is the byte-level contract. Any
   protocol change must update `docs/protocol_v2.md` first, regenerate or update
   `tests/vectors/*.json` via `tools/reference/generate_vectors_v2.py` and
   `tools/reference/generate_noise_vectors_v2.py`, and pass round-trip checks
   across C, Rust, Kotlin, and Python. New wire fields require a version bump.
3. **Preserve trust boundaries.**
   - Never trust the login user or the unprivileged `pocket-pam-transport` helper
     in the authentication trust path.
   - The daemon verifies; the C PAM shim (`pam_pocketpam_v3.so`) is a bounded
     IPC client that parses no CBOR, holds no keys/radio, and decides nothing.
   - Never treat proximity, a Bluetooth bond, or a network/tailnet address as
     approval, and never claim command-level authorization.
4. **Never log or commit secrets.**
   Never log or commit private keys, enrollment invitations, bootstrap secrets,
   PSKs, request payloads, command arguments, or biometric data. Only clearly
   marked test-only keys (RFC 7748 §6.1 or keys derived from fixed public
   labels) may be committed under `tests/vectors/` and `tools/reference/`.
5. **Report verified results honestly.**
   State what you actually ran and on what hardware. Passing unit tests or mocks
   do not close hardware gates in [`docs/protocol_v2.md`](docs/protocol_v2.md) §14.

## Local Verification Before Opening a PR

Run the suites that match CI (`.github/workflows/ci.yml`):

```bash
# Rust crates and lints
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# C PAM module and tests
make -C pam clean && make -C pam && make -C pam test

# Python reference, tools, and vector consistency checks
python3 -m unittest discover -s tests -v
python3 tools/reference/generate_vectors_v2.py --check
python3 tools/reference/generate_noise_vectors_v2.py --check

# Android protocol core (run android/fetch_java_noise.sh once first)
android/fetch_java_noise.sh
(cd android && ./gradlew :core:test :pocketpam:assembleDebug)
```

For PAM, `sudo`, or systemd unit changes, also run the relevant tiers of
[`tests/pam_vm_t14/README.md`](tests/pam_vm_t14/README.md) inside a disposable
VM and include the summary in your pull request description.

## Style and Naming

- Use `snake_case` for files and directories (except standard root names such
  as `README.md`, `AGENTS.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`,
  `THIRD_PARTY_NOTICES.md`).
- Write documentation and comments in clear English, state units explicitly, and
  separate measured facts from assumptions.
- Keep wire keys, status codes, and error classes semantically identical across
  C, Rust, Kotlin, and Python.

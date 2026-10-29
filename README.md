# PocketPAM

Approve Linux `sudo` from your Android phone: a fingerprint unlocks a short
app session, and you tap **Approve** on the phone instead of typing your
password. The password prompt stays as the fallback.

**Status: pilot, not production-ready, not independently audited.** It has
been measured on one Linux host (Arch Linux) and one Android 16 phone: real
`sudo` requests approved and denied over Wi-Fi and Bluetooth LE. The Tailscale
tailnet transport is implemented and tested on the computer only. Not yet
measured: long screen-off (Doze), suspend during a request, other phones, and
other Linux distributions.

## How it works

- **`pam_pocketpam_v3.so`** (C): a minimal PAM module that only talks to the
  daemon over a root-only Unix socket.
- **`pocket-pam-daemon`** (Rust, root): owns policy, pairing state, and
  pending requests, and verifies every phone decision. It opens no network
  socket.
- **`pocket-pam-transport`** (Rust, unprivileged): finds the phone over
  Bluetooth LE, same-LAN Wi-Fi, or a Tailscale tailnet, and relays encrypted
  bytes it cannot read.
- **`pocket-pam-ctl`** (Rust, root): pairing, status, revocation, and optional
  Tailscale tailnet peer configuration.
- **Android app** (Kotlin): shows the request (host, account, service) and
  signs an approval with a biometric-bound Keystore key.

The phone and daemon talk over a Noise IKpsk2 channel pinned at pairing. A
Bluetooth bond, network address, or proximity is never treated as approval,
and the phone approves an authentication request, not the command that
follows.

## Documentation

- [`docs/architecture.md`](docs/architecture.md): components, trust
  boundaries, the request flow, and the design decisions (ADR 0001–0017).
- [`docs/protocol_v2.md`](docs/protocol_v2.md): the byte-level protocol.
- [`android/pocketpam/README.md`](android/pocketpam/README.md): building and
  installing the app.
- [`packaging/README.md`](packaging/README.md): installing on a computer,
  host transport setup (Bluetooth opt-in, LAN mDNS, tailnet), and lockout
  recovery.
- [`tests/pam_vm_t14/README.md`](tests/pam_vm_t14/README.md): the
  disposable-VM `sudo` test harness.
- [`SECURITY.md`](SECURITY.md): vulnerability reporting and security scope.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): contributor rules and verification.

## Building and testing

**Prerequisites:**

- **Linux host and tests:** Rust toolchain (`rustc`, `cargo`), `gcc`, `make`,
  Linux-PAM development headers (`pam` on Arch Linux, `libpam0g-dev` on
  Debian/Ubuntu, `pam-devel` on Fedora/RHEL), and `python3` (install
  `cryptography` for independent cryptographic checks and Noise vector
  verification).
- **Android app:** JDK 17+ (JDK 21 recommended), Android SDK with API 37
  (`compileSdk = 37`, set `ANDROID_HOME` or `android/local.properties`), `git`,
  and `adb`.

```bash
cargo test --workspace                                       # Rust crates
cargo clippy --workspace --all-targets -- -D warnings        # Rust lints
make -C pam && make -C pam test                              # C PAM module
python3 -m unittest discover -s tests                        # Python reference and tools
python3 tools/reference/generate_vectors_v2.py --check
python3 tools/reference/generate_noise_vectors_v2.py --check
android/fetch_java_noise.sh                                  # once, before the Android build
(cd android && ./gradlew :core:test :pocketpam:assembleDebug)
```

Note on host transports: the Android app defaults to **Bluetooth** for new
pairings, while `pocket-pam-transport.service` starts without `--bluetooth`
until you enable the optional Bluetooth drop-in; same-LAN Wi-Fi discovery
requires allowing inbound mDNS (UDP 5353) on the host firewall. See
[`packaging/README.md`](packaging/README.md) before pairing.

**PAM safety and recovery:** **Test every PAM change in a disposable VM
([`tests/pam_vm_t14/README.md`](tests/pam_vm_t14/README.md)) before touching a
real machine**, keep a root shell open (`sudo -s`) while editing
`/etc/pam.d/sudo`, follow the uninstall order (remove the PAM line first, then
the shim, then the daemon), and rehearse locked-root recovery beforehand (see
[`packaging/README.md`](packaging/README.md)).

## Repository layout

```text
crates/auth_core/         Rust protocol core: codecs, Noise, enrollment, state machine
crates/daemon/            root daemon (pocket-pam-daemon) and pocket-pam-ctl
crates/transport_codec/   shared helper-socket framing (§9.1) and tailnet peer-file codec (§9.4)
crates/transport_helper/  unprivileged carrier helper: Wi-Fi, Bluetooth LE, tailnet (no crypto deps)
pam/                      minimal C PAM module (pam_pocketpam_v3.so) and tests
android/pocketpam/        the Android app (dev.pocketpam.app)
android/core/             Kotlin protocol core shared by the app
packaging/                systemd units, sysusers file, host_pilot.sh
tests/pam_vm_t14/         disposable-VM sudo harness
tests/vectors/            protocol v2 (and legacy v1) golden and rejection vectors
tools/reference/          Python protocol v2 (and legacy v1) reference implementations
tools/lan_link_test/      legacy synthetic LAN test tool for an earlier prototype
docs/                     architecture and protocol
```

Legacy protocol v1 modules in `crates/` (hidden/deprecated), `tests/vectors/`,
and `tools/` are retained only for historical reference tests and are not used
by the version 1 / protocol v2 binaries. Some code comments cite earlier
documents (protocol v1, review records) that are no longer in the repository;
treat them as provenance only.

## Credits and license

Inspired by [HMAKT99/UnTouchID](https://github.com/HMAKT99/UnTouchID)
("TouchBridge", MIT), which targets macOS. No upstream code is copied.

PocketPAM is released under the [MIT License](LICENSE). Third-party notices and
dependency license summaries are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). `android/fetch_java_noise.sh`
downloads `java-noise` (MIT) into `android/third_party/`, which is not
committed.

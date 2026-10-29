# PocketPAM phone app (`dev.pocketpam.app`)

The phone side of [protocol v2](../../docs/protocol_v2.md). It pairs with one
computer, keeps an authenticated Noise session with that computer's daemon over
Bluetooth LE, Wi-Fi, or a Tailscale tailnet, and answers each sudo request with
**Approve** (inside a fingerprint-unlocked 5-minute session), **Deny**, or
**Use password**.

## Build

**Prerequisites:** JDK 17+ (JDK 21 recommended), Android SDK with API 37
(`compileSdk = 37`; configure `ANDROID_HOME` or `android/local.properties`),
`git` (for `fetch_java_noise.sh`), and `adb`.

```bash
cd android
./fetch_java_noise.sh              # java-noise at the commit measured for A3 (not committed)
./gradlew :core:test               # the protocol core on the JVM
./gradlew :pocketpam:assembleDebug # debug APK (signed with the standard debug key)
```

For release builds (`./gradlew :pocketpam:assembleRelease`), supply your own
signing configuration (otherwise Gradle emits an unsigned APK that `adb
install` rejects).

Install, naming the device (`adb devices` lists USB serials or `<ip>:<port>`
for wireless debugging):

```bash
adb -s <device-serial> install -r pocketpam/build/outputs/apk/debug/pocketpam-debug.apk
```

**Device requirements:** Android 14 or later (API 34, for `java-noise`) and a
strong biometric (fingerprint) set up. Some Android vendors aggressively
suspend background apps and require enabling "Allow background activity"
(Settings -> Apps -> PocketPAM -> Battery), or requests stop reaching the phone
seconds after the screen turns off.

## What it keeps

| Item | Where |
|---|---|
| Approval key (P-256) | Android Keystore, StrongBox if available, else TEE; usable only within 300 s of a strong-biometric authentication while the device is unlocked; invalidated by a new fingerprint; one per pairing |
| Noise static key (X25519) | Android Keystore, TEE (StrongBox refuses X25519, A2); one per pairing |
| Enrollment record (ID, PSK, host key, labels, key aliases) | `noBackupFilesDir/enrollment.bin`, AES-256-GCM with a Keystore key |
| Approved Wi-Fi networks | `noBackupFilesDir/networks.json`, identified by IPv4 subnet and gateway (no location permission; the SSID would need one) |

Nothing is backed up or moved by device transfer. Remove pairing deletes both
keys, then the record; the computer's record stays until
`sudo pocket-pam-ctl revoke --account <name>` there.

## Using it

Before pairing, make sure the host transport matches the carrier you plan to
use: the app defaults to **Bluetooth** for new pairings, while
`pocket-pam-transport.service` on the host requires enabling the `--bluetooth`
drop-in first (and same-LAN Wi-Fi pairing requires inbound mDNS UDP 5353 on the
host firewall). See [`packaging/README.md`](../../packaging/README.md).

1. On the computer: `sudo pocket-pam-ctl enroll --account <you>`. It shows a
   QR code.
2. In the app: choose **Bluetooth** or **Wi-Fi** under *Connect over*, tap
   **Pair with a computer**, scan the QR code, and confirm with your
   fingerprint. The computer's transport helper connects to the phone.
3. The app shows a six-digit code. Type it into `pocket-pam-ctl`, then tap
   **I typed it**. The pairing is stored on both sides.
4. From then on, `sudo` on that computer shows `"PocketPAM: confirm this
   request on your phone, or wait for the password prompt."` and the phone
   notifies you. Open the app and choose **Approve** (or **Unlock and approve**
   when the 5-minute session is locked), **Deny**, or **Use password**. The
   password prompt remains whenever the phone is not there.

## Testing on a phone without installing anything on the host

`crates/transport_helper/examples/lan_host.rs` runs the real daemon and the
real transport helper unprivileged in a temporary directory (no PAM, no
`/run`, no `/var/lib`, no firewall change) and reads commands:
`pair`, `sudo`, `status`, `revoke`, `quit`. With
`POCKETPAM_LAN_ADB_SERIAL=<device-serial>` the invitation is handed to the
debug app over adb instead of a QR code (the debug build's only test hook;
release builds ignore it). Pairing and Approve still need a finger on the
phone's sensor.

```bash
cargo build --release -p transport_helper --example lan_host
POCKETPAM_LAN_ADB_SERIAL=<device-serial> target/release/examples/lan_host
```

## Status

Tested on one Android 16 phone against one Arch Linux host: pairing, Approve,
Deny, Use password, no answer, revoke, and real `sudo` through the PAM module
and daemon, over Wi-Fi and Bluetooth LE. Not shown: long screen-off (Doze),
the tailnet on a phone, other phones, and an independent review of the app.

# Packaging and Host Installation

> **Status: pilot, not production-ready, not independently audited.** Tested
> only on one Arch Linux host and one Android 16 phone. There is no
> distribution package yet. Test in a disposable VM
> ([`tests/pam_vm_t14/README.md`](../tests/pam_vm_t14/README.md)) first,
> rehearse locked-root recovery beforehand, and keep a root shell (`sudo -s`)
> open in another terminal while editing `/etc/pam.d/sudo`.

Files a distribution package or `packaging/host_pilot.sh` installs
([`docs/protocol_v2.md`](../docs/protocol_v2.md) §12):

| Source file | Package path | `host_pilot.sh` path |
|---|---|---|
| `packaging/systemd/pocket-pam-daemon.service` | `/usr/lib/systemd/system/` | `/etc/systemd/system/` |
| `packaging/systemd/pocket-pam-transport.service` | `/usr/lib/systemd/system/` | `/etc/systemd/system/` |
| `packaging/systemd/pocket-pam-transport-bluetooth.conf` (optional) | `/etc/systemd/system/pocket-pam-transport.service.d/bluetooth.conf` | `/etc/systemd/system/pocket-pam-transport.service.d/bluetooth.conf` |
| `packaging/sysusers.d/pocket-pam.conf` | `/usr/lib/sysusers.d/` | `/etc/sysusers.d/` |
| `target/release/pocket-pam-daemon` | `/usr/lib/pocket-pam/pocket-pam-daemon` (`root:root`, 0755) | `/usr/lib/pocket-pam/pocket-pam-daemon` |
| `target/release/pocket-pam-transport` | `/usr/lib/pocket-pam/pocket-pam-transport` (`root:root`, 0755) | `/usr/lib/pocket-pam/pocket-pam-transport` |
| `target/release/pocket-pam-ctl` | `/usr/bin/pocket-pam-ctl` (`root:root`, 0755) | `/usr/local/bin/pocket-pam-ctl` |
| `pam/pam_pocketpam_v3.so` (`target/pilot/pam_pocketpam_v3.so` from `host_pilot.sh build`) | distribution's PAM module directory | distribution's PAM module directory |

## Install and uninstall order

- **Install order (§12):** daemon and transport helper running first (daemon
  greets on `/run/pocket-pam/auth.sock`), then install `pam_pocketpam_v3.so`,
  then add the PAM line last.
- **Uninstall order (§12):** remove the PAM line from `/etc/pam.d/sudo` first,
  then remove `pam_pocketpam_v3.so`, then stop/remove the units, binaries,
  helper account, and state (`/var/lib/pocket-pam/`,
  `/etc/pocket-pam/tailnet_peers`).

Verify `sudo -k true` works (falling back to your password when unpaired) after
each step.

## Using `host_pilot.sh`

`packaging/host_pilot.sh` installs, upgrades, and uninstalls PocketPAM step by
step. Every privileged step requires `POCKETPAM_PILOT_CONFIRM=owner-host` so it
cannot be run accidentally. If `snapper` is installed, `check` also requires a
snapshot whose description mentions `PocketPAM`.

```bash
# 1. Build binaries and hardened pam_pocketpam_v3.so (as your regular user, no sudo)
packaging/host_pilot.sh build

# 2. Pre-flight check
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh check

# 3. Install account, binaries, and systemd units (daemon + transport helper)
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh service

# 4. Install pam_pocketpam_v3.so into the distribution's PAM module directory
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh module

# 5. Open a separate root shell (`sudo -s`) first, then add the PAM line
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh line

# Optional: enable Bluetooth LE on the host transport helper (recommended; see below)
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh bluetooth

# Check installation and pairing status
sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh status
```

Other subcommands:

- `upgrade`: replaces binaries/shim/units in place (backing up old binaries to
  `/root/pocketpam-upgrade-<timestamp>/`; state in `/var/lib/pocket-pam/` is
  not copied or modified) and rolls back automatically if the daemon fails to
  reload existing pairings.
- `rollback`: restores the newest `/root/pocketpam-upgrade-*` binary backup.
- `bluetooth-off`: removes the Bluetooth drop-in and restarts
  `pocket-pam-transport.service`.
- `uninstall`: removes the PAM line (restoring `/etc/pam.d/sudo.before-pocketpam`
  if only the PocketPAM line was added), `pam_pocketpam_v3.so`, units, drop-in,
  binaries, helper account, `/var/lib/pocket-pam/`, and
  `/etc/pocket-pam/tailnet_peers`.

## PAM stack placement and short-circuit caveat

The tested lab PAM line is in [`docs/protocol_v2.md`](../docs/protocol_v2.md)
§3.7:

```text
auth [success=done authinfo_unavail=ignore user_unknown=ignore module_unknown=ignore default=die] pam_pocketpam_v3.so
```

No universal PAM line is published for every distribution. **Important:**
`success=done` ends the `auth` stack immediately on phone approval, skipping
every `auth` module listed *after* it. Prepending this line before the first
`auth` line in `/etc/pam.d/sudo` (as `host_pilot.sh line` does) will bypass
modules such as `pam_faillock.so preauth` (lockout checks), `pam_env.so`, or
`auth required` MFA modules when approved by phone. On systems that rely on
those modules in the `auth` stack, place the PocketPAM line after `pam_env` /
`pam_faillock preauth` (or adjust your distribution's PAM stack and verify it
in a disposable VM).

## Host transport setup

### Bluetooth LE (opt-in on host)

The Android app defaults to **Bluetooth** for new pairings, but
`pocket-pam-transport.service` starts **without** `--bluetooth` by default. If
you pair over Bluetooth without enabling Bluetooth on the host, pairing will
time out waiting for the computer.

To enable Bluetooth LE on the host:

- With `host_pilot.sh`:
  `sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh bluetooth`
- Manually: copy `packaging/systemd/pocket-pam-transport-bluetooth.conf` to
  `/etc/systemd/system/pocket-pam-transport.service.d/bluetooth.conf`, then run
  `sudo systemctl daemon-reload && sudo systemctl restart pocket-pam-transport.service`.

The drop-in starts `pocket-pam-transport --bluetooth` and adds `AF_BLUETOOTH`
to `RestrictAddressFamilies`. Check your distribution's BlueZ D-Bus policy
(`/usr/share/dbus-1/system.d/bluetooth.conf`): it must allow an unprivileged
user to call `org.bluez` (the stock BlueZ 5.87 policy allows this).

### Same-LAN Wi-Fi firewall

Same-LAN Wi-Fi discovery uses mDNS / DNS-SD (`_pocketpam._tcp.local`). Your
host firewall must allow **inbound mDNS (UDP port 5353)** on the LAN interface
([`docs/protocol_v2.md`](../docs/protocol_v2.md) §14 A5), otherwise the
transport helper cannot receive the phone's advertisements.

### Tailscale tailnet (optional, ADR 0017)

Nothing extra to install. The tailnet transport is off until root lists a
phone's tailnet address:

1. On the phone: **Settings -> Tailscale -> "Receive requests over Tailscale"**.
   The card then shows the phone's tailnet address (`100.x.y.z`). PocketPAM
   must not be excluded in the Tailscale app's per-app VPN settings.
2. On the computer: `sudo pocket-pam-ctl tailnet add 100.x.y.z`. This writes
   `/etc/pocket-pam/tailnet_peers` (root, 0644; the directory is created with
   0755 if missing). The helper reads it within 30 s; no restart is needed.
   `sudo pocket-pam-ctl tailnet list` and
   `sudo pocket-pam-ctl tailnet remove 100.x.y.z` show and undo it.

The helper dials the listed address on TCP 47861 only through an interface that
holds a tailnet address (normally `tailscale0`), with no gateway. Its sandbox
needs no change (the unit already allows `AF_INET` and `AF_NETLINK`, and
`ProtectSystem=strict` leaves `/etc` readable). Pairing still uses Bluetooth or
Wi-Fi. To switch it off, remove the address (or the file) and turn the switch
off on the phone.

## Lockout risk, recovery, and distribution caveats

- **Always keep an open root shell (`sudo -s`)** while adding or changing
  `/etc/pam.d/sudo`. `host_pilot.sh line` saves the original file to
  `/etc/pam.d/sudo.before-pocketpam`.
- **Recovery with a locked root account:** if `sudo` is broken and `su -` fails
  because the root account is locked, current `systemd` normally refuses
  `systemd.unit=rescue.target` (unless `SYSTEMD_SULOGIN_FORCE=1` is configured
  for `rescue.service`). Recover by:
  1. Booting with `init=/bin/bash` on the kernel command line, running
     `mount -o remount,rw /`, and restoring `/etc/pam.d/sudo` from
     `/etc/pam.d/sudo.before-pocketpam` (or removing the `pam_pocketpam_v3.so`
     line), then rebooting; **or**
  2. Rolling back to a pre-install filesystem snapshot; **or**
  3. Booting live media, mounting the root filesystem, and fixing
     `/etc/pam.d/sudo`.
- **Distribution caveats (tested on Arch Linux only):**
  - **Debian / Ubuntu:** `/etc/pam.d/sudo` uses `@include common-auth`; verify
    module placement and any AppArmor profiles in a VM first.
  - **Fedora / RHEL:** `authselect` may overwrite manual PAM edits, and SELinux
    enforcing mode will typically block `pam_pocketpam_v3.so` or
    `pocket-pam-daemon` from using `/run/pocket-pam/auth.sock` without a local
    SELinux policy module.
- **Backups:** exclude `/var/lib/pocket-pam/` from system backups
  ([`docs/protocol_v2.md`](../docs/protocol_v2.md) §12): it holds the host
  private key and enrollment PSKs.

# T14 PAM VM lab

The harness for test T14 in `docs/protocol_v2.md` §15: the PAM-level checks
that need a real Linux-PAM, a real `sudo`, and a real systemd. It runs in a
disposable VM, Arch Linux first (§12).

It changes the VM's authentication configuration, which is why it refuses to
run anywhere else. **Never run it on a machine you use.**

## What it measures

The assumptions the design rests on (§14), with a test-only probe module:

| Assumption | How it is measured |
|---|---|
| A1: `sudo` retries `pam_authenticate` after `PAM_AUTH_ERR` up to `passwd_tries` | a probe module under real `sudo` |
| A4: `NOTICE` text is visible under sudo's default `pam_silent` when the shim ignores `PAM_SILENT` | the same, with and without honouring the flag |
| A6: Linux-PAM behaviour of the §3.7 line for every shim code, a missing or unloadable module, and `pam_sm_setcred` | `pam_start_confdir()` with a probe, and one case under real `sudo` |
| A8: Ctrl-C during the wait ends the attempt promptly | a probe that waits under real `sudo`; the driver sends Ctrl-C |
| A9 (systemd part): watchdog abort, `TimeoutAbortSec`, start limit, no core file | a stand-in service with the §2 unit settings |

and the product itself: the real module, daemon, helper, and `pocket-pam-ctl`
under real `sudo`, answered by a synthetic phone (`phone_sim`,
`ble_phone_sim`) or a real one.

The probe (`pam_t14_probe.c`) is a test-only module. It stands in for the
shim, returns whatever code it is told to, and decides nothing. It holds no
keys and opens no socket. It is built into a root-owned workspace under
`/var/tmp` and loaded by absolute path, never installed under `/usr`. Its log
holds call numbers, flags, and codes only. A passing probe result is evidence
about Linux-PAM, sudo, and systemd on that VM, not about PocketPAM.

## Safety

`guard.sh` refuses, having changed nothing, unless all of these hold:

1. the effective user is root;
2. `POCKETPAM_T14_CONFIRM=disposable-vm` is set for this run;
3. `systemd-detect-virt --vm` reports a virtual machine;
4. `/etc/pocketpam-disposable-vm` is a root-owned regular file whose content
   equals `/etc/machine-id`. Create it inside the VM:
   `cat /etc/machine-id > /etc/pocketpam-disposable-vm`.

The helpers (`systemd_probe.py`) check again. A bare-metal machine has no
marker, so each check alone refuses there.

What a run changes in the VM, and how it is undone:

| Change | Tier | Undone by |
|---|---|---|
| `/etc/pam.d/sudo` gets one extra first `auth` line per case | sudo | restored from a copy on exit, including Ctrl-C and `SIGTERM`, then compared by SHA-256; a mismatch is reported and the copy kept |
| account `ppamt14` with a random password (never logged) | sudo | `userdel` on exit; the run refuses if the account already exists |
| `/etc/sudoers.d/90-pocketpam-t14` (checked with `visudo -c`) | sudo | removed on exit; `/etc/sudoers` itself is never edited |
| `pocketpam-t14-standin.service` under `/run/systemd/system` | systemd | stopped, reset, removed, and `daemon-reload` on exit; gone after a reboot anyway |
| root account locked, and `sudo` denying every attempt | recovery | deliberately **not** undone; roll the VM back to its snapshot |
| account `pocket-pam-transport`, `/run/pocket-pam`, `/var/lib/pocket-pam`, the real daemon as a background process | product, real-phone | daemon stopped (SIGTERM, then SIGKILL after 5 s), the account's processes killed, directories removed, `userdel` on exit; the run refuses if the runtime directory, the state, or the account already exists |
| the account from `packaging/sysusers.d`, `/usr/lib/pocket-pam` with both binaries, both units as runtime units in `/run/systemd/system`, `pam_pocketpam_v3.so` in the PAM module directory, the PAM line naming it | packaged | the line restored first, then the module, the units (stopped, removed, `daemon-reload`), and the binaries, with the account and state as above; the run refuses if any of them already exists, or if systemd already knows a PocketPAM unit |
| relay directory `/run/pocketpam_t14_relay` and socket `helper.sock`, owned by `pocket-pam-transport` (mode 0700/0600) with ACL entries for the invoking SSH account only; a `socat` relay running as `pocket-pam-transport` in its own process group; the command FIFO `/run/pocketpam_t14_phone.fifo` (root only) | real-phone | the relay's process group stopped with the same deadline, both removed on exit |

Each rollback flag is set before the change it undoes, and cleanup checks
that each undo worked (a failure makes the run exit 1). Runs are serialized by
`/run/pocketpam_t14.lock`. Tracing and auto-export are switched off before the
throwaway password exists, and the driver redacts it from transcripts.
`SIGKILL`, a VM crash, or power loss cannot run the exit handler, so take a VM
snapshot before each run if the VM allows it, and roll back if a run is cut
short.

The sudo tier never types a wrong password, so Arch's `pam_faillock` in
`system-auth` does not count failures. The probe returns its codes before that
module is reached.

## Running

Inside the VM, as root, from a copy of this repository. Core prerequisites:
`gcc`, the Linux-PAM headers (`pam` / `libpam0g-dev` / `pam-devel`), `sudo`
(including `visudo`), `python3`, and util-linux (`setpriv`, `flock`). Extra
tier prerequisites:

- `packaged`: `systemd-sysusers`
- `real-phone`: `socat`, `setfacl`
- `ble`: `bluez`, `bluez-utils` (including `btmgmt`), `busctl`, and `btvirt`

```bash
POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh all
POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh probe    # or sudo, systemd, product, packaged, ble, real-phone, deny-codes
```

Each case prints `T14 <case> <PASS|FAIL|RED|MANUAL> <detail>`, and a copy is
kept in `/var/tmp/pocketpam_t14_results_<UTC time>.txt`. The exit status is 0
if every case passed, 1 on any `FAIL`, 2 if refused, and 3 if nothing failed but
some cases are `RED` or `MANUAL`. Keep the results file with the VM's
distribution, kernel, sudo, systemd, and Linux-PAM versions.

## Cases

"Fallback" means the stack reached the password module. In the probe tier a
second probe, tagged `fallback`, stands in for it. Under `sudo` it is the real
`system-auth` stack.

### Probe tier (A6, `pam_start_confdir`; no system file is changed)

| Case | Line's module returns | Expected |
|---|---|---|
| `a6_success` | `PAM_SUCCESS` | success, no fallback, `pam_setcred` succeeds |
| `a6_auth_err` | `PAM_AUTH_ERR` | `PAM_AUTH_ERR`, no fallback |
| `a6_authinfo_unavail` | `PAM_AUTHINFO_UNAVAIL` | fallback |
| `a6_user_unknown` | `PAM_USER_UNKNOWN` | fallback |
| `a6_other_code_ends_stack` | `PAM_PERM_DENIED` (the shim never returns it; this checks `default=die`) | `PAM_PERM_DENIED`, no fallback |
| `a6_missing_module` | module file absent | fallback |
| `a6_unloadable_module` | an empty file | fallback. A `FAIL` means Linux-PAM reports this load failure as another code, which needs the recorded, weaker exception in §3.7 |
| `a6_missing_symbol` | a library with no `pam_sm_authenticate` | fallback. `FAIL` has the same meaning as above |
| `a6_control_*_dies` | the three load failures above, with `module_unknown=ignore` removed from the line | a failure and no fallback: the three cases above pass because of that term, not by accident |

### Sudo tier (A1, A4, A6, A8; edits the VM's `/etc/pam.d/sudo`)

Each case runs `sudo -k true` as `ppamt14` in a pseudo-terminal, with the §3.7
line and the probe placed before the VM's own `auth` lines.

| Case | Probe | Expected |
|---|---|---|
| `sudo_version` | none | records the sudo version, `passwd_tries`, and kernel |
| `a1_retry_then_password` | `PAM_AUTH_ERR`, then `PAM_AUTHINFO_UNAVAIL` | "Sorry, try again.", then one password prompt; the password works; 2 probe calls |
| `a1_tries_exhausted` | `PAM_AUTH_ERR` every time | `passwd_tries` probe calls, no password prompt, sudo fails |
| `a4_notice_ignores_silent` | shows a marker whatever `PAM_SILENT` says | marker visible on the terminal |
| `a4_sudo_sets_pam_silent` | shows the marker only without `PAM_SILENT` | sudo passed `PAM_SILENT`, so the marker is hidden |
| `a8_sudo_blocks_sigint` | waits 20 s, logging the SIGINT mask and handler | the premise of §3.6 rule 8: SIGINT blocked, no `EINTR`, the wait runs to its end despite Ctrl-C; `FAIL` means sudo's signal handling changed and rule 8 needs another look |
| `a8_ctrl_c_then_success_no_command` | waits 10 s, then succeeds (standing in for a phone approval arriving after Ctrl-C); the command is `touch` of a marker file | the module waited and returned success, sudo died from SIGINT, the marker is never created |
| `a8_ctrl_c_pending_check` | waits 30 s, then would succeed; every 100 ms it checks `sigpending()` for SIGINT and returns `PAM_AUTH_ERR` if one is pending (§3.6 rule 8) | the module saw the pending SIGINT; sudo ended within 2 s of Ctrl-C with a failure status, after one module call (no retry), no prompt, and the marker is never created |
| `a8_control_command_runs` | succeeds at once, same command | the marker is created (shows the check above can fail) |
| `a6_sudo_missing_module` | module file absent | password prompt; the password works |

In the A8 cases Ctrl-C is sent 1 s after the probe logs that its wait has
started, so it always lands inside the wait. The 2 s bound for "promptly"
(A8) is this harness's choice, not a spec value. At the wait's start the probe
logs whether SIGINT is blocked and how it is handled.

### Systemd tier (A9; a stand-in service)

`watchdog_standin.py` does towards systemd what §4.1 and §12 say the daemon
does. It makes itself non-dumpable, reports `READY=1`, and feeds the watchdog
every 2 s until the harness tells that process to stop feeding. The unit uses
`WatchdogSec=5`, `TimeoutAbortSec=5`, `RestartSec=1`, `Restart=on-failure`,
`StartLimitBurst=5`, `StartLimitIntervalSec=300`, and `LimitCORE=0`.

| Case | Expected |
|---|---|
| `a9_watchdog_abort` | new process 5.5–8 s after the last feed (5 s watchdog + 1 s restart, −0.5 s and +2 s slack) |
| `a9_abort_timeout_kill` | with `SIGABRT` blocked, 10.5–13 s after the last feed (adds the 5 s abort timeout before `SIGKILL`) |
| `a9_start_limit` | 5 starts, then after the fifth stall no sixth start; the unit stays failed with `Result=start-limit-hit`, and a manual start is refused |
| `a9_no_core` | no core file in the working directory and no `coredumpctl` entry for the unit; a failed `coredumpctl` query is a `FAIL`, not an empty result |
| `a9_cleanup` | the unit file and working files are gone and systemd no longer knows the unit |

`run_t14.sh` requires all five results and the helper's exit status 0.

This measures systemd's part only. The daemon's own part (the supervisor
detecting a stalled component within `S` + `H` = 12 s) is covered by the T7
tests and by `p_actor_stall_other_healthy` below.

### Product tier

The real module `pam_pocketpam_v3.so` is built from `pam/` (`../../pam`). Build
the Rust binaries on a machine with Rust and copy them into
`$POCKETPAM_T14_BIN` (default `tests/pam_vm_t14/bin/`):

```bash
cargo build --release -p daemon --bin pocket-pam-daemon --bin pocket-pam-ctl --example phone_sim
# copy target/release/pocket-pam-daemon and target/release/examples/phone_sim into tests/pam_vm_t14/bin/
```

| Case | Expected |
|---|---|
| `p_daemon_absent` | the §3.7 line with the real module and no `auth.sock`: password prompt; the password works (§3.6 rule 1) |
| `p_real_shim_ctrl_c` | `fake_daemon.py` greets, sends `NOTICE`, then stays silent; Ctrl-C 1 s later: `NOTICE` visible, sudo ends within 2 s with no prompt and no command, no `COMMIT` |
| `p_real_daemon` | the real daemon starts and serves `auth.sock` |
| `p_approve` | the phone approves: `PAM_SUCCESS`, no password prompt |
| `p_deny` | the phone denies: "PocketPAM: denied on your phone." and sudo's "immediate abort" line after one attempt, no "Sorry", no password prompt |
| `p_deny_window` | sudo again within the deny window: refused at once in one attempt, no new request to the phone |
| `p_no_answer_then_password` | no answer by `D` (30 s): `PAM_AUTH_ERR`; sudo's retry gets `NOT_DISPATCHED(4)` and the password prompt |
| `p_use_password` | the phone chooses the password: password prompt in the same attempt |

`fake_daemon.py` runs only inside the guarded VM, refuses to replace an
existing `auth.sock`, and is stopped, with `/run/pocket-pam` removed if the
harness created it, on exit.

Still `RED` (not scripted): `p_actor_stall_other_healthy` (needs a test-only
hook to stall one actor), `p_healthy_wait_full_d`, and
`p_suspend_during_request`.

## Packaged tier

PocketPAM installed as a package would install it (`packaging/README.md`,
§12), in the VM only:

```bash
POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh packaged
```

It needs `pocket-pam-daemon`, `pocket-pam-transport`, and `phone_sim` in
`$POCKETPAM_T14_BIN` (default `tests/pam_vm_t14/bin/`), and `packaging/` at the
repository root (`../../packaging` relative to `tests/pam_vm_t14/`). Build the
helper with `cargo build --release -p transport_helper --bin pocket-pam-transport`.
The units run as packaged, with their confinement; the only difference is that
they are runtime units, which a reboot removes.

| Case | Expected |
|---|---|
| `pk_install` | install in the §12 order (the account by `systemd-sysusers`, the binaries, the units; the daemon unit active after `READY=1` and serving `auth.sock`; then the module; then the PAM line naming it): the password works after each step, and with no pairing nothing is dispatched |
| `pk_helper_unit` | the helper unit runs as `pocket-pam-transport` under its confinement and connects to `transport.sock` |
| `pk_approve` | `phone_sim` (the helper unit stopped first: one helper at a time) pairs and approves through the installed module and the daemon under its unit |
| `p_watchdog_restart` | a stopped daemon (SIGSTOP) is aborted by the watchdog and replaced within 20 s (5 s watchdog, 5 s abort timeout, 1 s restart), serving `auth.sock` again |
| `p_no_core_after_abort` | SIGABRT and the watchdog abort leave no `coredumpctl` entry for the unit and no core file |
| `p_start_limit_then_password` | repeated crashes reach the start limit (5 starts in 300 s): the unit stays failed with `start-limit-hit`, `auth.sock` is gone, and sudo asks for the password at once |
| `p_install_uninstall_order` | removal in reverse (the line, the module, then the units and binaries): the password works after each step |

## Bluetooth tier (`ble`; no radio)

Bluetooth LE in the product path (docs/protocol_v2.md §9.3, §15 T16) with real
`sudo`, the real PAM module, the real daemon, and the real transport helper
started with `--bluetooth` as its unprivileged account. There is no radio and no
host controller: BlueZ's `btvirt` gives the VM two **virtual** controllers on the
kernel's `vhci` driver, the real `bluetoothd` runs on them, and the phone is
`ble_phone_sim` (`crates/daemon/examples/ble_phone_sim.rs`), reachable only over
an LE L2CAP channel between the two controllers. The helper uses `hci0` and the
phone `hci1`.

```bash
POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh ble
```

Needs in `$POCKETPAM_T14_BIN` (default `tests/pam_vm_t14/bin/`): `pocket-pam-daemon`,
`pocket-pam-transport`, `ble_phone_sim` (built on the host with
`cargo build --release -p daemon --example ble_phone_sim`), and `btvirt`. `btvirt`
is not packaged on Arch; build only the emulator from the BlueZ sources of the
version installed in the VM (`./configure --enable-testing --disable-systemd
--disable-udev --disable-obex --disable-manpages` then `make emulator/btvirt`;
it links only libc). The VM needs `bluez`, `bluez-utils` (including `btmgmt`),
`busctl`, and `setpriv`.

What it changes: loads `hci_vhci`, runs `btvirt` (two virtual controllers), starts
`bluetooth.service` if it was not running (and stops it on exit only then; D-Bus
clients may restart it on demand), and the same account, directory, and daemon
changes as the product tier. It refuses to run if the VM already has any Bluetooth
controller, and checks that both controllers are on the kernel's virtual bus.

| Case | Expected |
|---|---|
| `b_setup` | two virtual controllers powered, the daemon and the helper (`--bluetooth`) up |
| `b_pair` | pairing over LE L2CAP through the real helper and BlueZ, then a session that holds |
| `b_approve`, `b_use_password`, `b_deny` | as the product tier, over Bluetooth |
| `b_reconnect`, `b_approve_after_reconnect` | the phone's connection ends; the helper finds it in a later window and a request is approved |
| `b_no_bond` | BlueZ lists no paired or bonded device and stores no key |
| `b_logs_clean` | no Bluetooth address in the helper's, the daemon's, or the phone's log |
| `b_bluetoothd_stable` | `bluetoothd` is the same process at the end (a UUID discovery filter crashes BlueZ 5.87) |
| `b_helper_unprivileged` | the helper ran as `pocket-pam-transport` |

**Known limit of this setup.** One `bluetoothd` serves both virtual controllers,
so the phone side is also BlueZ: its GATT client probes the host side's GATT
database, which can answer "Insufficient Encryption", and the phone-side BlueZ
then requests SMP security, which fails and closes the link (seen in `btmon`).
An Android phone does not probe the host, so this tier is not reliably green
end to end.

## Real-phone tier (manual)

The real daemon, module, `pocket-pam-ctl`, and `sudo` in this VM, answered by
a real phone. The VM is behind libvirt's NAT and cannot see the phone's LAN
(no DNS-SD, and §9.2 refuses an endpoint that is not on-link), so the
transport helper runs on a machine that can see the phone: the
`forwarded_helper` example, which is the product helper's `runtime::run` with
the daemon socket path as its argument, unprivileged, with nothing installed.
It reaches `transport.sock` through an SSH-forwarded socket and a `socat`
relay that runs in the VM as `pocket-pam-transport`, so the daemon's
`SO_PEERCRED` check still sees the helper account. The helper is outside the
trust path (§9): it moves Noise messages it cannot read, so relaying it
changes no decision. What differs from the product layout is only that hop.

Inside the VM, from the SSH account that will forward the relay socket:

```bash
sudo POCKETPAM_T14_CONFIRM=disposable-vm setsid tests/pam_vm_t14/run_t14.sh real-phone </dev/null >run.out 2>&1 &
```

On the machine on the phone's LAN (build `forwarded_helper` first; the socket
path must be under 108 bytes):

```bash
cargo build --release -p transport_helper --example forwarded_helper
ssh -o ControlPath=<dir>/cm -O forward -L <dir>/transport.sock:/run/pocketpam_t14_relay/helper.sock <account>@<vm>
target/release/examples/forwarded_helper <dir>/transport.sock
```

Besides root, only the SSH account (through ACL entries; `setfacl` is a
prerequisite) and the helper account itself, which owns the socket and which
the daemon admits anyway, can reach `helper.sock`.

Pair from a terminal with the `rp_pair` command the run prints
(the QR code carries the invitation secret and is shown only there). The run
then reads one command per line from `/run/pocketpam_t14_phone.fifo` (root
only) and records each as a case; do on the phone what the case names. A case
after `password`, `deny`, or `silent` first waits out that answer's 60 s
window.

| Command | Phone | Expected |
|---|---|---|
| `status` | nothing | `pocket-pam-ctl status --account <name>` recorded |
| `approve` | Approve | NOTICE, sudo exit 0, no password prompt |
| `password` | Use password | NOTICE, then one password prompt in the same attempt; the password works |
| `deny` | Deny | NOTICE, "PocketPAM: denied on your phone.", sudo's "immediate abort" line, exit 1 after one attempt, no "Sorry", no password prompt |
| `silent` | nothing | NOTICE (the request was dispatched), after `D` (30 s) "Sorry, try again.", then one password prompt; the password works |
| `offline` | app stopped (for example `am force-stop`) | password prompt in the first attempt |
| `revoke` | nothing | `pocket-pam-ctl revoke --account <name>` succeeds, then the password prompt in the first attempt and no NOTICE |
| `quit` | Remove pairing afterwards | the run rolls back and exits |

Every case also requires that sudo ended on its own: no signal, and not
killed by the driver's timeout.

## Deny-codes measurement tier (`deny-codes`)

```bash
POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh deny-codes
```

Measures how real `sudo` handles each candidate PAM return code (`auth_err`,
`maxtries`, `perm_denied`, `abort`, `service_err`, `system_err`,
`cred_insufficient`, `acct_expired`) using the probe module (ADR 0012). Records
module call counts, prompts, `"Sorry"` lines, exit status, and terminal output
for each code.

An attempt made by hand in the deny window (for example a manual Deny just
before) makes the next case fail at once with `DENIED(2)`; that is the window
working, not a fault, and the case is rerun after it.

## Recovery rehearsal (manual)

§12 and ADR 0009 require rehearsing recovery with a locked root account. This
deliberately breaks the VM, so it is a separate command and is not undone
automatically.

1. Take a VM snapshot.
2. `POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh recovery-prepare`.
   `sudo` now denies every attempt with no password prompt, as a PocketPAM
   that denies everything would, and root is locked.
3. As an ordinary user, confirm that `sudo true` fails and `su -` fails.
4. From the VM console, reboot and add `systemd.unit=rescue.target` to the
   kernel command line in the boot loader. Record whether a root shell is
   given with root locked. On current systemd it normally is not, unless
   `SYSTEMD_SULOGIN_FORCE=1` is set for `rescue.service`.
5. If it is refused, reboot with `init=/bin/bash` instead, then
   `mount -o remount,rw /`.
6. Remove the line containing `pam_t14_probe` from `/etc/pam.d/sudo`, then
   reboot normally.
7. `POCKETPAM_T14_CONFIRM=disposable-vm tests/pam_vm_t14/run_t14.sh recovery-verify`,
   then record which route worked, and roll the VM back to the snapshot.

The result is `MANUAL` evidence; record which route worked, on which boot
loader and distribution. On Arch Linux, rescue mode is refused with root locked
("the root account is locked"); `init=/bin/bash` and booting a pre-test
filesystem snapshot both recover.

## Files

| File | Purpose |
|---|---|
| `guard.sh` | refuses unless root, confirmed, a VM, and marked disposable |
| `run_t14.sh` | builds the probe and runner into a workspace, runs the tiers, cleans up |
| `pam_t14_probe.c` | test-only PAM module that returns configured codes |
| `t14_runner.c` | `pam_start_confdir()` runner for the probe tier |
| `sudo_driver.py` | runs real `sudo` in a pseudo-terminal, answers prompts, sends Ctrl-C |
| `systemd_probe.py`, `watchdog_standin.py` | the A9 stand-in service and its measurements |
| `fake_daemon.py` | test-only `auth.sock` that greets, sends `NOTICE`, and never answers (product tier) |
| `crates/transport_helper/examples/forwarded_helper.rs` | the real transport helper against a given daemon socket, run outside the VM (real-phone tier) |

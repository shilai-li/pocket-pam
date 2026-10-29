#!/usr/bin/env bash
# PocketPAM pilot installation on a Linux host (ADR 0011). Run one
# step at a time, in this order, and check `sudo -k true` after each:
#
#   packaging/host_pilot.sh build                     # as yourself, no sudo
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh check
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh service
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh module
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh line
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh status
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh uninstall
#
# An installed pilot is brought up to a newer build in place, one step at a time,
# checking `sudo -k true` after each (the pairing and the state are kept):
#
#   packaging/host_pilot.sh build                      # as yourself, no sudo
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh upgrade
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh bluetooth      # optional
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh bluetooth-off
#   sudo POCKETPAM_PILOT_CONFIRM=owner-host packaging/host_pilot.sh rollback
#
# `upgrade` replaces the binaries (daemon, helper, ctl), the PAM module (if
# installed), and the systemd unit files, after backing up the previous binaries,
# module, and units to /root/pocketpam-upgrade-<time>/ (mode 0700). It NEVER
# copies /var/lib/pocket-pam (private keys and PSKs stay only in StateDirectory).
# It rolls back automatically if the new daemon does not load every pairing
# record on disk or `ctl status` for your account fails or changes pairing state.
# The PAM line in /etc/pam.d/sudo is not touched by `upgrade`.
# `bluetooth` adds the systemd drop-in that starts the helper with --bluetooth
# (docs/protocol_v2.md §9.3, ADR 0014) and lets its sandbox open Bluetooth
# sockets; `bluetooth-off` removes it. `rollback` restores the newest backup
# without removing an existing Bluetooth drop-in.
#
# `service` installs the helper account, the binaries, and the two units,
# and starts them; `module` adds pam_pocketpam_v3.so; `line` adds the PAM
# line to /etc/pam.d/sudo, last (§12). Keep a root shell open in another
# terminal (`sudo -s`) before `line`. `uninstall` removes everything in the
# reverse order: the line, the module, then the service and its state.
#
# Each step refuses to overwrite anything it did not install, and checks its
# own result. Nothing here runs unless POCKETPAM_PILOT_CONFIRM=owner-host.
set -euo pipefail
umask 022

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
step=${1:-}

LIB=/usr/lib/pocket-pam
CTL=/usr/local/bin/pocket-pam-ctl
UNITS=/etc/systemd/system
SYSUSERS=/etc/sysusers.d/pocket-pam.conf
STATE=/var/lib/pocket-pam
RUN=/run/pocket-pam
HELPER=pocket-pam-transport
DAEMON_UNIT=pocket-pam-daemon.service
HELPER_UNIT=pocket-pam-transport.service
PAM_FILE=/etc/pam.d/sudo
PAM_BACKUP=/etc/pam.d/sudo.before-pocketpam
MODULE_NAME=pam_pocketpam_v3.so
# The §3.7 line: the module decides nothing; an unavailable daemon, an
# unknown user, or a missing module fall through to the password.
PAM_LINE="auth [success=done authinfo_unavail=ignore user_unknown=ignore module_unknown=ignore default=die] $MODULE_NAME"
BUILT=$repo/target/pilot/$MODULE_NAME
ETC_DIR=/etc/pocket-pam
TAILNET_PEERS=$ETC_DIR/tailnet_peers
DROPIN_DIR=$UNITS/$HELPER_UNIT.d
DROPIN=$DROPIN_DIR/bluetooth.conf

say() { printf 'pilot: %s\n' "$*"; }
die() { printf 'pilot: STOP: %s\n' "$*" >&2; exit 1; }

module_dir() {
    local d
    for d in /usr/lib/security /lib/security /usr/lib64/security /usr/lib/*-linux-*/security /lib/*-linux-*/security; do
        if [ -f "$d/pam_unix.so" ]; then
            printf '%s\n' "$d"
            return 0
        fi
    done
    die "no PAM module directory (pam_unix.so not found)"
}

need_root() {
    [ "$(id -u)" = 0 ] || die "run this step with sudo"
    [ "${POCKETPAM_PILOT_CONFIRM:-}" = owner-host ] || die "set POCKETPAM_PILOT_CONFIRM=owner-host (ADR 0011)"
}

has_line() { grep -Eq '^[[:space:]]*auth[[:space:]].*pam_pocketpam' "$PAM_FILE"; }

wait_for() { # seconds, then a command to poll
    local n=$(($1 * 10))
    shift
    while [ "$n" -gt 0 ]; do
        "$@" && return 0
        sleep 0.1
        n=$((n - 1))
    done
    return 1
}

# --- upgrade support -------------------------------------------------------

latest_backup() { ls -dt /root/pocketpam-upgrade-* 2>/dev/null | head -n 1; }

# The number N in the daemon's "ready (N enrollment(s) loaded)" line since $1.
enrollments_since() {
    journalctl -u "$DAEMON_UNIT" --no-pager -o cat --since "$1" 2>/dev/null |
        grep -o 'ready ([0-9]* enrollment' | tail -n 1 | grep -o '[0-9]*'
}

# Replaces a binary atomically: a running process keeps the old file.
put_binary() { # source destination
    install -m 0755 -o root -g root "$1" "$2.new" && mv -f "$2.new" "$2"
}

# Replaces a unit/config file atomically.
put_unit() { # source destination
    install -m 0644 -o root -g root "$1" "$2.new" && mv -f "$2.new" "$2"
}

# Summarizes pairing state for $1 without comparing full prose wording.
ctl_state() { # account
    local out rc=0
    out=$("$CTL" status --account "$1" 2>&1) || rc=$?
    if [ "$rc" != 0 ]; then
        printf 'error:%s\n' "$rc"
    elif printf '%s\n' "$out" | grep -qi 'active pairing'; then
        printf 'active\n'
    elif printf '%s\n' "$out" | grep -qi 'no pairing'; then
        printf 'none\n'
    else
        printf 'other\n'
    fi
}

restart_both() { # leaves the units as they are on disk
    systemctl daemon-reload
    # A daemon that failed to start may have used up the unit's start limit (§2:
    # 5 starts in 300 s); without this the restart after a rollback is refused.
    systemctl reset-failed "$DAEMON_UNIT" "$HELPER_UNIT" 2>/dev/null || true
    systemctl restart "$DAEMON_UNIT"
    wait_for 10 test -S "$RUN/auth.sock" || return 1
    systemctl restart "$HELPER_UNIT"
    sleep 3
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] && [ "$(systemctl is-active "$HELPER_UNIT")" = active ]
}

restore_backup() { # backup directory: restores binaries, module, and units; preserves Bluetooth drop-in
    local bk=$1
    local mdir
    trap - ERR
    put_binary "$bk/lib/pocket-pam-daemon" "$LIB/pocket-pam-daemon"
    put_binary "$bk/lib/pocket-pam-transport" "$LIB/pocket-pam-transport"
    put_binary "$bk/pocket-pam-ctl" "$CTL"
    if [ -f "$bk/pam/$MODULE_NAME" ]; then
        mdir=$(module_dir)
        put_binary "$bk/pam/$MODULE_NAME" "$mdir/$MODULE_NAME"
    fi
    if [ -f "$bk/systemd/$DAEMON_UNIT" ]; then
        put_unit "$bk/systemd/$DAEMON_UNIT" "$UNITS/$DAEMON_UNIT"
    fi
    if [ -f "$bk/systemd/$HELPER_UNIT" ]; then
        put_unit "$bk/systemd/$HELPER_UNIT" "$UNITS/$HELPER_UNIT"
    fi
    if [ -f "$bk/systemd/bluetooth.conf" ] && [ -d "$DROPIN_DIR" ]; then
        put_unit "$bk/systemd/bluetooth.conf" "$DROPIN"
    fi
    restart_both || say "WARNING: the units are not both active after the rollback: journalctl -u $DAEMON_UNIT -u $HELPER_UNIT"
}

case $step in
build)
    [ "$(id -u)" != 0 ] || die "build as yourself, not with sudo"
    (cd "$repo" && cargo build --release -p daemon --bin pocket-pam-daemon --bin pocket-pam-ctl &&
        cargo build --release -p transport_helper --bin pocket-pam-transport)
    mkdir -p "$repo/target/pilot"
    make -C "$repo/pam" clean v3
    install -m 0755 "$repo/pam/$MODULE_NAME" "$BUILT"
    say "built from $(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet || echo ' (with uncommitted changes)'):"
    sha256sum "$repo/target/release/pocket-pam-daemon" "$repo/target/release/pocket-pam-transport" \
        "$repo/target/release/pocket-pam-ctl" "$BUILT"
    ;;

check)
    need_root
    for f in "$repo/target/release/pocket-pam-daemon" "$repo/target/release/pocket-pam-transport" \
        "$repo/target/release/pocket-pam-ctl" "$BUILT"; do
        [ -f "$f" ] || die "$f missing: run '$0 build' first, as yourself"
    done
    [ -f "$PAM_FILE" ] && grep -Eq '^[[:space:]]*auth[[:space:]]' "$PAM_FILE" || die "$PAM_FILE missing or without an auth line"
    ! has_line || die "$PAM_FILE already has a PocketPAM line"
    for f in "$LIB" "$CTL" "$UNITS/$DAEMON_UNIT" "$UNITS/$HELPER_UNIT" "$SYSUSERS" "$STATE" "$RUN" "$PAM_BACKUP" \
        "$(module_dir)/$MODULE_NAME"; do
        [ ! -e "$f" ] || die "$f already exists"
    done
    ! id "$HELPER" >/dev/null 2>&1 || die "account $HELPER already exists"
    snapshot_msg="snapper not installed (make sure you have a system backup/snapshot and recovery media)"
    if command -v snapper >/dev/null; then
        if ! snapper -c root list 2>/dev/null | grep -qi pocketpam; then
            die "no snapper snapshot mentioning PocketPAM: take one first (sudo snapper -c root create --description \"before PocketPAM\")"
        fi
        snapshot_msg="a snapper snapshot exists"
    fi
    say "ready: nothing installed yet, $snapshot_msg, $PAM_FILE is unchanged"
    ;;

service)
    need_root
    for f in "$LIB" "$CTL" "$UNITS/$DAEMON_UNIT" "$UNITS/$HELPER_UNIT" "$SYSUSERS" "$STATE" "$RUN"; do
        [ ! -e "$f" ] || die "$f already exists"
    done
    ! id "$HELPER" >/dev/null 2>&1 || die "account $HELPER already exists"
    install -m 0644 -o root -g root "$repo/packaging/sysusers.d/pocket-pam.conf" "$SYSUSERS"
    systemd-sysusers "$SYSUSERS"
    id "$HELPER" >/dev/null 2>&1 || die "systemd-sysusers did not create $HELPER"
    install -d -m 0755 -o root -g root "$LIB"
    install -m 0755 -o root -g root "$repo/target/release/pocket-pam-daemon" "$LIB/pocket-pam-daemon"
    install -m 0755 -o root -g root "$repo/target/release/pocket-pam-transport" "$LIB/pocket-pam-transport"
    install -m 0755 -o root -g root "$repo/target/release/pocket-pam-ctl" "$CTL"
    install -m 0644 -o root -g root "$repo/packaging/systemd/$DAEMON_UNIT" "$UNITS/$DAEMON_UNIT"
    install -m 0644 -o root -g root "$repo/packaging/systemd/$HELPER_UNIT" "$UNITS/$HELPER_UNIT"
    systemctl daemon-reload
    systemctl enable --now "$DAEMON_UNIT"
    wait_for 10 test -S "$RUN/auth.sock" || die "the daemon did not start: journalctl -u $DAEMON_UNIT"
    systemctl enable --now "$HELPER_UNIT"
    sleep 2
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || die "$DAEMON_UNIT is not active"
    [ "$(systemctl is-active "$HELPER_UNIT")" = active ] || die "$HELPER_UNIT is not active"
    say "service running: $DAEMON_UNIT and $HELPER_UNIT active, $RUN/auth.sock served"
    say "nothing uses it yet: check that 'sudo -k true' still asks for your password"
    ;;

module)
    need_root
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || die "the daemon is not running: run 'service' first"
    dir=$(module_dir)
    [ ! -e "$dir/$MODULE_NAME" ] || die "$dir/$MODULE_NAME already exists"
    install -m 0755 -o root -g root "$BUILT" "$dir/$MODULE_NAME"
    say "module installed: $dir/$MODULE_NAME (nothing loads it yet)"
    say "check that 'sudo -k true' still asks for your password"
    ;;

line)
    need_root
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || die "the daemon is not running"
    [ -f "$(module_dir)/$MODULE_NAME" ] || die "the module is not installed: run 'module' first"
    ! has_line || die "$PAM_FILE already has a PocketPAM line"
    [ ! -e "$PAM_BACKUP" ] || die "$PAM_BACKUP already exists"
    # Warn if the PAM stack contains lockout, environment, or second-factor
    # modules that [success=done ...] placed first would bypass on approval.
    pam_scan_files=("$PAM_FILE")
    for inc in $(awk '/^[[:space:]]*(auth[[:space:]]+(include|substack)|@include)[[:space:]]+/ { print $NF }' "$PAM_FILE"); do
        [ -f "/etc/pam.d/$inc" ] && pam_scan_files+=("/etc/pam.d/$inc")
    done
    short_circuit=$(grep -hoE 'pam_(faillock|env|u2f|google_authenticator|fprintd|oath)\.so' "${pam_scan_files[@]}" 2>/dev/null | sort -u | tr '\n' ' ')
    if [ -n "$short_circuit" ]; then
        say "WARNING: $PAM_FILE (or its included stack) uses: ${short_circuit% }"
        say "WARNING: inserting '[success=done ...]' as the first auth line short-circuits those modules on phone approval."
        say "WARNING: review $PAM_FILE afterwards (keep a root shell open) and reposition the line if your policy requires them."
    fi
    tmp=$PAM_FILE.pocketpam-new
    cleanup_line() { rm -f "$tmp" "$PAM_BACKUP"; }
    trap cleanup_line ERR
    cp -p "$PAM_FILE" "$PAM_BACKUP"
    awk -v line="$PAM_LINE" '
        !done && /^[[:space:]]*auth[[:space:]]/ { print line; done = 1 }
        { print }
        END { if (!done) exit 3 }' "$PAM_BACKUP" >"$tmp"
    chmod --reference="$PAM_BACKUP" "$tmp"
    chown --reference="$PAM_BACKUP" "$tmp"
    # Exactly one line added, nothing else changed.
    if [ "$(grep -vxF "$PAM_LINE" "$tmp" | sha256sum)" != "$(sha256sum <"$PAM_BACKUP")" ]; then
        cleanup_line
        trap - ERR
        die "the new file differs by more than the line; nothing changed"
    fi
    mv -f "$tmp" "$PAM_FILE"
    trap - ERR
    say "PAM line added as the first auth line of $PAM_FILE (backup: $PAM_BACKUP):"
    cat "$PAM_FILE"
    say "with no pairing yet, 'sudo -k true' must still ask for your password at once"
    ;;

upgrade)
    need_root
    for f in "$LIB/pocket-pam-daemon" "$LIB/pocket-pam-transport" "$CTL" "$UNITS/$DAEMON_UNIT" "$UNITS/$HELPER_UNIT"; do
        [ -f "$f" ] || die "$f is missing: there is no installed pilot to upgrade"
    done
    for f in "$repo/target/release/pocket-pam-daemon" "$repo/target/release/pocket-pam-transport" \
        "$repo/target/release/pocket-pam-ctl" "$BUILT" \
        "$repo/packaging/systemd/$DAEMON_UNIT" "$repo/packaging/systemd/$HELPER_UNIT"; do
        [ -f "$f" ] || die "$f missing: run '$0 build' first, as yourself"
    done
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || die "the daemon is not running"
    [ "$(systemctl is-active "$HELPER_UNIT")" = active ] || die "the helper is not running"
    mdir=$(module_dir)
    shim_installed=0
    [ -f "$mdir/$MODULE_NAME" ] && shim_installed=1
    changed=0
    cmp -s "$repo/target/release/pocket-pam-daemon" "$LIB/pocket-pam-daemon" || changed=1
    cmp -s "$repo/target/release/pocket-pam-transport" "$LIB/pocket-pam-transport" || changed=1
    cmp -s "$repo/target/release/pocket-pam-ctl" "$CTL" || changed=1
    cmp -s "$repo/packaging/systemd/$DAEMON_UNIT" "$UNITS/$DAEMON_UNIT" || changed=1
    cmp -s "$repo/packaging/systemd/$HELPER_UNIT" "$UNITS/$HELPER_UNIT" || changed=1
    if [ "$shim_installed" = 1 ]; then
        cmp -s "$BUILT" "$mdir/$MODULE_NAME" || changed=1
    fi
    if [ -f "$DROPIN" ] && [ -f "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" ]; then
        cmp -s "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" "$DROPIN" || changed=1
    fi
    if [ "$changed" = 0 ]; then
        say "already current: nothing to upgrade"
        exit 0
    fi
    # The baseline comes from the disk and from `ctl`, not from the daemon's
    # startup line: a daemon paired while it was running printed "0 loaded" at
    # its start and still holds the pairing.
    before=$(find "$STATE" -maxdepth 1 -name 'enrollment_*.cbor' | wc -l)
    state_before=
    [ -z "${SUDO_USER:-}" ] || state_before=$(ctl_state "$SUDO_USER")
    bk=/root/pocketpam-upgrade-$(date +%Y%m%dT%H%M%S)
    install -d -m 0700 -o root -g root "$bk" "$bk/lib" "$bk/systemd"
    cp -a "$LIB/pocket-pam-daemon" "$LIB/pocket-pam-transport" "$bk/lib/"
    cp -a "$CTL" "$bk/pocket-pam-ctl"
    cp -a "$UNITS/$DAEMON_UNIT" "$UNITS/$HELPER_UNIT" "$bk/systemd/"
    [ -f "$DROPIN" ] && cp -a "$DROPIN" "$bk/systemd/bluetooth.conf"
    if [ "$shim_installed" = 1 ]; then
        install -d -m 0700 -o root -g root "$bk/pam"
        cp -a "$mdir/$MODULE_NAME" "$bk/pam/$MODULE_NAME"
    fi
    (cd "$bk" && find . -type f ! -name MANIFEST -exec sha256sum {} + >MANIFEST)
    say "backup of the old binaries, module, and units (state in $STATE is NOT copied): $bk"
    trap 'say "STOP: a step failed; putting the previous installation back"; restore_backup "$bk"' ERR
    put_binary "$repo/target/release/pocket-pam-ctl" "$CTL"
    put_binary "$repo/target/release/pocket-pam-daemon" "$LIB/pocket-pam-daemon"
    put_binary "$repo/target/release/pocket-pam-transport" "$LIB/pocket-pam-transport"
    put_unit "$repo/packaging/systemd/$DAEMON_UNIT" "$UNITS/$DAEMON_UNIT"
    put_unit "$repo/packaging/systemd/$HELPER_UNIT" "$UNITS/$HELPER_UNIT"
    if [ -f "$DROPIN" ] && [ -f "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" ]; then
        put_unit "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" "$DROPIN"
    fi
    if [ "$shim_installed" = 1 ]; then
        put_binary "$BUILT" "$mdir/$MODULE_NAME"
    fi
    mark=$(date '+%F %T')
    restart_both || { say "STOP: the units did not come up; putting the previous installation back"; restore_backup "$bk"; die "rolled back; see journalctl -u $DAEMON_UNIT"; }
    after=
    wait_for 5 bash -c 'journalctl -u "$1" --no-pager -o cat --since "$2" 2>/dev/null | grep -q "ready ([0-9]* enrollment"' _ "$DAEMON_UNIT" "$mark" || true
    after=$(enrollments_since "$mark" || true)
    state_after=
    [ -z "${SUDO_USER:-}" ] || state_after=$(ctl_state "$SUDO_USER")
    if [ "$after" != "$before" ] || [ "$state_after" != "$state_before" ] || [[ "$state_after" == error:* ]]; then
        say "STOP: the new daemon loaded '${after:-no}' pairing(s) (records on disk: $before) and ctl state is '${state_after:-n/a}' (before: '${state_before:-n/a}'); putting the previous installation back"
        restore_backup "$bk"
        die "rolled back; the state in $STATE was not touched by this script"
    fi
    trap - ERR
    say "upgraded: daemon, helper, ctl, units$([ "$shim_installed" = 1 ] && echo ', and PAM module') updated; daemon loaded $after pairing(s)"
    sha256sum "$LIB/pocket-pam-daemon" "$LIB/pocket-pam-transport" "$CTL" $([ "$shim_installed" = 1 ] && echo "$mdir/$MODULE_NAME")
    say "previous binaries/units backup kept in $bk (remove it when satisfied)"
    say "check that 'sudo -k true' still works: approve on the phone, or use your password"
    ;;

bluetooth)
    need_root
    [ "$(systemctl is-active "$DAEMON_UNIT")" = active ] || die "the daemon is not running"
    [ "$(systemctl is-active "$HELPER_UNIT")" = active ] || die "the helper is not running"
    [ -f "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" ] || die "the drop-in file is missing from the repository"
    [ ! -e "$DROPIN" ] || die "$DROPIN already exists: Bluetooth is already on"
    grep -aq 'usage: pocket-pam-transport \[--bluetooth\]' "$LIB/pocket-pam-transport" ||
        die "the installed helper has no Bluetooth: run 'upgrade' first"
    install -d -m 0755 -o root -g root "$DROPIN_DIR"
    install -m 0644 -o root -g root "$repo/packaging/systemd/pocket-pam-transport-bluetooth.conf" "$DROPIN"
    mark=$(date '+%F %T')
    systemctl daemon-reload
    systemctl restart "$HELPER_UNIT"
    sleep 3
    if [ "$(systemctl is-active "$HELPER_UNIT")" != active ] ||
        ! systemctl show "$HELPER_UNIT" -p ExecStart --value | grep -q -- '--bluetooth' ||
        ! journalctl -u "$HELPER_UNIT" --no-pager -o cat --since "$mark" | grep -q 'connected to the daemon'; then
        say "STOP: the helper did not come up with Bluetooth; removing the drop-in"
        rm -rf "$DROPIN_DIR"
        systemctl daemon-reload
        systemctl restart "$HELPER_UNIT"
        die "the drop-in is removed and the helper restarted without it"
    fi
    say "Bluetooth on: $HELPER_UNIT runs with --bluetooth ($DROPIN)"
    say "the phone side is a switch in the app's Settings; turn it off again with '$0 bluetooth-off'"
    ;;

bluetooth-off)
    need_root
    [ -e "$DROPIN" ] || die "$DROPIN does not exist: Bluetooth is already off"
    rm -rf "$DROPIN_DIR"
    systemctl daemon-reload
    systemctl restart "$HELPER_UNIT"
    sleep 2
    [ "$(systemctl is-active "$HELPER_UNIT")" = active ] || die "$HELPER_UNIT is not active: journalctl -u $HELPER_UNIT"
    say "Bluetooth off: the drop-in is removed and $HELPER_UNIT restarted"
    ;;

rollback)
    need_root
    bk=$(latest_backup)
    [ -n "$bk" ] && [ -f "$bk/MANIFEST" ] || die "no backup in /root/pocketpam-upgrade-*"
    say "restoring previous binaries, module, and units from $bk (the state is not touched)"
    restore_backup "$bk"
    mdir=$(module_dir)
    sha256sum "$LIB/pocket-pam-daemon" "$LIB/pocket-pam-transport" "$CTL" $([ -f "$mdir/$MODULE_NAME" ] && echo "$mdir/$MODULE_NAME")
    say "rolled back: check that 'sudo -k true' works"
    ;;

status)
    need_root
    systemctl --no-pager --lines=0 status "$DAEMON_UNIT" "$HELPER_UNIT" 2>&1 | grep -E '●|Active:' || true
    if has_line; then say "PAM line: present"; else say "PAM line: absent"; fi
    if [ -e "$DROPIN" ]; then say "Bluetooth drop-in: present"; else say "Bluetooth drop-in: absent"; fi
    say "module: $(ls "$(module_dir)/$MODULE_NAME" 2>/dev/null || echo absent)"
    if [ -n "${SUDO_USER:-}" ] && [ -x "$CTL" ]; then
        say "pairing for $SUDO_USER: $("$CTL" status --account "$SUDO_USER" 2>&1 || true)"
    fi
    ;;

uninstall)
    need_root
    # 1. The line: back to the saved file if only the line was added since,
    # otherwise remove the line atomically via temp file + rename.
    if has_line; then
        tmp=$PAM_FILE.pocketpam-new
        if [ -f "$PAM_BACKUP" ] && [ "$(grep -vxF "$PAM_LINE" "$PAM_FILE" | sha256sum)" = "$(sha256sum <"$PAM_BACKUP")" ]; then
            cp -p "$PAM_BACKUP" "$tmp" && mv -f "$tmp" "$PAM_FILE"
        else
            grep -v 'pam_pocketpam' "$PAM_FILE" >"$tmp" || true
            chmod --reference="$PAM_FILE" "$tmp"
            chown --reference="$PAM_FILE" "$tmp"
            mv -f "$tmp" "$PAM_FILE"
        fi
        ! has_line || die "the PAM line is still in $PAM_FILE"
        say "PAM line removed from $PAM_FILE"
    fi
    rm -f "$PAM_BACKUP"
    # 2. The module.
    rm -f "$(module_dir)/$MODULE_NAME"
    # 3. The service, the binaries, the account, the tailnet config, the state
    # (pairing records and host key), and any prior upgrade backups.
    systemctl disable --now "$HELPER_UNIT" "$DAEMON_UNIT" 2>/dev/null || true
    rm -f "$UNITS/$HELPER_UNIT" "$UNITS/$DAEMON_UNIT"
    rm -rf "$DROPIN_DIR"
    systemctl daemon-reload
    systemctl reset-failed "$HELPER_UNIT" "$DAEMON_UNIT" 2>/dev/null || true
    rm -rf "$LIB" "$STATE"
    rm -f "$CTL" "$SYSUSERS" "$TAILNET_PEERS"
    rmdir "$ETC_DIR" 2>/dev/null || true
    for bk in /root/pocketpam-upgrade-*; do
        [ -d "$bk" ] || continue
        if [ -f "$bk/MANIFEST" ]; then
            rm -rf "$bk"
            say "removed upgrade backup $bk"
        else
            say "WARNING: $bk has no MANIFEST; inspect and remove it manually if it came from an older upgrade"
        fi
    done
    if id "$HELPER" >/dev/null 2>&1; then
        userdel "$HELPER" || die "could not remove the account $HELPER"
    fi
    if getent group "$HELPER" >/dev/null; then
        groupdel "$HELPER"
    fi
    say "uninstalled: line, module, service, binaries, account, config, and state removed"
    say "check that 'sudo -k true' asks for your password"
    ;;

*)
    sed -n '2,18p' "$0" >&2
    exit 2
    ;;
esac

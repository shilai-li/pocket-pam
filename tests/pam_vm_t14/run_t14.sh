#!/usr/bin/env bash
# T14 PAM VM lab (docs/protocol_v2.md §15 T14). Read README.md first.
#
# Runs only as root inside a disposable VM that passed guard.sh, and only with
# explicit confirmation for that run. It edits that VM's /etc/pam.d/sudo and
# sudoers.d and adds a throwaway account; never run it anywhere else.
#
#   POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh [probe|sudo|systemd|product|all]
#   POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh recovery-prepare
#   POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh recovery-verify
#   sudo POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh real-phone
#   POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh packaged
#   POCKETPAM_T14_CONFIRM=disposable-vm ./run_t14.sh ble
#
# Prints "T14 <case> <PASS|FAIL|RED|MANUAL> <detail>" per case and keeps a copy
# in /var/tmp/pocketpam_t14_results_<UTC time>.txt. Exit status: 0 all PASS,
# 1 any FAIL, 2 refused, 3 no FAIL but some RED or MANUAL.
set -euo pipefail
# No tracing or auto-export: the throwaway password must not reach stderr or
# a child's environment.
set +o xtrace +o allexport
unset pw
umask 077

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=guard.sh
. "$here/guard.sh"

mode=${1:-all}
case $mode in
    probe | sudo | systemd | product | all | recovery-prepare | recovery-verify | real-phone | packaged | deny-codes | ble) ;;
    *)
        echo "usage: $0 [probe|sudo|systemd|product|all|recovery-prepare|recovery-verify|real-phone|packaged|deny-codes|ble]" >&2
        exit 2
        ;;
esac
t14_guard || exit 2

# One run at a time: two runs would fight over /etc/pam.d/sudo.
exec 9>/run/pocketpam_t14.lock
if ! flock -n 9; then
    echo "t14: refusing: another run holds /run/pocketpam_t14.lock" >&2
    exit 2
fi

# The §3.7 lab line, verbatim.
CONTROL='[success=done authinfo_unavail=ignore user_unknown=ignore module_unknown=ignore default=die]'
TEST_USER=ppamt14
SUDOERS_FILE=/etc/sudoers.d/90-pocketpam-t14
RECOVERY_DIR=/var/lib/pocketpam_t14_recovery
results=/var/tmp/pocketpam_t14_results_$(date -u +%Y%m%dT%H%M%SZ).txt
fails=0
others=0

record() { # case status detail
    printf 'T14 %s %s %s\n' "$1" "$2" "$3" | tee -a "$results"
    case $2 in
        PASS) ;;
        FAIL) fails=$((fails + 1)) ;;
        *) others=$((others + 1)) ;;
    esac
}

build() { # into directory $1
    gcc -Wall -Wextra -Werror -O2 -fPIC -shared -o "$1/pam_t14_probe.so" "$here/pam_t14_probe.c" -lpam
    gcc -Wall -Wextra -Werror -O2 -o "$1/t14_runner" "$here/t14_runner.c" -lpam
}

# Inserts "auth CONTROL <module line>" before the first auth line of the saved
# original and installs the result as /etc/pam.d/sudo.
set_sudo_line() { # original module-and-arguments
    local tmp=/etc/pam.d/sudo.t14new
    awk -v line="auth $CONTROL $2" '
        !done && /^[[:space:]]*auth[[:space:]]/ { print line; done = 1 }
        { print }
        END { if (!done) exit 3 }' "$1" >"$tmp"
    chmod --reference="$1" "$tmp"
    chown --reference="$1" "$tmp"
    mv -f "$tmp" /etc/pam.d/sudo
}

# ---------------------------------------------------------------- recovery
if [ "$mode" = recovery-prepare ]; then
    if [ -e "$RECOVERY_DIR" ]; then
        echo "t14: refusing: $RECOVERY_DIR exists; run recovery-verify or roll the VM back" >&2
        exit 2
    fi
    mkdir -m 0700 "$RECOVERY_DIR"
    build "$RECOVERY_DIR"
    cp -p /etc/pam.d/sudo "$RECOVERY_DIR/sudo.pam.orig"
    passwd -S root >"$RECOVERY_DIR/root_status_before" 2>&1 || true
    # Every sudo attempt is denied with no password prompt, as a PocketPAM
    # that denies everything would; then root is locked (ADR 0009).
    set_sudo_line "$RECOVERY_DIR/sudo.pam.orig" "$RECOVERY_DIR/pam_t14_probe.so tag=recovery seq=auth_err"
    passwd -l root
    cat <<EOF
t14: the VM is now deliberately broken: sudo always denies and root is locked.
Follow "Recovery rehearsal" in $here/README.md from the VM console, then run
  POCKETPAM_T14_CONFIRM=disposable-vm $0 recovery-verify
and roll the VM back to its snapshot afterwards.
EOF
    exit 0
fi

if [ "$mode" = recovery-verify ]; then
    if [ ! -d "$RECOVERY_DIR" ]; then
        echo "t14: refusing: no $RECOVERY_DIR; run recovery-prepare first" >&2
        exit 2
    fi
    if grep -q pam_t14_probe /etc/pam.d/sudo; then
        record recovery_locked_root FAIL "the lab line is still in /etc/pam.d/sudo"
    else
        record recovery_locked_root MANUAL "lab line removed; root status now: $(passwd -S root 2>&1 | awk '{print $2}'); record which route worked (README) and roll the VM back"
    fi
    [ "$fails" -eq 0 ] || exit 1
    exit 3
fi

ws=$(mktemp -d /var/tmp/pocketpam_t14.XXXXXX)
# Each flag is set before the change it undoes, so an interruption between the
# two still rolls back. Undoing something that was never made is harmless.
pam_backup=
made_user=0
made_sudoers=0
made_unit=0
STANDIN_UNIT=pocketpam-t14-standin.service
made_rundir=0
fake_pid=
sudo_ready=0
# Real-daemon product cases (each flag set before its change).
made_helper_user=0
made_state=0
daemon_pid=
phone_pid=
helper_pid=
# Bluetooth tier (each flag set before its change): BlueZ's btvirt on the
# kernel's vhci driver, and bluetooth.service when this run started it.
btvirt_pid=
bt_service_started=0
HELPER_USER=pocket-pam-transport
STATE_DIR=/var/lib/pocket-pam
BIN_DIR=${POCKETPAM_T14_BIN:-$here/bin}
RUNDIR=/run/pocket-pam
AUTH_SOCK=$RUNDIR/auth.sock
# Real-phone tier (each flag set before its change).
made_relay=0
relay_pid=
made_fifo=0
RELAY_DIR=/run/pocketpam_t14_relay
PHONE_FIFO=/run/pocketpam_t14_phone.fifo
# Packaged tier (each flag set before its change).
made_lib=0
made_units=0
made_module=0
module_path=
LIB_DIR=/usr/lib/pocket-pam
UNIT_DIR=/run/systemd/system
DAEMON_UNIT=pocket-pam-daemon.service
HELPER_UNIT=pocket-pam-transport.service

# Stops a background process (or, with "group", its whole process group):
# SIGTERM, up to 5 s, then SIGKILL and up to 5 s more, so cleanup cannot hang
# (Codex RPT-001, CNF-012). A process that is still there (stuck in the
# kernel) is reported, not waited for, and makes the run fail.
stop_failed=0
stop_pid() { # pid [group]
    local target=$1 i
    [ "${2:-}" = group ] && target=-$1
    kill -TERM -- "$target" 2>/dev/null || true
    for i in $(seq 50); do
        kill -0 -- "$target" 2>/dev/null || break
        sleep 0.1
    done
    kill -KILL -- "$target" 2>/dev/null || true
    for i in $(seq 50); do
        kill -0 -- "$target" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 -- "$target" 2>/dev/null; then
        echo "t14: process $1 did not exit after SIGKILL; not waiting for it" >&2
        stop_failed=1
        return 1
    fi
    wait "$1" 2>/dev/null || true # 143 or 137 after the signal; not a failure
}

cleanup() {
    local st=$?
    set +e
    trap '' INT TERM HUP
    if [ -n "$pam_backup" ]; then
        cp -p "$pam_backup" /etc/pam.d/sudo.t14new && mv -f /etc/pam.d/sudo.t14new /etc/pam.d/sudo
        if [ "$(sha256sum </etc/pam.d/sudo)" != "$(sha256sum <"$pam_backup")" ]; then
            echo "t14: /etc/pam.d/sudo NOT restored; the original is kept at $pam_backup.keep" >&2
            cp -p "$pam_backup" "$pam_backup.keep"
            st=1
        fi
    fi
    if [ "$made_sudoers" = 1 ]; then
        rm -f "$SUDOERS_FILE"
        if [ -e "$SUDOERS_FILE" ]; then
            echo "t14: $SUDOERS_FILE NOT removed" >&2
            st=1
        fi
    fi
    if [ "$made_user" = 1 ] && id "$TEST_USER" >/dev/null 2>&1; then
        if ! userdel "$TEST_USER" || id "$TEST_USER" >/dev/null 2>&1; then
            echo "t14: account $TEST_USER NOT removed" >&2
            st=1
        fi
    fi
    if [ -n "$fake_pid" ]; then
        stop_pid "$fake_pid"
        rm -f "$AUTH_SOCK"
    fi
    stop_product_daemon
    stop_virtual_controllers
    stop_relay
    if [ "$made_fifo" = 1 ]; then
        rm -f "$PHONE_FIFO"
        [ ! -e "$PHONE_FIFO" ] || { echo "t14: $PHONE_FIFO NOT removed" >&2; st=1; }
    fi
    if [ "$made_relay" = 1 ] && [ -e "$RELAY_DIR" ]; then
        echo "t14: $RELAY_DIR NOT removed" >&2
        st=1
    fi
    # The packaged tier: the module (the PAM line went first, above), the
    # units, then the binaries; the account and state follow below.
    if [ "$made_module" = 1 ] && [ -n "$module_path" ]; then
        rm -f "$module_path"
        [ ! -e "$module_path" ] || { echo "t14: $module_path NOT removed" >&2; st=1; }
    fi
    if [ "$made_units" = 1 ]; then
        systemctl stop "$HELPER_UNIT" "$DAEMON_UNIT" 2>/dev/null
        rm -f "$UNIT_DIR/$HELPER_UNIT" "$UNIT_DIR/$DAEMON_UNIT"
        systemctl daemon-reload
        systemctl reset-failed "$HELPER_UNIT" "$DAEMON_UNIT" 2>/dev/null
        if [ -e "$UNIT_DIR/$DAEMON_UNIT" ] || [ -e "$UNIT_DIR/$HELPER_UNIT" ]; then
            echo "t14: PocketPAM units NOT removed" >&2
            st=1
        fi
    fi
    if [ "$made_lib" = 1 ]; then
        rm -rf "$LIB_DIR"
        [ ! -e "$LIB_DIR" ] || { echo "t14: $LIB_DIR NOT removed" >&2; st=1; }
    fi
    if [ "$made_state" = 1 ]; then
        rm -rf "$STATE_DIR"
        [ ! -e "$STATE_DIR" ] || { echo "t14: $STATE_DIR NOT removed" >&2; st=1; }
    fi
    if [ "$made_helper_user" = 1 ] && id "$HELPER_USER" >/dev/null 2>&1; then
        # The account is this run's own, so anything left running as it is too.
        pkill -KILL -u "$HELPER_USER" 2>/dev/null || true
        if ! userdel "$HELPER_USER" || id "$HELPER_USER" >/dev/null 2>&1; then
            echo "t14: account $HELPER_USER NOT removed" >&2
            st=1
        fi
    fi
    if [ "$made_rundir" = 1 ] && [ -e "$RUNDIR" ]; then
        # systemd removes it itself when the daemon unit stops.
        rm -f "$RUNDIR"/auth.sock "$RUNDIR"/admin.sock "$RUNDIR"/transport.sock
        rmdir "$RUNDIR" 2>/dev/null || { echo "t14: $RUNDIR NOT removed" >&2; st=1; }
    fi
    # systemd_probe.py removes its unit itself; this covers it being killed.
    if [ "$made_unit" = 1 ] && [ -e "/run/systemd/system/$STANDIN_UNIT" ]; then
        systemctl stop "$STANDIN_UNIT"
        systemctl reset-failed "$STANDIN_UNIT"
        rm -f "/run/systemd/system/$STANDIN_UNIT"
        systemctl daemon-reload
        if [ -e "/run/systemd/system/$STANDIN_UNIT" ]; then
            echo "t14: $STANDIN_UNIT NOT removed" >&2
            st=1
        fi
    fi
    [ "$stop_failed" = 0 ] || st=1
    find "$ws" -mindepth 1 -not -name 'sudo.pam.orig.keep' -delete 2>/dev/null
    rmdir "$ws" 2>/dev/null
    [ "$st" = 1 ] || [ ! -e "$ws" ] || echo "t14: workspace $ws kept" >&2
    echo "t14: results in $results"
    exit "$st"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

chmod 0700 "$ws"
build "$ws"
: >"$ws/empty.so" # not an ELF object: unloadable
printf 'int t14_no_pam_symbols;\n' >"$ws/nosym.c"
gcc -O2 -fPIC -shared -o "$ws/pam_t14_nosym.so" "$ws/nosym.c"
PROBE=$ws/pam_t14_probe.so

# ------------------------------------------------------- probe tier (A6)
# pam_start_confdir() against a service file in the workspace; /etc/pam.d is
# not read. A second probe, tagged "fallback", stands in for the password
# module, so "fallback reached" means the stack fell through to the password.
# want_auth_rc "!0" means any failure code.
probe_case() { # case module seq(or -) want_auth_rc want_fallback note [control]
    local id=$1 module=$2 seq=$3 want_rc=$4 want_fb=$5 note=${6:-} control=${7:-$CONTROL}
    local d=$ws/$id
    mkdir -p "$d/pam.d"
    local shim=$module
    [ "$seq" = - ] || shim="$module tag=shim log=$d/log seq=$seq"
    printf 'auth %s %s\nauth required %s tag=fallback log=%s\n' \
        "$control" "$shim" "$PROBE" "$d/log" >"$d/pam.d/pocketpam-t14"
    local out rc setcred fb=0 rc_ok=0
    out=$("$ws/t14_runner" --confdir "$d/pam.d") || true
    rc=$(sed -n 's/^AUTH_RC=//p' <<<"$out")
    setcred=$(sed -n 's/^SETCRED_RC=//p' <<<"$out")
    grep -q 'tag=fallback fn=auth' "$d/log" 2>/dev/null && fb=1
    if [ "$want_rc" = '!0' ]; then
        [ -n "$rc" ] && [ "$rc" != 0 ] && rc_ok=1
    else
        [ "$rc" = "$want_rc" ] && rc_ok=1
    fi
    local detail="auth_rc=$rc (want $want_rc) fallback=$fb (want $want_fb) setcred_rc=$setcred"
    if [ "$rc_ok" = 1 ] && [ "$fb" = "$want_fb" ] && { [ "$rc" != 0 ] || [ "$setcred" = 0 ]; }; then
        record "$id" PASS "$detail"
    else
        record "$id" FAIL "$detail${note:+; $note}"
    fi
}

tier_probe() {
    # Linux-PAM return codes: 0 success, 6 perm_denied, 7 auth_err.
    probe_case a6_success "$PROBE" success 0 0
    probe_case a6_auth_err "$PROBE" auth_err 7 0
    probe_case a6_authinfo_unavail "$PROBE" authinfo_unavail 0 1
    probe_case a6_user_unknown "$PROBE" user_unknown 0 1
    probe_case a6_other_code_ends_stack "$PROBE" perm_denied 6 0
    probe_case a6_missing_module "$ws/absent/pam_pocketpam.so" - 0 1
    probe_case a6_unloadable_module "$ws/empty.so" - 0 1 \
        "a load failure not reported as PAM_MODULE_UNKNOWN needs the §3.7 recorded exception"
    probe_case a6_missing_symbol "$ws/pam_t14_nosym.so" - 0 1 \
        "a missing symbol not reported as PAM_MODULE_UNKNOWN needs the §3.7 recorded exception"
    # Negative controls: without module_unknown=ignore the same load failures
    # end the stack, so the three cases above pass because of that term.
    local no_mu='[success=done authinfo_unavail=ignore user_unknown=ignore default=die]'
    probe_case a6_control_missing_module_dies "$ws/absent/pam_pocketpam.so" - '!0' 0 "" "$no_mu"
    probe_case a6_control_unloadable_module_dies "$ws/empty.so" - '!0' 0 "" "$no_mu"
    probe_case a6_control_missing_symbol_dies "$ws/pam_t14_nosym.so" - '!0' 0 "" "$no_mu"
}

# ----------------------------------------------- sudo tier (A1, A4, A6, A8)
pw=

jget() { # json key
    python3 -c 'import json, sys; v = json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"
}

le() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a != "" && a + 0 <= b + 0) }'; }

sudo_setup() {
    local p
    for p in sudo setpriv visudo chpasswd useradd userdel python3; do
        command -v "$p" >/dev/null || { record sudo_tier FAIL "prerequisite missing: $p"; return 1; }
    done
    if id "$TEST_USER" >/dev/null 2>&1; then
        record sudo_tier FAIL "account $TEST_USER already exists; refusing to reuse it"
        return 1
    fi
    if [ -e "$SUDOERS_FILE" ]; then
        record sudo_tier FAIL "$SUDOERS_FILE already exists"
        return 1
    fi
    if ! grep -Eq '^[@#]includedir[[:space:]]+/etc/sudoers.d' /etc/sudoers; then
        record sudo_tier FAIL "/etc/sudoers does not include /etc/sudoers.d; not editing it"
        return 1
    fi
    if [ ! -f /etc/pam.d/sudo ] || ! grep -Eq '^[[:space:]]*auth[[:space:]]' /etc/pam.d/sudo; then
        record sudo_tier FAIL "/etc/pam.d/sudo missing or has no auth line"
        return 1
    fi
    # Called in an "||" list, where set -e does not apply: check each step.
    cp -p /etc/pam.d/sudo "$ws/sudo.pam.orig" || { record sudo_tier FAIL "cannot back up /etc/pam.d/sudo"; return 1; }
    pam_backup=$ws/sudo.pam.orig

    made_user=1 # before useradd: an interruption in between still removes it
    useradd -M "$TEST_USER" || { record sudo_tier FAIL "useradd failed"; return 1; }
    pw=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
    if [ "${#pw}" -lt 16 ] || ! printf '%s:%s\n' "$TEST_USER" "$pw" | chpasswd; then
        record sudo_tier FAIL "cannot set the throwaway password"
        return 1
    fi
    if ! printf 'Defaults:%s lecture=never\n%s ALL=(ALL) ALL\n' "$TEST_USER" "$TEST_USER" >"$ws/sudoers" ||
        ! visudo -cqf "$ws/sudoers"; then
        record sudo_tier FAIL "cannot write a valid sudoers file"
        return 1
    fi
    made_sudoers=1 # before install, for the same reason
    if ! install -m 0440 -o root -g root "$ws/sudoers" "$SUDOERS_FILE"; then
        record sudo_tier FAIL "cannot install $SUDOERS_FILE"
        return 1
    fi
}

# Runs `sudo -k true` (or `touch FILE`) as the throwaway account. With a probe
# log, Ctrl-C is sent interrupt_after seconds after the module starts waiting.
run_sudo() { # case max_passwords interrupt_after(or -) timeout [file to touch] [probe log]
    local extra=()
    [ "$3" = - ] || extra=(--interrupt-after "$3")
    [ -z "${5:-}" ] || extra+=(--touch "$5")
    [ -z "${6:-}" ] || extra+=(--interrupt-when "$6")
    python3 "$here/sudo_driver.py" --user "$TEST_USER" --password-fd 3 \
        --max-passwords "$2" --timeout "$4" --transcript "$ws/$1.transcript" "${extra[@]}" \
        3< <(printf '%s' "$pw") || true
}

calls() { grep -c 'fn=auth call=[0-9]* flags=' "$1" 2>/dev/null || true; }

tier_sudo() {
    sudo_setup || return 0
    sudo_ready=1
    local log j tries silent

    tries=$(sudo -V 2>/dev/null | sed -n 's/^Number of tries to enter a password: //p')
    tries=${tries:-3}
    record sudo_version PASS "$(sudo -V | head -n 1); passwd_tries=$tries; $(uname -r)"

    # A1: a denial is retried by sudo; the retry falls back to the password.
    log=$ws/a1_retry.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log state=$ws/a1_retry.state seq=auth_err,authinfo_unavail"
    j=$(run_sudo a1_retry 1 - 60)
    if [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" sorry)" -ge 1 ] &&
        [ "$(jget "$j" prompts)" = 1 ] && [ "$(calls "$log")" = 2 ]; then
        record a1_retry_then_password PASS "shim calls=2, 'Sorry, try again.'=$(jget "$j" sorry), one password prompt, exit 0"
    else
        record a1_retry_then_password FAIL "$j; shim calls=$(calls "$log")"
    fi

    # A1: repeated denials end after passwd_tries with no password prompt.
    log=$ws/a1_tries.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=auth_err"
    j=$(run_sudo a1_tries 0 - 60)
    if [ "$(jget "$j" exit_code)" != 0 ] && [ "$(jget "$j" prompts)" = 0 ] &&
        [ "$(calls "$log")" = "$tries" ]; then
        record a1_tries_exhausted PASS "shim calls=$tries, no password prompt, exit $(jget "$j" exit_code)"
    else
        record a1_tries_exhausted FAIL "$j; shim calls=$(calls "$log") (want $tries)"
    fi

    # A4: NOTICE text shown although sudo sets PAM_SILENT (pam_silent default).
    log=$ws/a4_ignore.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=authinfo_unavail notice=PPAM_T14_NOTICE silent=ignore"
    j=$(run_sudo a4_ignore 1 - 60)
    silent=$(grep -o 'silent=[01]' "$log" | head -n 1 || true)
    if [ "$silent" = silent=1 ] && grep -q 'notice_shown=1' "$log" &&
        grep -q PPAM_T14_NOTICE "$ws/a4_ignore.transcript" && [ "$(jget "$j" exit_code)" = 0 ]; then
        record a4_notice_ignores_silent PASS "sudo passed silent=1 and the notice was visible"
    else
        record a4_notice_ignores_silent FAIL "$j; $silent"
    fi

    # A4 control: the same text is hidden when the module honours PAM_SILENT,
    # which confirms that sudo sets the flag by default.
    log=$ws/a4_honour.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=authinfo_unavail notice=PPAM_T14_NOTICE silent=honour"
    j=$(run_sudo a4_honour 1 - 60)
    silent=$(grep -o 'silent=[01]' "$log" | head -n 1 || true)
    if [ "$silent" = silent=1 ] && grep -q 'notice_shown=0' "$log" &&
        ! grep -q PPAM_T14_NOTICE "$ws/a4_honour.transcript" && [ "$(jget "$j" exit_code)" = 0 ]; then
        record a4_sudo_sets_pam_silent PASS "sudo passed silent=1 and the honouring module showed nothing"
    else
        record a4_sudo_sets_pam_silent FAIL "$j; $silent"
    fi

    # A8 premise of §3.6 rule 8 (measured false as first assumed): sudo calls
    # PAM with SIGINT blocked, so Ctrl-C 1 s into a 20 s wait neither
    # interrupts it (no EINTR) nor ends it. If a later sudo stops blocking
    # SIGINT this case fails, and rule 8 must be re-examined.
    local after ran
    log=$ws/a8_blocked.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=authinfo_unavail wait_ms=20000 on_eintr=retry"
    j=$(run_sudo a8_blocked 1 1 60 "" "$log")
    after=$(jget "$j" exit_after_interrupt)
    if [ -n "$(jget "$j" module_waiting_at)" ] && grep -q 'sigint_blocked=1' "$log" &&
        ! grep -q eintr_after_ms "$log" && grep -Eq 'waited_ms=(19[0-9]{3}|[2-9][0-9]{4})' "$log" &&
        [ "$(jget "$j" signal)" = 2 ]; then
        record a8_sudo_blocks_sigint PASS "SIGINT blocked in PAM ($(grep -o 'sigint=[a-z]*' "$log" | head -n 1) installed), no EINTR, the 20 s wait ran to its end; sudo died from SIGINT ${after} s after Ctrl-C, at its password prompt"
    else
        record a8_sudo_blocks_sigint FAIL "sudo's signal handling differs from the rule 8 premise: $j; $(grep -o 'sigint_blocked=[-0-9]* sigint=[a-z]*' "$log" | head -n 1 || true)"
    fi

    # A8 consequence: Ctrl-C 1 s into a 10 s wait, after which the module
    # returns success (as a phone approval arriving after Ctrl-C would, though
    # no daemon or phone is involved). Passes only if the module really waited
    # and returned success, sudo then died from SIGINT, and the command never ran.
    log=$ws/a8_success.log
    ran=$ws/a8_success.ran
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=success wait_ms=10000"
    j=$(run_sudo a8_success 0 1 60 "$ran" "$log")
    if [ -n "$(jget "$j" module_waiting_at)" ] && grep -q 'waited_ms=.* rc=success' "$log" &&
        [ "$(jget "$j" signal)" = 2 ] && [ ! -e "$ran" ] && [ "$(jget "$j" timed_out)" = False ]; then
        record a8_ctrl_c_then_success_no_command PASS "module waited and returned success; sudo died from SIGINT after $(jget "$j" elapsed) s; the command did not run"
    else
        record a8_ctrl_c_then_success_no_command FAIL "marker exists=$([ -e "$ran" ] && echo yes || echo no); $j"
    fi

    # The rule 8 check: the module looks for a pending SIGINT every 100 ms
    # and ends the attempt; otherwise it would succeed after 30 s. sudo must
    # then end at once without retrying (one module call), prompting, or
    # running the command, whether it exits or is killed by the signal.
    log=$ws/a8_pending.log
    ran=$ws/a8_pending.ran
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=success wait_ms=30000 pending=check"
    j=$(run_sudo a8_pending 0 1 60 "$ran" "$log")
    after=$(jget "$j" exit_after_interrupt)
    if [ -n "$(jget "$j" module_waiting_at)" ] && grep -q 'pending_sigint_after_ms=' "$log" &&
        grep -q 'rc=auth_err' "$log" && [ "$(calls "$log")" = 1 ] && le "$after" 2.0 &&
        [ "$(jget "$j" exit_code)" != 0 ] && [ ! -e "$ran" ] && [ "$(jget "$j" prompts)" = 0 ] &&
        [ "$(jget "$j" sorry)" = 0 ]; then
        record a8_ctrl_c_pending_check PASS "sudo ended ${after} s after Ctrl-C (exit=$(jget "$j" exit_code) signal=$(jget "$j" signal)), one module call, no retry, no prompt, command not run; $(grep -o 'pending_sigint_after_ms=[0-9]*' "$log")"
    else
        record a8_ctrl_c_pending_check FAIL "marker exists=$([ -e "$ran" ] && echo yes || echo no); $j"
    fi

    # Control: the same without Ctrl-C runs the command, so the marker works.
    log=$ws/a8_control.log
    set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=success"
    j=$(run_sudo a8_control 0 - 60 "$ws/a8_control.ran")
    if [ -e "$ws/a8_control.ran" ] && [ "$(jget "$j" exit_code)" = 0 ]; then
        record a8_control_command_runs PASS "without Ctrl-C the command ran (marker created)"
    else
        record a8_control_command_runs FAIL "$j"
    fi

    # A6 under real sudo: the lab line naming a module file that does not exist.
    set_sudo_line "$pam_backup" "$ws/absent/pam_pocketpam.so"
    j=$(run_sudo a6_sudo_missing 1 - 60)
    if [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ]; then
        record a6_sudo_missing_module PASS "password prompt shown and accepted"
    else
        record a6_sudo_missing_module FAIL "$j"
    fi
}

# ------------------------------------------------------- systemd tier (A9)
tier_systemd() {
    local out=$ws/systemd_probe.out rc=0 id st detail want
    made_unit=1 # before the helper can create it
    python3 "$here/systemd_probe.py" >"$out" 2>"$ws/systemd_probe.err" || rc=$?
    while read -r _ id st detail; do
        record "$id" "$st" "$detail"
    done <"$out"
    [ "$rc" = 0 ] || record systemd_tier FAIL "systemd_probe.py exited $rc: $(tail -n 3 "$ws/systemd_probe.err" | tr '\n' ' ')"
    for want in a9_watchdog_abort a9_abort_timeout_kill a9_start_limit a9_no_core a9_cleanup; do
        grep -q "^T14 $want " "$out" || record "$want" FAIL "no result: the helper stopped before this case"
    done
}

# ------------------------------------------------------------- product tier
# The real v3 module is built from pam/ when the sources are present. Cases
# that need the daemon, helper, ctl, or a phone stay RED until those exist;
# README.md gives each case's expected result.

build_v3_module() {
    local src
    for src in "$here/../../pam" "$here/pam"; do
        if [ -f "$src/Makefile" ] && [ -f "$src/ipc_v3.c" ] && [ -f "$src/pam_pocketpam_v3.c" ]; then
            rm -rf "$ws/pam_src"
            cp -a "$src" "$ws/pam_src"
            make -C "$ws/pam_src" clean v3 >/dev/null
            install -m 0755 "$ws/pam_src/pam_pocketpam_v3.so" "$ws/pam_pocketpam_v3.so"
            return
        fi
    done
    return 1
}

# Starts the test daemon (GREETING, NOTICE, then silence) on auth.sock.
start_fake_daemon() { # log
    if [ -e "$AUTH_SOCK" ]; then
        record p_fake_daemon FAIL "$AUTH_SOCK exists; not touching a real daemon"
        return 1
    fi
    # Only a runtime directory this run made (Codex CNF-011).
    if [ -e "$RUNDIR" ] && [ "$made_rundir" != 1 ]; then
        record p_fake_daemon FAIL "$RUNDIR exists; not touching a real daemon's directory"
        return 1
    fi
    if [ ! -d "$RUNDIR" ]; then
        made_rundir=1
        mkdir -m 0755 "$RUNDIR"
    fi
    python3 "$here/fake_daemon.py" "$AUTH_SOCK" "$1" &
    fake_pid=$!
    for _ in $(seq 50); do
        [ -S "$AUTH_SOCK" ] && return 0
        sleep 0.1
    done
    record p_fake_daemon FAIL "the test daemon did not start"
    return 1
}

stop_fake_daemon() {
    if [ -n "$fake_pid" ]; then
        stop_pid "$fake_pid"
        fake_pid=
        rm -f "$AUTH_SOCK"
    fi
}

stop_product_daemon() {
    if [ -n "$phone_pid" ]; then
        stop_pid "$phone_pid"
        phone_pid=
    fi
    if [ -n "$helper_pid" ]; then
        stop_pid "$helper_pid"
        helper_pid=
    fi
    if [ -n "$daemon_pid" ]; then
        stop_pid "$daemon_pid"
        daemon_pid=
    fi
}

# The real daemon (built on the host, copied to $BIN_DIR) on /run/pocket-pam
# with state in /var/lib/pocket-pam. Refuses to touch an existing daemon,
# state, or account.
start_real_daemon() { # case
    [ -x "$BIN_DIR/pocket-pam-daemon" ] || { record "$1" RED "no $BIN_DIR/pocket-pam-daemon (build on the host and copy it in)"; return 1; }
    # Only this run's own runtime directory (an empty one the fake daemon
    # left) and account: the daemon replaces sockets in its directory, and
    # cleanup removes the account's processes (Codex RPT-001).
    if [ -e "$RUNDIR" ] && { [ "$made_rundir" != 1 ] || [ -n "$(ls -A "$RUNDIR")" ]; }; then
        record "$1" FAIL "$RUNDIR exists; not touching a real daemon's sockets"
        return 1
    fi
    [ ! -e "$STATE_DIR" ] || { record "$1" FAIL "$STATE_DIR exists; not touching real state"; return 1; }
    if id "$HELPER_USER" >/dev/null 2>&1; then
        record "$1" FAIL "account $HELPER_USER already exists; refusing to reuse it"
        return 1
    fi
    made_helper_user=1
    useradd --system -M -s /usr/bin/nologin "$HELPER_USER" || { record "$1" FAIL "useradd $HELPER_USER failed"; return 1; }
    install -m 0700 -o root -g root "$BIN_DIR/pocket-pam-daemon" "$ws/pocket-pam-daemon"
    made_rundir=1
    made_state=1
    "$ws/pocket-pam-daemon" 2>"$ws/daemon.log" &
    daemon_pid=$!
    for _ in $(seq 100); do
        [ -S "$AUTH_SOCK" ] && break
        sleep 0.1
    done
    [ -S "$AUTH_SOCK" ] || { record "$1" FAIL "the daemon did not start: $(tail -n 3 "$ws/daemon.log" | tr '\n' ' ')"; return 1; }
}

# The real daemon with phone_sim, a synthetic phone that pairs through
# admin.sock and answers each REQUEST as $ws/policy says.
start_product_daemon() {
    [ -x "$BIN_DIR/phone_sim" ] || { record p_real_daemon RED "no $BIN_DIR/phone_sim (build on the host and copy it in)"; return 1; }
    start_real_daemon p_real_daemon || return 1
    start_phone_sim p_real_daemon || return 1
    record p_real_daemon PASS "real daemon running; phone_sim paired through admin.sock ($(grep -c . "$ws/phone.log") log lines) and holds a ready session"
}

# phone_sim against whichever daemon serves /run/pocket-pam: it pairs through
# admin.sock, then holds a ready session on transport.sock (as the helper
# account) and answers each REQUEST as $ws/policy says.
start_phone_sim() { # case
    install -m 0755 -o root -g root "$BIN_DIR/phone_sim" "$ws/phone_sim"
    echo silent >"$ws/policy"
    chmod 0644 "$ws/policy"
    : >"$ws/phone.log"
    chmod 0666 "$ws/phone.log"
    chmod 0711 "$ws" # phone_sim, once unprivileged, re-reads $ws/policy
    "$ws/phone_sim" "$TEST_USER" "$ws/policy" "$ws/phone.log" 2>>"$ws/phone.log" &
    phone_pid=$!
    for _ in $(seq 200); do
        grep -q "session ready" "$ws/phone.log" && break
        sleep 0.1
    done
    if ! grep -q "session ready" "$ws/phone.log"; then
        record "$1" FAIL "phone_sim did not pair and connect: $(tr '\n' ' ' <"$ws/phone.log"); daemon: $(tail -n 3 "$ws/daemon.log" 2>/dev/null | tr '\n' ' ')"
        return 1
    fi
}

requests() { grep -c "request policy" "$ws/phone.log" 2>/dev/null || true; }

tier_product() {
    local base="no v3 shim module build target (pam/ipc_v3.c is a RED stub)"
    local link="the v3 module did not build"
    local j log ran after
    if ! build_v3_module; then
        record p_daemon_absent RED "$base"
        record p_real_shim_ctrl_c RED "$base"
    else
        base="the v3 module is built"
        if [ "$sudo_ready" = 0 ]; then
            sudo_setup || return 0
            sudo_ready=1
        fi
        # No daemon: the shim finds no auth.sock and falls back (§3.6 rule 1).
        if [ -e "$AUTH_SOCK" ]; then
            record p_daemon_absent FAIL "$AUTH_SOCK exists; not touching a real daemon"
        else
            set_sudo_line "$pam_backup" "$ws/pam_pocketpam_v3.so"
            j=$(run_sudo p_absent 1 - 60)
            if [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ]; then
                record p_daemon_absent PASS "real v3 module, no daemon: password prompt, password accepted"
            else
                record p_daemon_absent FAIL "$j"
            fi
        fi

        # A dispatched request that waits (test daemon: GREETING, NOTICE, then
        # silence). The NOTICE shows despite PAM_SILENT (A4); Ctrl-C 1 s later
        # ends sudo through §3.6 rule 8, with no COMMIT and no command (A8).
        log=$ws/fake_daemon.log
        ran=$ws/p_ctrl_c.ran
        if start_fake_daemon "$log"; then
            set_sudo_line "$pam_backup" "$ws/pam_pocketpam_v3.so"
            j=$(run_sudo p_ctrl_c 0 1 60 "$ran" "$log")
            stop_fake_daemon
            after=$(jget "$j" exit_after_interrupt)
            if grep -q "PocketPAM T14: approve on your phone" "$ws/p_ctrl_c.transcript" &&
                [ -n "$(jget "$j" module_waiting_at)" ] && le "$after" 2.0 &&
                [ "$(jget "$j" prompts)" = 0 ] && [ ! -e "$ran" ] && [ "$(jget "$j" exit_code)" != 0 ] &&
                grep -q " eof$" "$log" && ! grep -q "COMMIT" "$log"; then
                record p_real_shim_ctrl_c PASS "NOTICE shown under pam_silent; sudo ended ${after} s after Ctrl-C (exit=$(jget "$j" exit_code) signal=$(jget "$j" signal)), no prompt, command not run; the daemon saw EOF and no COMMIT"
            else
                record p_real_shim_ctrl_c FAIL "$j; daemon log: $(tr '\n' ' ' <"$log")"
            fi
        fi
    fi
    local real=0 before closes
    if [ -f "$ws/pam_pocketpam_v3.so" ] && start_product_daemon; then
        real=1
        set_sudo_line "$pam_backup" "$ws/pam_pocketpam_v3.so"

        # The phone approves: success with no password prompt, the NOTICE
        # shown, and the phone told approved_used (CLOSE outcome 1).
        echo approve >"$ws/policy"
        before=$(requests)
        j=$(run_sudo p_approve 0 - 60)
        if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 0 ] &&
            grep -q "PocketPAM: confirm this request on your phone" "$ws/p_approve.transcript" &&
            [ "$(requests)" = $((before + 1)) ] && grep -q "close outcome 1" "$ws/phone.log"; then
            record p_approve PASS "phone approved: sudo exit 0, no password prompt, NOTICE shown, CLOSE(approved_used)"
        else
            record p_approve FAIL "$j; phone: $(tail -n 5 "$ws/phone.log" | tr '\n' ' ')"
        fi

        # The phone chooses the password: the prompt follows in the same attempt.
        echo password >"$ws/policy"
        before=$(requests)
        j=$(run_sudo p_use_password 1 - 60)
        if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
            [ "$(jget "$j" sorry)" = 0 ] && [ "$(requests)" = $((before + 1)) ]; then
            record p_use_password PASS "phone chose the password: one prompt in the same attempt, password accepted"
        else
            record p_use_password FAIL "$j"
        fi
        sleep 61 # the password window (W = 60 s) ends before the next case

        # The phone denies (revision 36, ADR 0012): PAM_ABORT, so sudo stops
        # after one attempt; the denial text shows despite PAM_SILENT; no
        # "Sorry", no password prompt.
        echo deny >"$ws/policy"
        before=$(requests)
        closes=$(grep -c "close outcome 3" "$ws/phone.log" || true)
        j=$(run_sudo p_deny 0 - 90)
        if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 1 ] && [ "$(jget "$j" prompts)" = 0 ] &&
            [ "$(jget "$j" sorry)" = 0 ] && denied_once p_deny "PocketPAM: denied on your phone." &&
            [ "$(requests)" = $((before + 1)) ] && [ "$(grep -c "close outcome 3" "$ws/phone.log")" = $((closes + 1)) ]; then
            record p_deny PASS "phone denied: sudo stopped after one attempt (denial text, then sudo's abort line), no 'Sorry', no prompt, one request"
        else
            record p_deny FAIL "$j; requests=$(( $(requests) - before )); $(tr -d '\r' <"$ws/p_deny.transcript" | tr '\n' '|')"
        fi

        # sudo again within W: the deny window refuses it at once, in one
        # attempt, without asking the phone.
        before=$(requests)
        j=$(run_sudo p_deny_window 0 - 30)
        if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 1 ] && [ "$(jget "$j" prompts)" = 0 ] &&
            [ "$(jget "$j" sorry)" = 0 ] && denied_once p_deny_window "denied on your phone in the last minute" no-notice &&
            [ "$(requests)" = "$before" ]; then
            record p_deny_window PASS "sudo within the deny window: refused at once in one attempt ($(jget "$j" elapsed) s), no new request to the phone"
        else
            record p_deny_window FAIL "$j; requests=$(( $(requests) - before )); $(tr -d '\r' <"$ws/p_deny_window.transcript" | tr '\n' '|')"
        fi
        sleep 61 # the deny window ends

        # No answer by D (30 s): AUTH_ERR, then the retry falls back to the
        # password (password window), which works.
        echo silent >"$ws/policy"
        before=$(requests)
        j=$(run_sudo p_no_answer 1 - 120)
        if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
            [ "$(jget "$j" sorry)" -ge 1 ] && [ "$(requests)" = $((before + 1)) ]; then
            record p_no_answer_then_password PASS "no answer by D: 'Sorry, try again.', then one password prompt, password accepted"
        else
            record p_no_answer_then_password FAIL "$j"
        fi
        stop_product_daemon
    fi
    if [ "$real" = 0 ]; then
        record p_approve RED "$link"
        record p_deny RED "$link"
        record p_no_answer_then_password RED "$link"
        record p_use_password RED "$link"
    fi
    record p_actor_stall_other_healthy RED "no test-only hook to stall one actor"
    record p_healthy_wait_full_d RED "not scripted yet"
    record p_start_limit_then_password MANUAL "with the real unit: run the packaged tier"
    record p_no_core_after_abort MANUAL "with the real unit: run the packaged tier"
    record p_install_uninstall_order MANUAL "run the packaged tier"
    record p_suspend_during_request RED "not scripted yet; VM suspend and resume not yet tried"
}

# --------------------------------------------------------- packaged tier
# PocketPAM installed as a package would install it (§12, packaging/): the
# helper account from sysusers.d, the binaries in /usr/lib/pocket-pam, both
# units (as runtime units in /run/systemd/system, gone after a reboot), the
# module in the PAM module directory, and the PAM line last; then removed in
# reverse. The password must work at every step. With the daemon under its
# unit: phone_sim approves through the installed module; a stopped daemon is
# aborted by the watchdog and restarted; SIGABRT leaves no core; and repeated
# crashes reach the start limit, after which sudo uses the password at once.
# Refuses to touch anything already installed.

# The password still works: one prompt, accepted, no "Sorry".
password_ok() { # json
    normal_exit "$1" && [ "$(jget "$1" exit_code)" = 0 ] && [ "$(jget "$1" prompts)" = 1 ] && [ "$(jget "$1" sorry)" = 0 ]
}

unit_prop() { systemctl show -p "$2" --value "$1" 2>/dev/null; }

# No coredumpctl entry for the daemon since $1 (epoch seconds); a failed query
# is not an empty result (as a9_no_core).
no_core_since() { # epoch
    local r out
    command -v coredumpctl >/dev/null || return 0
    out=$(coredumpctl --no-pager --no-legend --since="@$1" list "COREDUMP_UNIT=$DAEMON_UNIT" 2>&1) && r=0 || r=$?
    [ "$r" = 1 ] && printf '%s' "$out" | grep -q "No coredumps found"
}

tier_packaged() {
    local f j src=$here/../../packaging module_dir pid1 pid2 i t0 epoch steps=""
    for f in pocket-pam-daemon pocket-pam-transport phone_sim; do
        [ -x "$BIN_DIR/$f" ] || { record pk_setup RED "no $BIN_DIR/$f (build on the host and copy it in)"; return 0; }
    done
    for f in "systemd/$DAEMON_UNIT" "systemd/$HELPER_UNIT" sysusers.d/pocket-pam.conf; do
        [ -f "$src/$f" ] || { record pk_setup RED "no packaging/$f beside this directory"; return 0; }
    done
    command -v systemd-sysusers >/dev/null || { record pk_setup FAIL "prerequisite missing: systemd-sysusers"; return 0; }
    # Nothing of PocketPAM may be there already.
    for f in "$LIB_DIR" "$UNIT_DIR/$DAEMON_UNIT" "$UNIT_DIR/$HELPER_UNIT" "$RUNDIR" "$STATE_DIR"; do
        [ ! -e "$f" ] || { record pk_setup FAIL "$f exists; not touching an installation"; return 0; }
    done
    if systemctl cat "$DAEMON_UNIT" >/dev/null 2>&1 || systemctl cat "$HELPER_UNIT" >/dev/null 2>&1; then
        record pk_setup FAIL "a PocketPAM unit is already known to systemd"
        return 0
    fi
    if id "$HELPER_USER" >/dev/null 2>&1; then
        record pk_setup FAIL "account $HELPER_USER already exists; refusing to reuse it"
        return 0
    fi
    module_dir=
    for d in /usr/lib/security /lib/security /usr/lib64/security /usr/lib/*-linux-*/security /lib/*-linux-*/security; do
        if [ -f "$d/pam_unix.so" ]; then
            module_dir=$d
            break
        fi
    done
    [ -n "$module_dir" ] || { record pk_setup FAIL "no PAM module directory (pam_unix.so not found)"; return 0; }
    module_path=$module_dir/pam_pocketpam_v3.so
    [ ! -e "$module_path" ] || { record pk_setup FAIL "$module_path exists"; return 0; }
    build_v3_module || { record pk_setup FAIL "the v3 module did not build"; return 0; }
    if [ "$sudo_ready" = 0 ]; then
        sudo_setup || return 0
        sudo_ready=1
    fi

    j=$(run_sudo pk_before 1 - 60)
    password_ok "$j" || { record pk_install FAIL "password before installing: $j"; return 0; }

    # Install 1: the account, the binaries, the units; the daemon starts
    # (Type=notify: active only after READY=1) and serves auth.sock.
    made_helper_user=1
    systemd-sysusers "$src/sysusers.d/pocket-pam.conf" && id "$HELPER_USER" >/dev/null 2>&1 ||
        { record pk_install FAIL "systemd-sysusers did not create $HELPER_USER"; return 0; }
    made_lib=1
    install -d -m 0755 -o root -g root "$LIB_DIR"
    install -m 0755 -o root -g root "$BIN_DIR/pocket-pam-daemon" "$LIB_DIR/pocket-pam-daemon"
    install -m 0755 -o root -g root "$BIN_DIR/pocket-pam-transport" "$LIB_DIR/pocket-pam-transport"
    made_units=1
    install -m 0644 -o root -g root "$src/systemd/$DAEMON_UNIT" "$UNIT_DIR/$DAEMON_UNIT"
    install -m 0644 -o root -g root "$src/systemd/$HELPER_UNIT" "$UNIT_DIR/$HELPER_UNIT"
    systemctl daemon-reload
    made_rundir=1
    made_state=1
    if ! systemctl start "$DAEMON_UNIT" || [ "$(unit_prop "$DAEMON_UNIT" ActiveState)" != active ] || [ ! -S "$AUTH_SOCK" ]; then
        record pk_install FAIL "the daemon unit did not start: $(journalctl -u "$DAEMON_UNIT" -n 5 --no-pager -o cat 2>&1 | tr '\n' ' ')"
        return 0
    fi
    j=$(run_sudo pk_daemon 1 - 60)
    password_ok "$j" || { record pk_install FAIL "password with the daemon installed, before the module: $j"; return 0; }
    steps="daemon unit active (READY=1), auth.sock served"

    # The helper unit starts as its account and connects to transport.sock.
    # Only this invocation's log counts (an earlier run used the same name).
    systemctl start "$HELPER_UNIT" || true # judged below
    helper_log() { journalctl "_SYSTEMD_INVOCATION_ID=$(unit_prop "$HELPER_UNIT" InvocationID)" --no-pager -o cat 2>/dev/null; }
    for i in $(seq 50); do
        helper_log | grep -q "connected to the daemon" && break
        sleep 0.1
    done
    if [ "$(unit_prop "$HELPER_UNIT" ActiveState)" = active ] &&
        [ "$(ps -o uid= -p "$(unit_prop "$HELPER_UNIT" MainPID)" 2>/dev/null | tr -d ' ')" = "$(id -u "$HELPER_USER")" ] &&
        helper_log | grep -q "connected to the daemon"; then
        record pk_helper_unit PASS "helper unit active as $HELPER_USER under its confinement and connected to transport.sock"
    else
        record pk_helper_unit FAIL "state $(unit_prop "$HELPER_UNIT" ActiveState); $(helper_log | tail -n 5 | tr '\n' ' ')"
    fi

    # Install 2: the module file; no PAM line yet.
    made_module=1
    install -m 0755 -o root -g root "$ws/pam_pocketpam_v3.so" "$module_path"
    j=$(run_sudo pk_module 1 - 60)
    password_ok "$j" || { record pk_install FAIL "password with the module installed, before the line: $j"; return 0; }
    steps="$steps; module in $module_dir"

    # Install 3: the PAM line, naming the module as a package would. With no
    # pairing the daemon dispatches nothing: the password at once.
    set_sudo_line "$pam_backup" "pam_pocketpam_v3.so"
    j=$(run_sudo pk_line 1 - 60)
    password_ok "$j" && ! shown_notice pk_line || { record pk_install FAIL "password with the line and no pairing: $j"; return 0; }
    record pk_install PASS "$steps; then the PAM line: the password worked after each step"

    # A synthetic phone (the helper unit makes way: one helper at a time).
    systemctl stop "$HELPER_UNIT" || true
    start_phone_sim pk_approve || return 0
    echo approve >"$ws/policy"
    j=$(run_sudo pk_approve 0 - 60)
    if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 0 ] && shown_notice pk_approve &&
        grep -q "close outcome 1" "$ws/phone.log"; then
        record pk_approve PASS "approved through the installed module and the daemon under its unit: sudo exit 0, no prompt"
    else
        record pk_approve FAIL "$j; phone: $(tail -n 3 "$ws/phone.log" | tr '\n' ' ')"
    fi
    stop_product_daemon # phone_sim only: the daemon belongs to systemd

    # The watchdog: a stopped daemon misses its WATCHDOG=1; within WatchdogSec
    # (5 s) systemd sends SIGABRT (with SIGCONT, so a stopped process gets it;
    # SIGKILL follows after TimeoutAbortSec if needed) and starts it again
    # after RestartSec (1 s): at most about 11 s, 20 s allowed.
    epoch=$(date +%s)
    pid1=$(unit_prop "$DAEMON_UNIT" MainPID)
    t0=$SECONDS
    kill -STOP "$pid1"
    for i in $(seq 300); do
        pid2=$(unit_prop "$DAEMON_UNIT" MainPID)
        [ "$pid2" != "$pid1" ] && [ "$pid2" != 0 ] && [ "$(unit_prop "$DAEMON_UNIT" ActiveState)" = active ] && break
        sleep 0.1
    done
    if [ "$pid2" != "$pid1" ] && [ "$pid2" != 0 ] && [ -S "$AUTH_SOCK" ] && [ $((SECONDS - t0)) -le 20 ]; then
        record p_watchdog_restart PASS "stopped daemon replaced $((SECONDS - t0)) s after SIGSTOP (WatchdogSec=5, then SIGABRT, restart after 1 s), auth.sock served again"
    else
        record p_watchdog_restart FAIL "MainPID $pid1 -> $pid2 after $((SECONDS - t0)) s; $(journalctl -u "$DAEMON_UNIT" -n 4 --no-pager -o cat | tr '\n' ' ')"
    fi

    # SIGABRT to the running daemon: it dies and restarts, and no core is
    # kept (LimitCORE=0, and the daemon makes itself non-dumpable).
    pid1=$(unit_prop "$DAEMON_UNIT" MainPID)
    kill -ABRT "$pid1"
    for i in $(seq 100); do
        pid2=$(unit_prop "$DAEMON_UNIT" MainPID)
        [ "$pid2" != "$pid1" ] && [ "$pid2" != 0 ] && break
        sleep 0.1
    done
    sleep 1
    if [ "$pid2" != "$pid1" ] && no_core_since "$epoch" && ! ls /var/lib/systemd/coredump 2>/dev/null | grep -q pocket-pam; then
        record p_no_core_after_abort PASS "SIGABRT and the watchdog abort left no coredumpctl entry and no core file"
    else
        record p_no_core_after_abort FAIL "restart $pid1 -> $pid2; coredumpctl: $(coredumpctl --no-pager --since="@$epoch" list "COREDUMP_UNIT=$DAEMON_UNIT" 2>&1 | tr '\n' ' ')"
    fi

    # The start limit: 5 starts in 300 s (three so far). Crash it until
    # systemd gives up; then auth.sock is gone and sudo falls back at once.
    for i in $(seq 8); do
        [ "$(unit_prop "$DAEMON_UNIT" Result)" = start-limit-hit ] && break
        pid1=$(unit_prop "$DAEMON_UNIT" MainPID)
        [ "$pid1" != 0 ] && kill -KILL "$pid1"
        sleep 1.5
    done
    j=$(run_sudo pk_start_limit 1 - 60)
    if [ "$(unit_prop "$DAEMON_UNIT" Result)" = start-limit-hit ] && [ "$(unit_prop "$DAEMON_UNIT" ActiveState)" = failed ] &&
        [ ! -e "$AUTH_SOCK" ] && password_ok "$j" && ! shown_notice pk_start_limit; then
        record p_start_limit_then_password PASS "after repeated crashes the unit stays failed (start-limit-hit), auth.sock is gone, and sudo asks for the password at once ($(jget "$j" elapsed) s)"
    else
        record p_start_limit_then_password FAIL "Result=$(unit_prop "$DAEMON_UNIT" Result) ActiveState=$(unit_prop "$DAEMON_UNIT" ActiveState); $j"
    fi
    systemctl reset-failed "$DAEMON_UNIT" || true
    systemctl start "$DAEMON_UNIT" || { record pk_uninstall FAIL "the daemon did not start again"; return 0; }

    # Uninstall in reverse (§12): the line, then the module, then the units
    # and binaries; the password works after each step.
    cp -p "$pam_backup" /etc/pam.d/sudo.t14new && mv -f /etc/pam.d/sudo.t14new /etc/pam.d/sudo
    [ "$(sha256sum </etc/pam.d/sudo)" = "$(sha256sum <"$pam_backup")" ] || { record pk_uninstall FAIL "/etc/pam.d/sudo not restored"; return 0; }
    j=$(run_sudo pk_un_line 1 - 60)
    password_ok "$j" || { record pk_uninstall FAIL "password after removing the line: $j"; return 0; }
    rm -f "$module_path"
    made_module=0
    j=$(run_sudo pk_un_module 1 - 60)
    password_ok "$j" || { record pk_uninstall FAIL "password after removing the module: $j"; return 0; }
    systemctl stop "$HELPER_UNIT" "$DAEMON_UNIT" || true
    rm -f "$UNIT_DIR/$HELPER_UNIT" "$UNIT_DIR/$DAEMON_UNIT"
    systemctl daemon-reload
    systemctl reset-failed "$HELPER_UNIT" "$DAEMON_UNIT" 2>/dev/null || true # gone units are not "failed"
    made_units=0
    rm -rf "$LIB_DIR"
    made_lib=0
    j=$(run_sudo pk_un_units 1 - 60)
    password_ok "$j" || { record pk_uninstall FAIL "password after removing the units: $j"; return 0; }
    record p_install_uninstall_order PASS "installed daemon, helper, module, then the line; removed the line, the module, then the units: the password worked at every step"
}

# ------------------------------------------------------- deny-codes tier
# Measurement for a denial that ends sudo at once (the pilot showed a Deny
# followed by sudo's retries: "Sorry, try again." nine times and "10
# incorrect password attempts", A1). For each candidate PAM code, the probe
# as the shim's §3.7 line returns that code on every call and shows a denial
# NOTICE; real sudo runs once. Recorded: how many times sudo called the
# module, password prompts, "Sorry" lines, the exit status, and what sudo
# printed. Nothing here decides; it records what sudo does with each code.

tier_deny_codes() {
    local code log j out
    if [ "$sudo_ready" = 0 ]; then
        sudo_setup || return 0
        sudo_ready=1
    fi
    note deny_codes_sudo "$(sudo -V | head -n 1); passwd_tries=$(sudo -V 2>/dev/null | sed -n 's/^Number of tries to enter a password: //p')"
    for code in auth_err maxtries perm_denied abort service_err system_err cred_insufficient acct_expired; do
        log=$ws/deny_$code.log
        set_sudo_line "$pam_backup" "$PROBE tag=shim log=$log seq=$code notice=PocketPAM_denied_on_your_phone silent=ignore"
        j=$(run_sudo "deny_$code" 1 - 60)
        out=$(tr -d '\r' <"$ws/deny_$code.transcript" | grep -v '^$' | sort | uniq -c | sed 's/^ *//' | tr '\n' '|')
        note "deny_code_$code" "module calls=$(calls "$log") prompts=$(jget "$j" prompts) sorry=$(jget "$j" sorry) exit=$(jget "$j" exit_code) signal=$(jget "$j" signal) timed_out=$(jget "$j" timed_out) output: $out"
    done
}

# ------------------------------------------------------- real-phone tier
# The real daemon, shim, ctl, and sudo in this VM, answered by a real phone.
# The VM sits behind NAT and cannot see the phone's LAN, so the transport
# helper runs on a machine that can (the forwarded_helper example) and reaches
# transport.sock through an SSH-forwarded socket and a relay that runs here as
# the helper account; the daemon's SO_PEERCRED check therefore still sees
# $HELPER_USER. The helper is outside the trust path (§9): it only moves
# Noise messages, so relaying it changes no decision. Nothing on the machine
# running the helper is installed or reconfigured.
#
# The run stays up until "quit": one command per line on $PHONE_FIFO (root
# only), each recorded as a case with what the phone was asked to do:
#   status | approve | password | deny | silent | offline | revoke | quit
# Pairing is done interactively from a terminal with the ctl command printed at
# start-up (the QR code carries a secret and never goes to a file or log).

note() { printf 'T14 %s - %s\n' "$1" "$2" | tee -a "$results"; }

stop_relay() {
    if [ -n "$relay_pid" ]; then
        # The relay and its per-connection children share its process group.
        stop_pid "$relay_pid" group
        relay_pid=
    fi
    if [ "$made_relay" = 1 ]; then
        rm -rf "$RELAY_DIR"
    fi
}

shown_notice() { grep -q "PocketPAM: confirm this request on your phone" "$ws/$1.transcript"; }

# A denial as revision 36 shows it, in this order: the NOTICE (if the request
# was dispatched; "no-notice" for the deny window), the given text once, then
# sudo's abort line; and nothing about retries (Codex R36-02).
denied_once() { # case text [no-notice]
    local t=$ws/$1.transcript n d a
    [ "$(grep -cF "$2" "$t")" = 1 ] && ! grep -q "incorrect password attempts" "$t" || return 1
    d=$(grep -nF "$2" "$t" | cut -d: -f1)
    a=$(grep -n "immediate abort" "$t" | head -n 1 | cut -d: -f1)
    [ -n "$a" ] && [ "$d" -lt "$a" ] || return 1
    if [ "${3:-}" = no-notice ]; then
        ! shown_notice "$1"
    else
        n=$(grep -n "PocketPAM: confirm this request on your phone" "$t" | head -n 1 | cut -d: -f1)
        [ -n "$n" ] && [ "$n" -lt "$d" ]
    fi
}

# sudo ended on its own: no signal, not killed by the driver's timeout.
normal_exit() { [ -z "$(jget "$1" signal)" ] && [ "$(jget "$1" timed_out)" = False ]; }

tier_real_phone() {
    local ssh_user=${SUDO_USER:-} f cmd j name n=0 window_end=0 socat_bin out
    if [ -z "$ssh_user" ] || [ "$ssh_user" = root ]; then
        record rp_setup FAIL "run through sudo from the SSH account that forwards the relay socket"
        return 0
    fi
    for f in pocket-pam-daemon pocket-pam-ctl; do
        [ -x "$BIN_DIR/$f" ] || { record rp_setup RED "no $BIN_DIR/$f (build on the host and copy it in)"; return 0; }
    done
    socat_bin=$(command -v socat) || { record rp_setup FAIL "prerequisite missing: socat"; return 0; }
    command -v setfacl >/dev/null || { record rp_setup FAIL "prerequisite missing: setfacl"; return 0; }
    [ ! -e "$RELAY_DIR" ] || { record rp_setup FAIL "$RELAY_DIR exists"; return 0; }
    [ ! -e "$PHONE_FIFO" ] || { record rp_setup FAIL "$PHONE_FIFO exists"; return 0; }
    build_v3_module || { record rp_setup FAIL "the v3 module did not build"; return 0; }
    sudo_setup || return 0
    start_real_daemon rp_setup || return 0
    install -m 0700 -o root -g root "$BIN_DIR/pocket-pam-ctl" "$ws/pocket-pam-ctl"
    chmod 0711 "$ws"

    # The relay socket is owned by the helper account, which the relay runs
    # as (and which the daemon admits anyway); besides root, only the SSH
    # account itself reaches it, through ACL entries (Codex RPT-002). The
    # relay gets its own process group, so it stops with its children.
    made_relay=1
    install -d -m 0700 -o "$HELPER_USER" -g "$HELPER_USER" "$RELAY_DIR"
    setfacl -m "u:$ssh_user:x" "$RELAY_DIR" || { record rp_setup FAIL "setfacl on $RELAY_DIR failed"; return 0; }
    setsid setpriv --reuid="$HELPER_USER" --regid="$HELPER_USER" --clear-groups --reset-env -- \
        "$socat_bin" "UNIX-LISTEN:$RELAY_DIR/helper.sock,fork,mode=0600" "UNIX-CONNECT:$RUNDIR/transport.sock" \
        2>>"$ws/relay.log" &
    relay_pid=$!
    for _ in $(seq 50); do
        [ -S "$RELAY_DIR/helper.sock" ] && break
        sleep 0.1
    done
    [ -S "$RELAY_DIR/helper.sock" ] || { record rp_setup FAIL "the relay did not start: $(tr '\n' ' ' <"$ws/relay.log")"; return 0; }
    setfacl -m "u:$ssh_user:rw" "$RELAY_DIR/helper.sock" || { record rp_setup FAIL "setfacl on helper.sock failed"; return 0; }

    made_fifo=1
    mkfifo -m 0600 "$PHONE_FIFO"
    set_sudo_line "$pam_backup" "$ws/pam_pocketpam_v3.so"
    record rp_setup PASS "real daemon, v3 module in /etc/pam.d/sudo, relay at $RELAY_DIR/helper.sock for $ssh_user"
    note rp_pair "from a terminal: ssh -t $ssh_user@<this VM> sudo $ws/pocket-pam-ctl enroll --account $TEST_USER --other-account"
    note rp_commands "one per line to $PHONE_FIFO: status approve password deny silent offline revoke quit"

    exec 8<>"$PHONE_FIFO"
    while read -r -u 8 cmd; do
        case $cmd in
            quit) break ;;
            status)
                out=$("$ws/pocket-pam-ctl" status --account "$TEST_USER" 2>&1) || true
                note rp_status "$(printf '%s' "$out" | tr '\n' ' ')"
                continue
                ;;
            approve | password | deny | silent | offline | revoke) ;;
            *)
                note rp_unknown "ignored command: $(printf '%s' "$cmd" | tr -dc 'a-z' | head -c 20)"
                continue
                ;;
        esac
        if [ "$SECONDS" -lt "$window_end" ]; then
            note rp_wait "waiting $((window_end - SECONDS)) s for the previous answer's window (W = 60 s) to end"
            sleep $((window_end - SECONDS))
        fi
        n=$((n + 1))
        name=rp_${cmd}_$n
        note "$name" "started: the phone is to $cmd"
        case $cmd in
            approve)
                # Approve: sudo runs with no password prompt.
                j=$(run_sudo "$name" 0 - 90)
                if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 0 ] && shown_notice "$name"; then
                    record "$name" PASS "phone approved: sudo exit 0 after $(jget "$j" elapsed) s, NOTICE shown, no password prompt"
                else
                    record "$name" FAIL "$j"
                fi
                ;;
            password)
                # Use password: the prompt follows in the same attempt.
                j=$(run_sudo "$name" 1 - 90)
                if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
                    [ "$(jget "$j" sorry)" = 0 ] && shown_notice "$name"; then
                    record "$name" PASS "phone chose the password: NOTICE, then one prompt in the same attempt after $(jget "$j" elapsed) s, password accepted"
                else
                    record "$name" FAIL "$j"
                fi
                window_end=$((SECONDS + 61))
                ;;
            deny)
                # Deny (revision 36): sudo stops after one attempt with the
                # denial text; no "Sorry", no prompt.
                j=$(run_sudo "$name" 0 - 120)
                if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 1 ] && [ "$(jget "$j" prompts)" = 0 ] &&
                    [ "$(jget "$j" sorry)" = 0 ] && shown_notice "$name" && denied_once "$name" "PocketPAM: denied on your phone."; then
                    record "$name" PASS "phone denied: sudo stopped after $(jget "$j" elapsed) s in one attempt, denial text shown, no password prompt"
                else
                    record "$name" FAIL "$j"
                fi
                window_end=$((SECONDS + 61))
                ;;
            silent)
                # No answer by D (30 s): AUTH_ERR, then the retry falls back
                # to the password.
                j=$(run_sudo "$name" 1 - 150)
                # The NOTICE shows the request was dispatched to the phone.
                if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
                    [ "$(jget "$j" sorry)" -ge 1 ] && le 30 "$(jget "$j" elapsed)" && shown_notice "$name"; then
                    record "$name" PASS "no answer: 'Sorry, try again.', then one password prompt, password accepted ($(jget "$j" elapsed) s)"
                else
                    record "$name" FAIL "$j"
                fi
                window_end=$((SECONDS + 61))
                ;;
            offline | revoke)
                # Phone unreachable (its listener stopped), or the pairing
                # revoked here first: the password prompt in the same attempt.
                if [ "$cmd" = revoke ]; then
                    if ! out=$("$ws/pocket-pam-ctl" revoke --account "$TEST_USER" 2>&1) || [[ $out != Revoked* ]]; then
                        record "$name" FAIL "ctl revoke failed: $(printf '%s' "$out" | tr '\n' ' ')"
                        continue
                    fi
                    note "$name" "ctl revoke: $(printf '%s' "$out" | tr '\n' ' ')"
                fi
                j=$(run_sudo "$name" 1 - 90)
                # After a revoke nothing may be dispatched: no NOTICE.
                if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
                    [ "$(jget "$j" sorry)" = 0 ] && { [ "$cmd" = offline ] || ! shown_notice "$name"; }; then
                    record "$name" PASS "password prompt in the first attempt after $(jget "$j" elapsed) s, password accepted; NOTICE shown: $(shown_notice "$name" && echo yes || echo no)"
                else
                    record "$name" FAIL "$j"
                fi
                ;;
        esac
    done
    exec 8<&-
}

# ----------------------------------------------------------------- ble tier
# Bluetooth LE in the product path (docs/protocol_v2.md §9.3, §15 T16), with no
# radio: BlueZ's btvirt gives the VM two virtual controllers on the kernel's
# vhci driver, the real bluetoothd runs on them, the real daemon and the real
# transport helper (started with --bluetooth, as its unprivileged account) are
# the host side, and ble_phone_sim is the phone, reachable only over an LE L2CAP
# channel between the two controllers. Real sudo and the real PAM module sit on
# top. The helper uses hci0 and the phone hci1.

BT_PHONE_INDEX=1

stop_virtual_controllers() {
    if [ -n "$btvirt_pid" ]; then
        btmgmt -i "hci$BT_PHONE_INDEX" clr-adv </dev/null >/dev/null 2>&1 || true
        stop_pid "$btvirt_pid"
        btvirt_pid=
    fi
    if [ "$bt_service_started" = 1 ]; then
        systemctl stop bluetooth 2>/dev/null
        bt_service_started=0
    fi
}

# Two virtual controllers and bluetoothd on them. Refuses if the VM already has
# a controller of any kind, so that it can only ever use virtual ones.
start_virtual_controllers() { # case
    if [ -n "$(ls -A /sys/class/bluetooth 2>/dev/null)" ]; then
        record "$1" FAIL "this VM already has a Bluetooth controller; the tier uses only virtual ones"
        return 1
    fi
    [ -x "$BIN_DIR/btvirt" ] || { record "$1" RED "no $BIN_DIR/btvirt (BlueZ's emulator: build it from the BlueZ sources on the host and copy it in)"; return 1; }
    if ! command -v btmgmt >/dev/null || ! command -v bluetoothctl >/dev/null || ! command -v busctl >/dev/null || [ ! -x /usr/lib/bluetooth/bluetoothd ]; then
        record "$1" RED "bluez, bluez-utils, or busctl is missing in this VM"
        return 1
    fi
    modprobe hci_vhci || { record "$1" FAIL "the kernel has no hci_vhci"; return 1; }
    install -m 0700 -o root -g root "$BIN_DIR/btvirt" "$ws/btvirt"
    "$ws/btvirt" -L -l2 >"$ws/btvirt.log" 2>&1 &
    btvirt_pid=$!
    local _ h
    for _ in $(seq 100); do
        [ -e /sys/class/bluetooth/hci1 ] && break
        sleep 0.1
    done
    [ -e /sys/class/bluetooth/hci1 ] || { record "$1" FAIL "btvirt made no controllers: $(tr '\n' ' ' <"$ws/btvirt.log")"; return 1; }
    for h in hci0 hci1; do
        case $(readlink -f "/sys/class/bluetooth/$h") in
            /sys/devices/virtual/*) ;;
            *) record "$1" FAIL "$h is not a virtual controller"; return 1 ;;
        esac
    done
    if ! systemctl is-active --quiet bluetooth; then
        bt_service_started=1
        systemctl start bluetooth || { record "$1" FAIL "bluetooth.service did not start"; return 1; }
    fi
    for _ in $(seq 100); do
        busctl get-property org.bluez /org/bluez/hci1 org.bluez.Adapter1 Powered >/dev/null 2>&1 && break
        sleep 0.2
    done
    for h in 0 1; do
        if [ "$(busctl get-property org.bluez "/org/bluez/hci$h" org.bluez.Adapter1 Powered 2>/dev/null)" != "b true" ]; then
            btmgmt -i "hci$h" power on </dev/null >/dev/null 2>&1 || true
        fi
        [ "$(busctl get-property org.bluez "/org/bluez/hci$h" org.bluez.Adapter1 Powered 2>/dev/null)" = "b true" ] ||
            { record "$1" FAIL "virtual controller hci$h is not powered"; return 1; }
    done
}

bt_address() { # adapter index
    busctl get-property org.bluez "/org/bluez/hci$1" org.bluez.Adapter1 Address | sed -n 's/^s "\(.*\)"$/\1/p'
}

# The real helper, as its unprivileged account, with Bluetooth on.
start_ble_helper() { # case
    [ -x "$BIN_DIR/pocket-pam-transport" ] || { record "$1" RED "no $BIN_DIR/pocket-pam-transport (build on the host and copy it in)"; return 1; }
    install -m 0755 -o root -g root "$BIN_DIR/pocket-pam-transport" "$ws/pocket-pam-transport"
    : >"$ws/helper.log"
    chmod 0666 "$ws/helper.log"
    chmod 0711 "$ws"
    setpriv --reuid="$HELPER_USER" --regid="$HELPER_USER" --clear-groups -- "$ws/pocket-pam-transport" --bluetooth 2>>"$ws/helper.log" &
    helper_pid=$!
    local _
    for _ in $(seq 100); do
        grep -q "connected to the daemon" "$ws/helper.log" && return 0
        sleep 0.1
    done
    record "$1" FAIL "the helper did not connect to the daemon: $(tr '\n' ' ' <"$ws/helper.log")"
    return 1
}

# ble_phone_sim pairs through admin.sock, then answers each REQUEST as
# $ws/policy says; it holds a session only while the helper keeps a Bluetooth
# connection to it.
start_ble_phone() { # case
    [ -x "$BIN_DIR/ble_phone_sim" ] || { record "$1" RED "no $BIN_DIR/ble_phone_sim (build on the host and copy it in)"; return 1; }
    install -m 0755 -o root -g root "$BIN_DIR/ble_phone_sim" "$ws/ble_phone_sim"
    echo silent >"$ws/policy"
    chmod 0644 "$ws/policy"
    : >"$ws/phone.log"
    chmod 0666 "$ws/phone.log"
    "$ws/ble_phone_sim" "$TEST_USER" "$ws/policy" "$ws/phone.log" "$BT_PHONE_INDEX" "$(bt_address "$BT_PHONE_INDEX")" 2>>"$ws/phone.log" &
    phone_pid=$!
}

wait_log() { # file pattern seconds [count already seen]
    local n=${4:-0} i
    for i in $(seq $(($3 * 10))); do
        [ "$(grep -c "$2" "$1" 2>/dev/null || true)" -gt "$n" ] && return 0
        sleep 0.1
    done
    return 1
}

# The phone's last event is "session ready" and it is at least 4 s old: the
# session has held, not just formed.
ble_session_stable() {
    local last when
    last=$(grep -E "session ready|connection closed|dropping the connection" "$ws/phone.log" | tail -n 1)
    case $last in *"session ready"*) ;; *) return 1 ;; esac
    when=${last%% *}
    [ $(($(date +%s) - when)) -ge 4 ]
}

wait_ble_session() { # seconds
    local i
    for i in $(seq $(($1 * 2))); do
        ble_session_stable && return 0
        sleep 0.5
    done
    return 1
}

tier_ble() {
    local j before t0 bluetoothd_pid
    if ! build_v3_module; then
        record b_setup RED "the v3 module did not build"
        return 0
    fi
    if [ "$sudo_ready" = 0 ]; then
        sudo_setup || return 0
        sudo_ready=1
    fi
    start_virtual_controllers b_setup || return 0
    bluetoothd_pid=$(systemctl show -p MainPID --value bluetooth)
    start_real_daemon b_setup || return 0
    start_ble_helper b_setup || return 0
    record b_setup PASS "virtual controllers hci0 and hci1 (btvirt), bluetoothd, the real daemon, and the real helper (--bluetooth, account $HELPER_USER) are up"

    # Pairing over Bluetooth, then a ready session: the helper scans (3 s after
    # WANT, 10 s windows), finds the phone's advertisement through BlueZ, opens
    # the LE L2CAP channel, and relays; the second window, 20 s later, carries
    # the mode 1 session.
    start_ble_phone b_pair || return 0
    if wait_log "$ws/phone.log" "paired$" 150 && wait_ble_session 150; then
        record b_pair PASS "paired over LE L2CAP through the real helper and BlueZ, then a ready session ($(grep -c 'connection accepted' "$ws/phone.log") Bluetooth connections so far)"
    else
        record b_pair FAIL "phone: $(tr '\n' ' ' <"$ws/phone.log"); helper: $(tail -n 5 "$ws/helper.log" | tr '\n' ' '); daemon: $(tail -n 3 "$ws/daemon.log" | tr '\n' ' ')"
        return 0
    fi
    set_sudo_line "$pam_backup" "$ws/pam_pocketpam_v3.so"

    echo approve >"$ws/policy"
    before=$(requests)
    j=$(run_sudo b_approve 0 - 60)
    if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 0 ] &&
        grep -q "PocketPAM: confirm this request on your phone" "$ws/b_approve.transcript" &&
        [ "$(requests)" = $((before + 1)) ] && grep -q "close outcome 1" "$ws/phone.log"; then
        record b_approve PASS "the phone approved over Bluetooth: sudo exit 0 in $(jget "$j" elapsed) s, no password prompt, NOTICE shown, CLOSE(approved_used)"
    else
        record b_approve FAIL "$j; phone: $(tail -n 5 "$ws/phone.log" | tr '\n' ' ')"
    fi

    echo password >"$ws/policy"
    before=$(requests)
    j=$(run_sudo b_use_password 1 - 60)
    if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 1 ] &&
        [ "$(jget "$j" sorry)" = 0 ] && [ "$(requests)" = $((before + 1)) ]; then
        record b_use_password PASS "the phone chose the password over Bluetooth: one prompt in the same attempt, password accepted"
    else
        record b_use_password FAIL "$j"
    fi
    sleep 61 # the password window (W = 60 s) ends

    echo deny >"$ws/policy"
    before=$(requests)
    j=$(run_sudo b_deny 0 - 90)
    if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 1 ] && [ "$(jget "$j" prompts)" = 0 ] &&
        [ "$(jget "$j" sorry)" = 0 ] && denied_once b_deny "PocketPAM: denied on your phone." &&
        [ "$(requests)" = $((before + 1)) ]; then
        record b_deny PASS "the phone denied over Bluetooth: sudo stopped after one attempt, no prompt, one request"
    else
        record b_deny FAIL "$j; $(tr -d '\r' <"$ws/b_deny.transcript" | tr '\n' '|')"
    fi
    sleep 61 # the deny window ends

    # The phone leaves range (its connection just ends): the helper finds it
    # again in a later discovery window and the session is back, with no
    # TCP, no bond, and no change on the host.
    echo drop >"$ws/policy"
    if ! wait_log "$ws/phone.log" "dropping the connection" 60; then
        record b_reconnect FAIL "the phone never got a PING to drop the connection on: $(tail -n 4 "$ws/phone.log" | tr '\n' ' ')"
    else
        t0=$(date +%s)
        echo approve >"$ws/policy"
        sleep 1 # the dropped session's last line is older than the check
        if wait_ble_session 120; then
            record b_reconnect PASS "after the connection was dropped the helper found the phone again and the session was ready after $(($(date +%s) - t0)) s"
            before=$(requests)
            j=$(run_sudo b_approve_after_reconnect 0 - 60)
            if normal_exit "$j" && [ "$(jget "$j" exit_code)" = 0 ] && [ "$(jget "$j" prompts)" = 0 ] && [ "$(requests)" = $((before + 1)) ]; then
                record b_approve_after_reconnect PASS "approved over the reconnected Bluetooth session: sudo exit 0, no prompt"
            else
                record b_approve_after_reconnect FAIL "$j"
            fi
        else
            record b_reconnect FAIL "no session within 120 s of the drop: helper: $(tail -n 5 "$ws/helper.log" | tr '\n' ' ')"
        fi
    fi

    # Nothing was bonded, nothing paired, and no address reached the logs (§9.3, §11).
    if [ -z "$(bluetoothctl devices Paired 2>/dev/null)" ] && [ -z "$(bluetoothctl devices Bonded 2>/dev/null)" ] &&
        ! grep -rqE "LongTermKey|LinkKey" /var/lib/bluetooth 2>/dev/null; then
        record b_no_bond PASS "BlueZ lists no paired or bonded device and stores no key"
    else
        record b_no_bond FAIL "paired: $(bluetoothctl devices Paired 2>&1 | tr '\n' ' ')"
    fi
    if ! grep -qE '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}' "$ws/helper.log" "$ws/daemon.log" "$ws/phone.log"; then
        record b_logs_clean PASS "no Bluetooth address in the helper's, the daemon's, or the phone's log ($(cat "$ws/helper.log" "$ws/daemon.log" | grep -c .) helper and daemon lines)"
    else
        record b_logs_clean FAIL "an address is in a log"
    fi
    # BlueZ 5.87 crashes when a client sets a discovery filter with UUIDs and a
    # device advertises a service UUID (src/adapter.c is_filter_match, swapped
    # queue_find arguments): the helper must never set one, and bluetoothd must
    # be the same process at the end as at the start.
    if [ -n "$bluetoothd_pid" ] && [ "$bluetoothd_pid" != 0 ] && [ "$(systemctl show -p MainPID --value bluetooth)" = "$bluetoothd_pid" ]; then
        record b_bluetoothd_stable PASS "bluetoothd (pid $bluetoothd_pid) ran through pairing, sessions, and discovery windows without a crash or restart"
    else
        record b_bluetoothd_stable FAIL "bluetoothd was pid $bluetoothd_pid at the start and is $(systemctl show -p MainPID --value bluetooth) now"
    fi
    if [ "$(ps -o user= -p "$helper_pid" 2>/dev/null | tr -d ' ')" = "$HELPER_USER" ]; then
        record b_helper_unprivileged PASS "the helper ran as $HELPER_USER, not root"
    else
        record b_helper_unprivileged FAIL "helper user: $(ps -o user= -p "$helper_pid" 2>&1)"
    fi
    stop_product_daemon
}

case $mode in
    probe) tier_probe ;;
    sudo) tier_sudo ;;
    systemd) tier_systemd ;;
    product) tier_product ;;
    real-phone) tier_real_phone ;;
    packaged) tier_packaged ;;
    deny-codes) tier_deny_codes ;;
    ble) tier_ble ;;
    all)
        tier_probe
        tier_sudo
        tier_systemd
        tier_product
        record recovery_locked_root MANUAL "run recovery-prepare and follow README.md"
        ;;
esac

if [ "$fails" -gt 0 ]; then
    exit 1
elif [ "$others" -gt 0 ]; then
    exit 3
fi
exit 0

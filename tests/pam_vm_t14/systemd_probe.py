#!/usr/bin/env python3
"""T14 systemd tier: measure assumption A9 with a stand-in service.

Run only by run_t14.sh after its guard passed, as root inside the disposable
VM. It writes one unit, pocketpam-t14-standin.service, under
/run/systemd/system (runtime only, gone after a reboot), with the §2 settings
the product unit is meant to use, and removes it afterwards.

Prints lines "T14 <case> <PASS|FAIL> <detail>". Times are CLOCK_MONOTONIC
seconds; systemd's *TimestampMonotonic values use the same clock.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

UNIT = "pocketpam-t14-standin.service"
UNIT_PATH = f"/run/systemd/system/{UNIT}"
WATCHDOG, ABORT, RESTART, SLACK = 5.0, 5.0, 1.0, 2.0

UNIT_TEXT = """[Unit]
Description=PocketPAM T14 watchdog stand-in (test only)
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=main
ExecStart={python} {standin} {ctl}
WorkingDirectory={wd}
WatchdogSec=5
TimeoutAbortSec=5
Restart=on-failure
RestartSec=1
LimitCORE=0
"""


def refuse(why):
    print(f"T14 systemd_tier REFUSED {why}")
    sys.exit(2)


def guard():
    """The same four checks as guard.sh, repeated here."""
    marker = "/etc/pocketpam-disposable-vm"
    if os.geteuid() != 0:
        refuse("not root")
    if os.environ.get("POCKETPAM_T14_CONFIRM") != "disposable-vm":
        refuse("POCKETPAM_T14_CONFIRM=disposable-vm is not set")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        refuse("not a VM")
    try:
        with open("/etc/machine-id") as f:
            mid = f.read().strip()
        st = os.lstat(marker)
        with open(marker) as f:
            mark = f.read().strip()
    except OSError:
        refuse(f"no /etc/machine-id or no {marker}")
    if not mid or os.path.islink(marker) or not os.path.isfile(marker) or st.st_uid != 0 or mark != mid:
        refuse(f"{marker} is not a root-owned regular file equal to /etc/machine-id")
    if os.environ.get("POCKETPAM_T14_GUARD_OK") != mid:
        refuse("run through run_t14.sh")


def on_signal(signum, _frame):
    # Turn SIGTERM, SIGHUP, and SIGINT into an exception so that main()'s
    # finally block removes the unit.
    raise SystemExit(128 + signum)


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def show():
    props = ["ActiveState", "Result", "MainPID", "NRestarts", "ExecMainStartTimestampMonotonic"]
    out = sh("systemctl", "show", UNIT, *[f"-p{p}" for p in props]).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def wait_for(pred, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        s = show()
        if pred(s):
            return s
        time.sleep(0.2)
    return None


def fresh_start(ctl, block_abort):
    sh("systemctl", "stop", UNIT, check=False)
    sh("systemctl", "reset-failed", UNIT, check=False)
    for name in os.listdir(ctl):
        os.unlink(os.path.join(ctl, name))
    if block_abort:
        open(os.path.join(ctl, "block_abort"), "w").close()
    sh("systemctl", "start", UNIT)
    return wait_for(lambda s: s.get("ActiveState") == "active" and s.get("MainPID", "0") != "0", 15)


def stall(ctl, pid):
    with open(os.path.join(ctl, "stall"), "w") as f:
        f.write(pid + "\n")


def last_feed(ctl, pid):
    with open(os.path.join(ctl, f"last_feed.{pid}")) as f:
        return float(f.read())


def restart_delay(ctl, block_abort):
    s = fresh_start(ctl, block_abort)
    if s is None:
        return None, "stand-in did not become active"
    pid = s["MainPID"]
    stall(ctl, pid)
    new = wait_for(lambda t: t.get("ActiveState") == "active"
                   and t.get("MainPID") not in ("0", pid), 40)
    if new is None:
        return None, "no restart within 40 s"
    started = int(new["ExecMainStartTimestampMonotonic"]) / 1e6
    return started - last_feed(ctl, pid), f"NRestarts={new['NRestarts']}"


def case_delay(name, ctl, block_abort, low, high):
    delay, info = restart_delay(ctl, block_abort)
    if delay is None:
        print(f"T14 {name} FAIL {info}")
    else:
        verdict = "PASS" if low <= delay <= high else "FAIL"
        print(f"T14 {name} {verdict} restart {delay:.2f} s after the last feed "
              f"(expected {low:.1f}-{high:.1f} s); {info}")


def case_start_limit(ctl):
    s = fresh_start(ctl, False)
    if s is None:
        print("T14 a9_start_limit FAIL stand-in did not become active")
        return
    starts = 1
    for _ in range(5):
        pid = s["MainPID"]
        stall(ctl, pid)
        s = wait_for(lambda t: (t.get("ActiveState") == "active"
                                and t.get("MainPID") not in ("0", pid))
                     or t.get("ActiveState") == "failed", 40)
        if s is None:
            print("T14 a9_start_limit FAIL unit neither restarted nor failed within 40 s")
            return
        if s["ActiveState"] == "failed":
            break
        starts += 1
    time.sleep(5)
    s = show()
    manual = sh("systemctl", "start", UNIT, check=False).returncode
    ok = (starts == 5 and s["ActiveState"] == "failed" and s["Result"] == "start-limit-hit"
          and manual != 0)
    print(f"T14 a9_start_limit {'PASS' if ok else 'FAIL'} starts={starts} (expected 5), "
          f"state={s['ActiveState']} result={s['Result']} NRestarts={s['NRestarts']}, "
          f"manual start refused={manual != 0}")


def case_no_core(wd, since_epoch):
    cores = [n for n in os.listdir(wd) if n.startswith("core")]
    detail = f"core_pattern={open('/proc/sys/kernel/core_pattern').read().strip()!r}"
    query_ok = True
    if shutil.which("coredumpctl"):
        r = sh("coredumpctl", "--no-pager", "--no-legend", f"--since=@{since_epoch}",
               "list", f"COREDUMP_UNIT={UNIT}", check=False)
        listed = [line for line in r.stdout.splitlines() if line.strip()]
        # Exit 0 lists entries; "no match" is exit 1 with this message. Any
        # other outcome is a failed query, not an empty result.
        none_found = r.returncode == 1 and "No coredumps found" in r.stderr
        query_ok = (r.returncode == 0 and bool(listed)) or none_found
        detail += (f"; coredumpctl entries={len(listed)}" if query_ok
                   else f"; coredumpctl query failed (exit {r.returncode}: {r.stderr.strip()[:120]!r})")
    else:
        listed = []
        detail += "; coredumpctl not installed (only the working directory was checked)"
    ok = query_ok and not cores and not listed
    print(f"T14 a9_no_core {'PASS' if ok else 'FAIL'} files in working directory={len(cores)}; {detail}")


def main():
    guard()
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, on_signal)
    if os.path.exists(UNIT_PATH):
        refuse(f"{UNIT_PATH} already exists")
    # A root-owned copy, so systemd never executes from a shared folder.
    base = tempfile.mkdtemp(prefix="pocketpam_t14_standin.", dir="/var/tmp")
    standin = os.path.join(base, "watchdog_standin.py")
    shutil.copyfile(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "watchdog_standin.py"), standin)
    ctl = os.path.join(base, "ctl")
    wd = os.path.join(base, "wd")
    os.mkdir(ctl, 0o700)
    os.mkdir(wd, 0o700)
    since = int(time.time()) - 1
    try:
        with open(UNIT_PATH, "w") as f:
            f.write(UNIT_TEXT.format(python=sys.executable, standin=standin, ctl=ctl, wd=wd))
        sh("systemctl", "daemon-reload")
        case_delay("a9_watchdog_abort", ctl, False,
                   WATCHDOG + RESTART - 0.5, WATCHDOG + RESTART + SLACK)
        case_delay("a9_abort_timeout_kill", ctl, True,
                   WATCHDOG + ABORT + RESTART - 0.5, WATCHDOG + ABORT + RESTART + SLACK)
        case_start_limit(ctl)
        case_no_core(wd, since)
    finally:
        # Idempotent; ignore signals so that cleanup itself is not cut short.
        for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(signum, signal.SIG_IGN)
        sh("systemctl", "stop", UNIT, check=False)
        sh("systemctl", "reset-failed", UNIT, check=False)
        if os.path.exists(UNIT_PATH):
            os.unlink(UNIT_PATH)
        sh("systemctl", "daemon-reload", check=False)
        shutil.rmtree(base, ignore_errors=True)
        loaded = sh("systemctl", "show", UNIT, "-pLoadState", check=False).stdout.strip()
        clean = not os.path.exists(UNIT_PATH) and not os.path.exists(base) and loaded == "LoadState=not-found"
        print(f"T14 a9_cleanup {'PASS' if clean else 'FAIL'} unit file removed, {loaded}, "
              f"working files removed={not os.path.exists(base)}")


if __name__ == "__main__":
    main()

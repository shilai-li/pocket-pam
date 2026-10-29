#!/usr/bin/env python3
"""Test-only stand-in for pocket-pam-daemon's systemd behaviour (T14, A9).

systemd_probe.py runs this as a runtime unit under /run/systemd/system inside
the disposable VM. It does what docs/protocol_v2.md §4.1 and §12 say the
daemon does towards systemd: marks itself non-dumpable, reports READY=1, and
feeds the watchdog every 2 s while it is "healthy". It holds no keys and
serves no socket.

Control files in the directory given as argv[1]:
  stall        contains a PID; the instance with that PID stops feeding, as the
               supervisor does when a component is stalled (the loop keeps
               running, so the process is otherwise alive)
  block_abort  if present at start, SIGABRT is blocked, so systemd has to fall
               back to SIGKILL after TimeoutAbortSec
  last_feed.PID  written by this program: CLOCK_MONOTONIC seconds of the last
               feed by the instance with that PID
"""

import ctypes
import os
import signal
import socket
import sys
import time

PR_SET_DUMPABLE = 4


def notify(message):
    addr = os.environ["NOTIFY_SOCKET"]
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(addr)
        s.send(message)


def main():
    ctl = sys.argv[1]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        sys.exit(1)
    if os.path.exists(os.path.join(ctl, "block_abort")):
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGABRT})
    notify(b"READY=1")
    me = str(os.getpid())
    while True:
        try:
            with open(os.path.join(ctl, "stall")) as f:
                stalled = f.read().strip() == me
        except FileNotFoundError:
            stalled = False
        if not stalled:
            notify(b"WATCHDOG=1")
            tmp = os.path.join(ctl, f"last_feed.{me}.tmp")
            with open(tmp, "w") as f:
                f.write(f"{time.monotonic():.6f}\n")
            os.replace(tmp, os.path.join(ctl, f"last_feed.{me}"))
        time.sleep(2)


if __name__ == "__main__":
    main()

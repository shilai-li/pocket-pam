#!/usr/bin/env python3
"""Test-only stand-in for pocket-pam-daemon's auth.sock (T14, VM only).

It serves one IPC v3 attempt per connection the way a daemon does after
dispatch: GREETING, read BEGIN, NOTICE, then nothing, as if the phone had not
answered yet. It never sends PREPARED or RESULT, so it can never approve. It
logs one line per event (no user data beyond the frame types) and records
whether the shim ever sent COMMIT or ABORT and when the connection ended.

Usage (root, inside the guarded VM): fake_daemon.py SOCKET LOG
"""

import os
import socket
import struct
import subprocess
import sys
import time

MAGIC = b"PPAM"
HEADER = 26
NOTICE_TEXT = b"PocketPAM T14: approve on your phone (test daemon, it never approves)"


def frame(ftype, ipc_id, body=b""):
    return MAGIC + bytes([3, ftype]) + b"\0\0" + ipc_id + struct.pack(">H", len(body)) + body


def log(path, line):
    with open(path, "a") as f:
        f.write(f"{time.monotonic():.3f} {line}\n")


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def serve(conn, log_path):
    conn.sendall(frame(0x07, bytes(16)))
    header = read_exact(conn, HEADER)
    if header is None or header[5] != 0x01:
        log(log_path, "no BEGIN")
        return
    body = read_exact(conn, struct.unpack(">H", header[24:26])[0])
    if body is None:
        log(log_path, "short BEGIN")
        return
    ipc_id = header[8:24]
    conn.sendall(frame(0x02, ipc_id, struct.pack(">H", len(NOTICE_TEXT)) + NOTICE_TEXT))
    log(log_path, "wait_start=1 notice_sent")
    while True:
        data = conn.recv(64)
        if not data:
            log(log_path, "eof")
            return
        t = data[5] if len(data) > 5 else None
        log(log_path, {0x04: "COMMIT", 0x05: "ABORT"}.get(t, f"other type {t}"))


def guard():
    """The same four disposable-VM checks as guard.sh and systemd_probe.py."""
    marker = "/etc/pocketpam-disposable-vm"
    if os.geteuid() != 0:
        sys.exit("refusing: must run as root inside the disposable VM")
    if os.environ.get("POCKETPAM_T14_CONFIRM") != "disposable-vm":
        sys.exit("refusing: POCKETPAM_T14_CONFIRM=disposable-vm is not set")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        sys.exit("refusing: systemd-detect-virt --vm found no virtual machine")
    try:
        with open("/etc/machine-id") as f:
            mid = f.read().strip()
        st = os.lstat(marker)
        with open(marker) as f:
            mark = f.read().strip()
    except OSError:
        sys.exit(f"refusing: no /etc/machine-id or no {marker}")
    if not mid or os.path.islink(marker) or not os.path.isfile(marker) or st.st_uid != 0 or mark != mid:
        sys.exit(f"refusing: {marker} is not a root-owned regular file equal to /etc/machine-id")
    if os.environ.get("POCKETPAM_T14_GUARD_OK") != mid:
        sys.exit("refusing: run through run_t14.sh")


def main():
    guard()
    if len(sys.argv) != 3:
        sys.exit("usage: fake_daemon.py SOCKET LOG")
    path, log_path = sys.argv[1], sys.argv[2]
    if os.path.exists(path):
        sys.exit(f"{path} exists; refusing to replace it")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    s.bind(path)
    os.umask(old)
    s.listen(4)
    log(log_path, "listening")
    try:
        while True:
            conn, _ = s.accept()
            with conn:
                serve(conn, log_path)
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()

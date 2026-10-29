#!/usr/bin/env python3
"""Drive one real `sudo -k true` in a pseudo-terminal for the T14 VM lab.

Runs as root inside the disposable VM (run_t14.sh checks that first) and drops
to the lab's throwaway account with setpriv, so sudo sees a normal user at a
terminal. The throwaway password is read from a file descriptor, never from
argv or the environment, and is never written to the transcript or the
summary (sudo does not echo it).

Prints one JSON summary line. Times are seconds on CLOCK_MONOTONIC.
"""

import argparse
import json
import os
import pty
import re
import select
import signal
import time

PROMPT = re.compile(rb"[Pp]assword[^\n]*: ?$")
SORRY = b"Sorry, try again."


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", required=True)
    ap.add_argument("--password-fd", type=int, required=True)
    ap.add_argument("--max-passwords", type=int, default=0)
    ap.add_argument("--interrupt-after", type=float, default=None)
    ap.add_argument("--timeout", type=float, default=90.0)
    ap.add_argument("--transcript", required=True)
    ap.add_argument("--touch", default=None,
                    help="run `sudo -k touch PATH` instead of `sudo -k true`")
    ap.add_argument("--interrupt-when", default=None,
                    help="probe log: count --interrupt-after from the moment the "
                         "module logs that its wait has started")
    args = ap.parse_args()

    with os.fdopen(args.password_fd, "rb") as f:
        password = f.read().strip()

    command = ["touch", args.touch] if args.touch else ["true"]
    argv = ["setpriv", f"--reuid={args.user}", f"--regid={args.user}",
            "--init-groups", "--reset-env", "sudo", "-k", *command]
    start = time.monotonic()
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)

    out = bytearray()
    events = []
    answered = 0
    since_answer = 0
    interrupted_at = None
    killed = False
    status = None
    ready_at = None if args.interrupt_when else 0.0
    while True:
        now = time.monotonic() - start
        if ready_at is None:
            try:
                with open(args.interrupt_when, "rb") as f:
                    if b"wait_start=1" in f.read():
                        ready_at = now
                        events.append(["module_waiting", round(now, 3)])
            except FileNotFoundError:
                pass
        if args.interrupt_after is not None and interrupted_at is None \
                and ready_at is not None and now >= ready_at + args.interrupt_after:
            os.write(fd, b"\x03")
            interrupted_at = now
            events.append(["interrupt", round(now, 3)])
        if now >= args.timeout and not killed:
            os.kill(pid, signal.SIGKILL)
            killed = True
            events.append(["timeout_kill", round(now, 3)])
        ready, _, _ = select.select([fd], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out += chunk
                if PROMPT.search(bytes(out[since_answer:]).rstrip(b"\r\n")):
                    events.append(["prompt", round(time.monotonic() - start, 3)])
                    since_answer = len(out)
                    if answered < args.max_passwords:
                        os.write(fd, password + b"\n")
                        answered += 1
                    else:
                        events.append(["unexpected_prompt_interrupted",
                                       round(time.monotonic() - start, 3)])
                        os.write(fd, b"\x03")
        done, st = os.waitpid(pid, os.WNOHANG)
        if done:
            status = st
            break
    ended = time.monotonic() - start
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    os.close(fd)

    # sudo turns echo off for the password; redact it anyway in case a
    # terminal echoed it.
    text = bytes(out).replace(password, b"<redacted>") if password else bytes(out)
    with open(args.transcript, "wb") as t:
        t.write(text)
    prompts = [e for e in events if e[0] == "prompt"]
    summary = {
        "exit_code": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
        "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
        "elapsed": round(ended, 3),
        "prompts": len(prompts),
        "prompts_after_interrupt": sum(
            1 for e in prompts if interrupted_at is not None and e[1] >= interrupted_at),
        "sorry": text.count(SORRY),
        "interrupted_at": interrupted_at,
        "exit_after_interrupt": (round(ended - interrupted_at, 3)
                                 if interrupted_at is not None else None),
        "timed_out": killed,
        "module_waiting_at": ready_at,
        "events": events,
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()

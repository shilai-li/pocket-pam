#!/usr/bin/env python3
"""Desktop side of the synthetic PocketPAM LAN test link.

Connects to the Android prototype's listener (TCP port 47860), sends synthetic
requests, and verifies the phone's signed decisions. The link is deliberately
unauthenticated and unencrypted ("pocketpam-synthetic-lan-v0"): it measures
connectivity, latency, and Android background behaviour. It never touches PAM or
sudo, and it is not the PocketPAM channel.

Interactive keys: Enter or "r" sends a request, "c" cancels it, "q" quits.
Use --script for unattended runs, e.g. --script "request,wait:5,cancel,quit";
"done" waits until the current request is decided, cancelled, or lost.
Only lengths and verification results are printed, never payloads or signatures.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import hashlib
import json
import re
import secrets
import socket
import sys
import time
from datetime import datetime

DOMAIN_LABEL = "POCKETPAM-SYNTHETIC-UI-TEST-NOT-AN-AUTHORIZATION-V0"
PROTOCOL = "pocketpam-synthetic-lan-v0"
DEFAULT_PORT = 47860
MAX_LINE_BYTES = 4096
_DISALLOWED = re.compile(r"[^A-Za-z0-9._-]")
_PAYLOAD_KEYS = ("request_id", "host", "account", "service", "deadline_ms")


def sanitize_field(value: str) -> str:
    """Reduces a value to the phone's accepted field alphabet (1..64 chars)."""
    cleaned = _DISALLOWED.sub("", value)[:64]
    return cleaned or "unknown"


def new_request_id() -> str:
    return secrets.token_hex(16)


def build_request(req_id: str, host: str, account: str, service: str, deadline_s: int) -> dict:
    return {"t": "request", "id": req_id, "host": host, "account": account,
            "service": service, "deadline_s": deadline_s}


def check_payload(payload: bytes, request: dict) -> str | None:
    """Returns None if the signed payload binds exactly this request, else a reason."""
    try:
        lines = payload.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        return "payload is not UTF-8"
    if not lines or lines[0] != DOMAIN_LABEL:
        return "wrong domain label"
    fields: dict[str, str] = {}
    for line in lines[1:]:
        key, sep, value = line.partition("=")
        if not sep or key not in _PAYLOAD_KEYS or key in fields:
            return f"unexpected payload line for key {key!r}"
        fields[key] = value
    if set(fields) != set(_PAYLOAD_KEYS):
        return "missing payload fields"
    expected = {"request_id": request["id"], "host": request["host"],
                "account": request["account"], "service": request["service"]}
    for key, value in expected.items():
        if fields[key] != value:
            return f"{key} does not match the request"
    if not fields["deadline_ms"].isdigit():
        return "deadline_ms is not an integer"
    return None


def verify_signature(pub_der: bytes, payload: bytes, signature: bytes) -> bool | None:
    """ECDSA P-256/SHA-256 over DER signature; None if cryptography is unavailable."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        return None
    try:
        key = serialization.load_der_public_key(pub_der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            return False
        key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def say(message: str) -> None:
    print(f"{_now()}  {message}", flush=True)


class LinkClient:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.host_name = sanitize_field(socket.gethostname())
        self.account = sanitize_field(getpass.getuser())
        self.writer: asyncio.StreamWriter | None = None
        self.pub_der: bytes | None = None
        self.hello = asyncio.Event()
        self.pending: dict | None = None
        self.ping_seq = 0
        self.ping_sent: dict[int, float] = {}
        self.last_pong = time.monotonic()
        self.stopping = False

    # -- sending --------------------------------------------------------------

    async def send(self, message: dict) -> bool:
        if self.writer is None:
            say("not connected; nothing sent")
            return False
        try:
            self.writer.write((json.dumps(message) + "\n").encode())
            await self.writer.drain()
            return True
        except (ConnectionError, OSError) as e:
            say(f"send failed: {e.__class__.__name__}")
            return False

    async def send_request(self) -> None:
        if self.pending and self.pending["state"] == "waiting":
            say("a request is already waiting; cancel it first")
            return
        req = build_request(new_request_id(), self.host_name, self.account, "sudo",
                            self.args.deadline)
        started = time.monotonic()
        if await self.send(req):
            self.pending = {"req": req, "sent": started, "state": "waiting",
                            "deadline": started + self.args.deadline}
            say(f"request sent ({self.args.deadline} s deadline) id={req['id'][:8]}…")

    async def send_cancel(self, why: str) -> None:
        if not self.pending or self.pending["state"] != "waiting":
            say("no waiting request to cancel")
            return
        self.pending["state"] = why
        await self.send({"t": "cancel", "id": self.pending["req"]["id"]})
        say(f"cancel sent ({why})")

    # -- receiving ------------------------------------------------------------

    def on_message(self, msg: dict) -> None:
        kind = msg.get("t")
        if kind == "hello":
            if msg.get("proto") != PROTOCOL:
                say(f"unexpected protocol label {msg.get('proto')!r}")
            pub = msg.get("pub")
            self.pub_der = base64.b64decode(pub) if isinstance(pub, str) else None
            fp = hashlib.sha256(self.pub_der).hexdigest()[:16] if self.pub_der else "none"
            say(f"phone hello; approval public key sha256 prefix {fp}")
            self.hello.set()
        elif kind == "pong":
            sent = self.ping_sent.pop(msg.get("seq"), None)
            self.last_pong = time.monotonic()
            if sent is not None and self.args.verbose:
                say(f"pong rtt {1000 * (self.last_pong - sent):.0f} ms")
        elif kind == "received":
            if self._is_current(msg):
                say(f"phone received request after {self._ms_since_sent():.0f} ms")
        elif kind == "busy":
            say("phone busy: another request is pending there")
            self._finish("busy")
        elif kind == "error":
            say(f"phone rejected request: {msg.get('reason')}")
            self._finish("error")
        elif kind == "cancelled":
            say(f"phone acknowledged cancel ok={msg.get('ok')}")
        elif kind == "decision":
            self.on_decision(msg)
        else:
            say(f"ignored message type {kind!r}")

    def on_decision(self, msg: dict) -> None:
        if not self.pending or msg.get("id") != self.pending["req"]["id"]:
            say("decision for an unknown request: ignored")
            return
        if self.pending["state"] != "waiting":
            say(f"LATE decision after {self.pending['state']}: ignored")
            return
        elapsed = self._ms_since_sent()
        result = msg.get("result")
        if result == "deny":
            say(f"DENIED on phone after {elapsed:.0f} ms")
            self._finish("denied")
            return
        if result != "confirm":
            say(f"unknown decision {result!r}: treated as failure")
            self._finish("failed")
            return
        try:
            payload = base64.b64decode(msg["payload"], validate=True)
            sig = base64.b64decode(msg["sig"], validate=True)
        except (KeyError, TypeError, ValueError):
            say("confirm without a decodable payload/signature: FAILED")
            self._finish("failed")
            return
        problem = check_payload(payload, self.pending["req"])
        verified = verify_signature(self.pub_der, payload, sig) if self.pub_der else False
        if problem:
            say(f"confirm payload mismatch ({problem}): FAILED")
            self._finish("failed")
        elif verified is None:
            say(f"CONFIRMED after {elapsed:.0f} ms; signature NOT checked (install cryptography)")
            self._finish("confirmed-unverified")
        elif verified:
            say(f"CONFIRMED after {elapsed:.0f} ms; {len(sig)}-byte signature verifies "
                "(synthetic only: no sudo)")
            self._finish("confirmed")
        else:
            say("confirm signature does NOT verify: FAILED")
            self._finish("failed")

    def _is_current(self, msg: dict) -> bool:
        return bool(self.pending) and msg.get("id") == self.pending["req"]["id"]

    def _ms_since_sent(self) -> float:
        return 1000 * (time.monotonic() - self.pending["sent"]) if self.pending else 0.0

    def _finish(self, state: str) -> None:
        if self.pending and self.pending["state"] == "waiting":
            self.pending["state"] = state

    # -- loops ----------------------------------------------------------------

    async def run(self) -> None:
        tasks = [asyncio.create_task(self.connection_loop()),
                 asyncio.create_task(self.watchdog_loop())]
        control = self.script_loop() if self.args.script else self.stdin_loop()
        try:
            await control
        finally:
            self.stopping = True
            for t in tasks:
                t.cancel()
            if self.writer:
                self.writer.close()

    async def connection_loop(self) -> None:
        while not self.stopping:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.args.phone, self.args.port), timeout=5)
            except (OSError, asyncio.TimeoutError) as e:
                say(f"connect to {self.args.phone}:{self.args.port} failed: "
                    f"{e.__class__.__name__}; retrying in 5 s")
                await asyncio.sleep(5)
                continue
            self.writer = writer
            self.last_pong = time.monotonic()
            connected_at = time.monotonic()
            say(f"connected to {self.args.phone}:{self.args.port}")
            pinger = asyncio.create_task(self.ping_loop())
            reason = "closed by phone"
            try:
                while True:
                    line = await reader.readline()
                    if not line:
                        break
                    if len(line) > MAX_LINE_BYTES:
                        reason = "overlong line"
                        break
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        reason = "malformed JSON"
                        break
                    if isinstance(msg, dict):
                        self.on_message(msg)
            except (ConnectionError, OSError) as e:
                reason = e.__class__.__name__
            finally:
                pinger.cancel()
                self.writer = None
                self.hello.clear()
                writer.close()
            say(f"disconnected after {time.monotonic() - connected_at:.0f} s: {reason}")
            if self.pending and self.pending["state"] == "waiting":
                # Mirrors ADR 0003: loss after dispatch ends the attempt; never resend.
                self.pending["state"] = "link-lost"
                say("waiting request ended: link lost after dispatch")
            if not self.stopping:
                await asyncio.sleep(2)

    async def ping_loop(self) -> None:
        while True:
            self.ping_seq += 1
            self.ping_sent[self.ping_seq] = time.monotonic()
            await self.send({"t": "ping", "seq": self.ping_seq})
            await asyncio.sleep(self.args.ping)
            if time.monotonic() - self.last_pong > 3 * self.args.ping:
                say(f"no pong for {time.monotonic() - self.last_pong:.0f} s")

    async def watchdog_loop(self) -> None:
        while True:
            await asyncio.sleep(0.5)
            p = self.pending
            if p and p["state"] == "waiting" and time.monotonic() >= p["deadline"]:
                say("deadline passed without a decision")
                await self.send_cancel("timed-out")

    async def stdin_loop(self) -> None:
        loop = asyncio.get_running_loop()
        say("keys: Enter/r = request, c = cancel, q = quit")
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            cmd = line.strip().lower()
            if line == "" or cmd == "q":
                return
            if cmd in ("", "r"):
                await self.send_request()
            elif cmd == "c":
                await self.send_cancel("cancelled")
            else:
                say("unknown key")

    async def script_loop(self) -> None:
        await asyncio.wait_for(self.hello.wait(), timeout=self.args.connect_timeout)
        for step in (s.strip() for s in self.args.script.split(",") if s.strip()):
            if step == "request":
                await self.send_request()
            elif step == "cancel":
                await self.send_cancel("cancelled")
            elif step.startswith("wait:"):
                await asyncio.sleep(float(step[5:]))
            elif step == "done":
                while self.pending and self.pending["state"] == "waiting":
                    await asyncio.sleep(0.2)
                # Let a cancel acknowledgement arrive before the next step.
                await asyncio.sleep(0.5)
            elif step == "quit":
                return
            else:
                raise SystemExit(f"unknown script step {step!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("phone", help="phone IPv4 address shown in the app")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--deadline", type=int, default=60, help="request deadline in seconds (1-120)")
    parser.add_argument("--ping", type=float, default=15.0, help="ping interval in seconds")
    parser.add_argument("--script", help="comma-separated steps: request, cancel, done, wait:S, quit")
    parser.add_argument("--connect-timeout", type=float, default=30.0,
                        help="seconds to wait for the phone hello in --script mode")
    parser.add_argument("-v", "--verbose", action="store_true", help="print ping round trips")
    args = parser.parse_args()
    if not 1 <= args.deadline <= 120:
        parser.error("--deadline must be 1..120 seconds")
    try:
        asyncio.run(LinkClient(args).run())
    except KeyboardInterrupt:
        pass
    except asyncio.TimeoutError:
        say("phone did not say hello in time")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

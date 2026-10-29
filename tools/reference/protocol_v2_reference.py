"""
PocketPAM protocol v2 reference (docs/protocol_v2.md, revision 44).

A small, dependency-free model of the byte-level rules that every implementation
(C shim, Rust daemon, Kotlin phone) must reproduce. It is the source of the v2
test vectors and is not product code. Covered:

1. IPC v3 frames (§3.2-§3.3): encoding, strict decoding, display sanitizing.
2. The shim's decision rules (§3.4-§3.6) as a pure function over the byte
   stream the daemon sends and how that stream ends (EOF or timeout).
3. Strict canonical CBOR (§6.1), including the text-field rules.
4. Wire message schemas (§6.2), including DECISION padding.
5. Signing inputs, host ID, enrollment code (SAS), approval public key checks,
   and signature rules (§6.3, §7.3).
6. The enrollment QR payload (§7.3).
7. Admin socket frames (§7.2).
8. Transport helper frames (§9.1).
9. Bluetooth LE advertisement and PSM encoding (§9.3).
10. Tailnet address rule and peer file parsing (§9.4).

P-256 arithmetic and ECDSA verification are reused from the v1 reference.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pocketpam_reference as v1  # noqa: E402

# ==============================================================================
# 1. IPC v3 frames
# ==============================================================================

MAGIC = b"PPAM"
VERSION = 0x03
HEADER_LEN = 26
ZERO_ID = bytes(16)

BEGIN = 0x01
NOTICE = 0x02
PREPARED = 0x03
COMMIT = 0x04
ABORT = 0x05
RESULT = 0x06
GREETING = 0x07

FRAME_NAMES = {
    BEGIN: "BEGIN", NOTICE: "NOTICE", PREPARED: "PREPARED", COMMIT: "COMMIT",
    ABORT: "ABORT", RESULT: "RESULT", GREETING: "GREETING",
}
DAEMON_TO_SHIM = {GREETING, NOTICE, PREPARED, RESULT}
SHIM_TO_DAEMON = {BEGIN, COMMIT, ABORT}
MAX_BODY = {GREETING: 0, BEGIN: 582, NOTICE: 258, PREPARED: 0, COMMIT: 0, ABORT: 0, RESULT: 260}
MAX_FRAME = HEADER_LEN + max(MAX_BODY.values())  # 608

APPROVED = 0x00
DENIED = 0x01
NOT_DISPATCHED = 0x02
NO_ENROLLMENT = 0x03
INTERNAL_ERROR = 0x04
FAILED_AFTER_DISPATCH = 0x05
USER_CHOSE_PASSWORD = 0x06

PAM_SUCCESS = "PAM_SUCCESS"
PAM_AUTH_ERR = "PAM_AUTH_ERR"
# A valid DENIED (revision 36, ADR 0012): sudo does not retry it.
PAM_ABORT = "PAM_ABORT"
PAM_AUTHINFO_UNAVAIL = "PAM_AUTHINFO_UNAVAIL"
PAM_USER_UNKNOWN = "PAM_USER_UNKNOWN"

# Error classes shared by all implementations' vector tests.
E_TRUNCATED = "truncated"
E_BAD_MAGIC = "bad_magic"
E_BAD_VERSION = "bad_version"
E_BAD_TYPE = "bad_type"
E_BAD_FLAGS = "bad_flags"
E_BAD_IPC_ID = "bad_ipc_id"
E_BODY_TOO_LONG = "body_too_long"
E_BAD_LENGTH = "bad_length"
E_BAD_FIELD_LENGTH = "bad_field_length"
E_BAD_UTF8 = "bad_utf8"
E_BAD_CHARACTERS = "bad_characters"


class IpcError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass
class Frame:
    type: int
    ipc_id: bytes
    user: Optional[bytes] = None
    service: Optional[bytes] = None
    ruser: Optional[bytes] = None
    status: Optional[int] = None
    reason: Optional[int] = None
    msg: Optional[bytes] = None


def _is_identity_char_ok(cp: int) -> bool:
    """§3.3: user, service, ruser contain no C0, DEL, or C1 characters."""
    return not (cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F)


def validate_identity_field(value: bytes, min_len: int, max_len: int) -> None:
    if not (min_len <= len(value) <= max_len):
        raise IpcError(E_BAD_FIELD_LENGTH, f"length {len(value)} not in {min_len}..{max_len}")
    try:
        text = value.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise IpcError(E_BAD_UTF8, str(e)) from None
    for ch in text:
        if not _is_identity_char_ok(ord(ch)):
            raise IpcError(E_BAD_CHARACTERS, f"U+{ord(ch):04X}")


def _validate_msg(msg: bytes) -> None:
    if len(msg) > 256:
        raise IpcError(E_BAD_FIELD_LENGTH, f"msg length {len(msg)} > 256")
    try:
        msg.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise IpcError(E_BAD_UTF8, str(e)) from None


def encode_frame(ftype: int, ipc_id: bytes, body: bytes = b"", *, version: int = VERSION,
                 flags: int = 0, magic: bytes = MAGIC) -> bytes:
    """Raw frame builder. The generator also uses it to build invalid frames."""
    assert len(ipc_id) == 16
    return magic + bytes([version, ftype]) + struct.pack(">H", flags) + ipc_id + struct.pack(">H", len(body)) + body


def encode_greeting() -> bytes:
    return encode_frame(GREETING, ZERO_ID)


def shim_ruser_field(ruser: Optional[bytes]) -> bytes:
    """§3.6 rule 1: an invalid PAM_RUSER is sent as length 0."""
    if not ruser:
        return b""
    try:
        validate_identity_field(ruser, 1, 256)
    except IpcError:
        return b""
    return ruser


def encode_begin(ipc_id: bytes, user: bytes, service: bytes, ruser: Optional[bytes]) -> bytes:
    """Shim-side BEGIN. Raises IpcError for a user or service the shim must refuse
    before writing (then the shim returns PAM_AUTHINFO_UNAVAIL)."""
    if ipc_id == ZERO_ID or len(ipc_id) != 16:
        raise IpcError(E_BAD_IPC_ID, "BEGIN ipc_id must be 16 non-zero bytes")
    validate_identity_field(user, 1, 256)
    validate_identity_field(service, 1, 64)
    r = shim_ruser_field(ruser)
    body = struct.pack(">HHH", len(user), len(service), len(r)) + user + service + r
    return encode_frame(BEGIN, ipc_id, body)


def encode_notice(ipc_id: bytes, msg: bytes) -> bytes:
    _validate_msg(msg)
    return encode_frame(NOTICE, ipc_id, struct.pack(">H", len(msg)) + msg)


def encode_prepared(ipc_id: bytes) -> bytes:
    return encode_frame(PREPARED, ipc_id)


def encode_commit(ipc_id: bytes) -> bytes:
    return encode_frame(COMMIT, ipc_id)


def encode_abort(ipc_id: bytes) -> bytes:
    return encode_frame(ABORT, ipc_id)


def encode_result(ipc_id: bytes, status: int, reason: int, msg: bytes = b"") -> bytes:
    _validate_msg(msg)
    return encode_frame(RESULT, ipc_id, bytes([status, reason]) + struct.pack(">H", len(msg)) + msg)


def decode_header(data: bytes, allowed_types: set, expected_id: Optional[bytes] = None) -> Tuple[int, bytes, int]:
    """Returns (type, ipc_id, body_len) after the checks that need only the header.
    expected_id is the connection's ipc_id once BEGIN is written (shim) or received
    (daemon); a mismatch fails the ipc_id rule, before the body_len maximum (§3.3)."""
    if len(data) < HEADER_LEN:
        raise IpcError(E_TRUNCATED, "short header")
    if data[0:4] != MAGIC:
        raise IpcError(E_BAD_MAGIC)
    if data[4] != VERSION:
        raise IpcError(E_BAD_VERSION, f"0x{data[4]:02x}")
    ftype = data[5]
    if ftype not in allowed_types:
        raise IpcError(E_BAD_TYPE, f"0x{ftype:02x}")
    (flags,) = struct.unpack(">H", data[6:8])
    if flags != 0:
        raise IpcError(E_BAD_FLAGS, f"0x{flags:04x}")
    ipc_id = data[8:24]
    if ftype == GREETING and ipc_id != ZERO_ID:
        raise IpcError(E_BAD_IPC_ID, "GREETING ipc_id must be zero")
    if ftype != GREETING and ipc_id == ZERO_ID:
        raise IpcError(E_BAD_IPC_ID, "ipc_id must be non-zero")
    if expected_id is not None and ftype != GREETING and ipc_id != expected_id:
        raise IpcError(E_BAD_IPC_ID, "ipc_id differs from the connection's")
    (body_len,) = struct.unpack(">H", data[24:26])
    if body_len > MAX_BODY[ftype]:
        raise IpcError(E_BODY_TOO_LONG, f"{body_len} > {MAX_BODY[ftype]}")
    return ftype, ipc_id, body_len


def decode_frame(data: bytes, direction: str) -> Tuple[Frame, int]:
    """Strictly decodes one frame from the start of `data`.

    direction is "daemon_to_shim" (frames the shim receives) or "shim_to_daemon"
    (frames the daemon receives). Returns (frame, bytes consumed). Checks that
    need connection state (the expected ipc_id, positions) are the caller's.
    """
    allowed = DAEMON_TO_SHIM if direction == "daemon_to_shim" else SHIM_TO_DAEMON
    ftype, ipc_id, body_len = decode_header(data, allowed)
    if len(data) < HEADER_LEN + body_len:
        raise IpcError(E_TRUNCATED, "short body")
    body = data[HEADER_LEN:HEADER_LEN + body_len]
    frame = Frame(type=ftype, ipc_id=ipc_id)
    if ftype == BEGIN:
        if len(body) < 6:
            raise IpcError(E_BAD_LENGTH, "BEGIN body shorter than its length fields")
        ul, sl, rl = struct.unpack(">HHH", body[:6])
        if 6 + ul + sl + rl != len(body):
            raise IpcError(E_BAD_LENGTH, "BEGIN field lengths do not match body_len")
        user = body[6:6 + ul]
        service = body[6 + ul:6 + ul + sl]
        ruser = body[6 + ul + sl:]
        validate_identity_field(user, 1, 256)
        validate_identity_field(service, 1, 64)
        if rl:
            validate_identity_field(ruser, 1, 256)
        frame.user, frame.service, frame.ruser = user, service, ruser
    elif ftype == NOTICE:
        if len(body) < 2:
            raise IpcError(E_BAD_LENGTH, "NOTICE body shorter than msg_len")
        (ml,) = struct.unpack(">H", body[:2])
        if 2 + ml != len(body):
            raise IpcError(E_BAD_LENGTH, "NOTICE msg_len does not match body_len")
        frame.msg = body[2:]
        _validate_msg(frame.msg)
    elif ftype == RESULT:
        if len(body) < 4:
            raise IpcError(E_BAD_LENGTH, "RESULT body shorter than its fixed fields")
        frame.status, frame.reason = body[0], body[1]
        (ml,) = struct.unpack(">H", body[2:4])
        if 4 + ml != len(body):
            raise IpcError(E_BAD_LENGTH, "RESULT msg_len does not match body_len")
        frame.msg = body[4:]
        _validate_msg(frame.msg)
    elif body_len != 0:  # GREETING, PREPARED, COMMIT, ABORT (already bounded to 0)
        raise IpcError(E_BAD_LENGTH)
    return frame, HEADER_LEN + body_len


def sanitize_display(msg: bytes) -> bytes:
    """§3.6 rule 5: drop C0 except LF, DEL, and C1 before pam_conv."""
    text = msg.decode("utf-8", errors="strict")
    kept = [ch for ch in text if ch == "\n" or _is_identity_char_ok(ord(ch))]
    return "".join(kept).encode("utf-8")


# ------------------------------------------------------------------------------
# Shim decision rules (§3.4-§3.6) over the daemon's byte stream.
# ------------------------------------------------------------------------------

_ALLOWED_FIRST = {DENIED, NOT_DISPATCHED, NO_ENROLLMENT}
_ALLOWED_AFTER_NOTICE = {DENIED, INTERNAL_ERROR, FAILED_AFTER_DISPATCH, USER_CHOSE_PASSWORD}
_ALLOWED_AFTER_PREPARED = {APPROVED, INTERNAL_ERROR, FAILED_AFTER_DISPATCH}
_STATUS_PAM = {
    APPROVED: PAM_SUCCESS, DENIED: PAM_ABORT, NOT_DISPATCHED: PAM_AUTHINFO_UNAVAIL,
    NO_ENROLLMENT: PAM_USER_UNKNOWN, INTERNAL_ERROR: PAM_AUTH_ERR,
    FAILED_AFTER_DISPATCH: PAM_AUTH_ERR, USER_CHOSE_PASSWORD: PAM_AUTHINFO_UNAVAIL,
}


@dataclass
class ShimOutcome:
    pam: str
    writes: List[bytes] = field(default_factory=list)
    notices: List[bytes] = field(default_factory=list)  # sanitized display text


def shim_run(daemon_stream: bytes, end: str, ipc_id: bytes, user: bytes, service: bytes,
             ruser: Optional[bytes]) -> ShimOutcome:
    """The shim's result for a daemon that sends `daemon_stream` and then either
    closes ("eof") or stays silent until the shim's deadline ("timeout").

    The shim reads exactly one 26-byte GREETING before writing BEGIN; any later
    bytes are handled after BEGIN (the "no peek" reading that the vectors fix).

    Timing is not modelled: the bytes after a PREPARED are taken to arrive after
    the shim's COMMIT, as a real daemon sends them (§4.4, I3), and test harnesses
    must deliver them that way. A shim that finds bytes already waiting when it
    processes PREPARED writes no COMMIT and fails (§3.6 rule 3, revision 33).
    """
    assert end in ("eof", "timeout")
    out = ShimOutcome(pam=PAM_AUTHINFO_UNAVAIL)
    try:
        begin = encode_begin(ipc_id, user, service, ruser)
    except IpcError:
        return out  # rule 1: refused before writing
    # GREETING (rule 1): any problem means nothing was sent -> password path.
    if len(daemon_stream) < HEADER_LEN:
        return out
    try:
        ftype, gid, blen = decode_header(daemon_stream[:HEADER_LEN], DAEMON_TO_SHIM)
    except IpcError:
        return out
    if ftype != GREETING or blen != 0:
        return out
    pos = HEADER_LEN
    out.writes.append(begin)
    out.pam = PAM_AUTH_ERR  # rule 2 from here on
    seen_notice = seen_prepared = False
    while True:
        rest = daemon_stream[pos:]
        try:
            # §3.3 order: the connection's ipc_id is checked at the header stage,
            # before the body is read (a wrong ipc_id never costs a body read).
            ftype, _, _ = decode_header(rest, DAEMON_TO_SHIM, expected_id=ipc_id)
            if ftype == GREETING:
                return out
            frame, used = decode_frame(rest, "daemon_to_shim")
        except IpcError:
            return out  # truncated at EOF/timeout, or malformed
        pos += used
        if frame.type == NOTICE:
            if seen_notice or seen_prepared:
                return out
            seen_notice = True
            out.notices.append(sanitize_display(frame.msg))
            continue
        if frame.type == PREPARED:
            if not seen_notice or seen_prepared:
                return out
            seen_prepared = True
            out.writes.append(encode_commit(ipc_id))
            continue
        # RESULT
        status = frame.status
        if seen_prepared:
            allowed = _ALLOWED_AFTER_PREPARED
        elif seen_notice:
            allowed = _ALLOWED_AFTER_NOTICE
        else:
            allowed = _ALLOWED_FIRST
        if status not in allowed:
            return out
        if pos != len(daemon_stream) or end != "eof":
            return out  # bytes after RESULT, or no EOF before T
        out.pam = _STATUS_PAM[status]
        return out


# ==============================================================================
# 2. Strict canonical CBOR (§6.1)
# ==============================================================================

C_TRUNCATED = "truncated"
C_TRAILING = "trailing_bytes"
C_NON_SHORTEST = "non_shortest"
C_INDEFINITE = "indefinite_length"
C_TAG = "tag"
C_FLOAT_OR_SIMPLE = "float_or_simple"
C_INVALID_UTF8 = "invalid_utf8"
C_BAD_TEXT = "bad_text"
C_BAD_KEY = "bad_key_type"
C_DUPLICATE_KEY = "duplicate_key"
C_UNSORTED_KEYS = "unsorted_keys"
C_TOO_DEEP = "too_deep"
C_RESERVED = "reserved_additional_info"


class CborError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def text_rule_violation(text: str) -> Optional[str]:
    """§6.1 text fields: no C0, DEL, C1, bidi controls, or U+FFFD."""
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or cp in _BIDI or cp == 0xFFFD:
            return f"U+{cp:04X}"
    return None


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", value)
    if value < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", value)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", value)


def escape_display(text: str) -> str:
    """§6.1 (revision 21): how ctl and logs show phone-supplied text. Printable
    ASCII (U+0020-U+007E) stays, except that a backslash becomes two; every
    other character becomes \\u{X} with its code point in upper-case hex
    without leading zeros. The result is printable ASCII and unambiguous."""
    out = []
    for ch in text:
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= cp <= 0x7E:
            out.append(ch)
        else:
            out.append("\\u{%X}" % cp)
    return "".join(out)


def cbor_encode(obj: Any) -> bytes:
    """Canonical encoding for the value kinds v2 uses."""
    if isinstance(obj, bool) or obj is None:
        raise TypeError("v2 does not use CBOR simple values")
    if isinstance(obj, int):
        if obj < 0:
            raise TypeError("v2 does not use negative integers")
        return _head(0, obj)
    if isinstance(obj, (bytes, bytearray)):
        return _head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(obj, list):
        return _head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        keys = sorted(obj)
        if any(not isinstance(k, int) or isinstance(k, bool) or k < 0 for k in keys):
            raise TypeError("v2 map keys are unsigned integers")
        return _head(5, len(keys)) + b"".join(cbor_encode(k) + cbor_encode(obj[k]) for k in keys)
    raise TypeError(f"cannot encode {type(obj).__name__}")


def _read_arg(data: bytes, pos: int, info: int) -> Tuple[int, int]:
    if info < 24:
        return info, pos
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    if info == 31:
        raise CborError(C_INDEFINITE)
    if info not in sizes:
        raise CborError(C_RESERVED, f"additional info {info}")
    n = sizes[info]
    if pos + n > len(data):
        raise CborError(C_TRUNCATED)
    value = int.from_bytes(data[pos:pos + n], "big")
    minimum = {1: 24, 2: 0x100, 4: 0x10000, 8: 0x100000000}[n]
    if value < minimum:
        raise CborError(C_NON_SHORTEST, f"{value} in {n} bytes")
    return value, pos + n


def _decode_item(data: bytes, pos: int, depth: int, max_depth: int) -> Tuple[Any, int]:
    if pos >= len(data):
        raise CborError(C_TRUNCATED)
    ib = data[pos]
    major, info = ib >> 5, ib & 0x1F
    pos += 1
    if major == 7:
        raise CborError(C_FLOAT_OR_SIMPLE, f"0x{ib:02x}")
    if major == 6:
        raise CborError(C_TAG)
    arg, pos = _read_arg(data, pos, info)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if pos + arg > len(data):
            raise CborError(C_TRUNCATED)
        raw = data[pos:pos + arg]
        pos += arg
        if major == 2:
            return bytes(raw), pos
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise CborError(C_INVALID_UTF8, str(e)) from None
        bad = text_rule_violation(text)
        if bad:
            raise CborError(C_BAD_TEXT, bad)
        return text, pos
    if depth + 1 > max_depth:
        raise CborError(C_TOO_DEEP)
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _decode_item(data, pos, depth + 1, max_depth)
            items.append(item)
        return items, pos
    # major 5: map
    result: Dict[int, Any] = {}
    last_key = -1
    for _ in range(arg):
        if pos >= len(data):
            raise CborError(C_TRUNCATED)
        if data[pos] >> 5 != 0:
            raise CborError(C_BAD_KEY, "keys must be unsigned integers")
        key, pos = _decode_item(data, pos, depth + 1, max_depth)
        if key in result:
            raise CborError(C_DUPLICATE_KEY, str(key))
        if key < last_key:
            raise CborError(C_UNSORTED_KEYS, f"{key} after {last_key}")
        last_key = key
        result[key], pos = _decode_item(data, pos, depth + 1, max_depth)
    return result, pos


def cbor_decode_strict(data: bytes, max_depth: int = 2) -> Any:
    """Decodes exactly one item. A map at the top is depth 1; an array or map
    inside it is depth 2; anything deeper is rejected."""
    obj, pos = _decode_item(data, 0, 0, max_depth)
    if pos != len(data):
        raise CborError(C_TRAILING, f"{len(data) - pos} bytes")
    return obj


# ==============================================================================
# 3. Wire messages (§6.2)
# ==============================================================================

W_TOO_LARGE = "too_large"
W_NOT_MAP = "not_a_map"
W_UNKNOWN_TYPE = "unknown_type"
W_MISSING_KEY = "missing_key"
W_UNKNOWN_KEY = "unknown_key"
W_BAD_VALUE = "bad_value"
W_DECISION_LENGTH = "decision_length"


class WireError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


MSG = {
    "HELLO": 0x20, "HELLO_ACK": 0x21, "REQUEST": 0x01, "RECEIVED": 0x02, "DECISION": 0x03,
    "CLOSE": 0x04, "PING": 0x05, "PONG": 0x06, "ERROR": 0x07, "ENROLL_OFFER": 0x10,
    "ENROLL_CONFIRMED": 0x11, "ENROLL_ACCEPT": 0x12, "ENROLL_DONE": 0x13,
    "ENROLL_REJECT": 0x14, "ENROLL_ACTIVE": 0x15,
}
MSG_NAMES = {v: k for k, v in MSG.items()}

U64 = (0, 2**64 - 1)


def _uint(lo: int, hi: int):
    return ("uint", lo, hi)


def _bstr(lo: int, hi: int):
    return ("bstr", lo, hi)


def _tstr(lo: int, hi: int):
    return ("tstr", lo, hi)


# name -> (key -> (field name, kind, required))
SCHEMA: Dict[str, Dict[int, Tuple[str, tuple, bool]]] = {
    "HELLO": {1: ("wire_version", _uint(2, 2), True), 2: ("mode", _uint(1, 2), True),
              3: ("id", _bstr(16, 16), True), 4: ("sent_at", _uint(*U64), True)},
    "HELLO_ACK": {1: ("wire_version", _uint(2, 2), True), 2: ("host_label", _tstr(0, 64), True)},
    "REQUEST": {1: ("request_id", _bstr(16, 16), True), 2: ("nonce", _bstr(32, 32), True),
                3: ("account", _tstr(1, 256), True), 4: ("service", _tstr(1, 64), True),
                5: ("deadline_s", _uint(1, 120), True), 6: ("issued_at", _uint(*U64), True)},
    "RECEIVED": {1: ("request_id", _bstr(16, 16), True)},
    "DECISION": {1: ("request_id", _bstr(16, 16), True), 2: ("decision", _uint(1, 6), True),
                 3: ("sig", _bstr(64, 64), False), 4: ("reason", _uint(1, 3), False),
                 5: ("pad", _bstr(0, 144), True)},
    "CLOSE": {1: ("request_id", _bstr(16, 16), True), 2: ("outcome", _uint(1, 7), True)},
    "PING": {1: ("seq", _uint(*U64), True)},
    "PONG": {1: ("seq", _uint(*U64), True)},
    "ERROR": {1: ("code", _uint(1, 4), True), 2: ("detail", _tstr(0, 128), False)},
    "ENROLL_OFFER": {1: ("approval_pub", _bstr(91, 91), True), 2: ("device_label", _tstr(0, 64), True),
                     3: ("pop_sig", _bstr(64, 64), True), 4: ("attestation", ("array_bstr", 3, 4096), False)},
    "ENROLL_CONFIRMED": {},
    "ENROLL_ACCEPT": {1: ("enrollment_id", _bstr(16, 16), True), 2: ("psk", _bstr(32, 32), True),
                      3: ("account", _tstr(1, 256), True), 4: ("host_label", _tstr(0, 64), True)},
    "ENROLL_DONE": {1: ("enrollment_id", _bstr(16, 16), True)},
    "ENROLL_REJECT": {1: ("reason", _uint(1, 5), True)},
    "ENROLL_ACTIVE": {1: ("enrollment_id", _bstr(16, 16), True)},
}

DECISION_APPROVE, DECISION_DENY, DECISION_USE_PASSWORD, DECISION_CANNOT_APPROVE = 1, 2, 3, 4
DECISION_DENY_NO_WINDOW = 5  # deny without starting the deny window (ADR 0013, revision 37)
DECISION_PASSWORD_NO_WINDOW = 6  # use_password without starting the password window (ADR 0015, revision 40)
DECISION_LEN = 144
PLAINTEXT_CAP = 2048
ENROLL_OFFER_CAP = 16384


def _check_value(name: str, kind: tuple, value: Any) -> None:
    tag = kind[0]
    if tag == "uint":
        if not isinstance(value, int) or value < kind[1] or value > kind[2]:
            raise WireError(W_BAD_VALUE, f"{name}={value!r}")
    elif tag == "bstr":
        if not isinstance(value, bytes) or not (kind[1] <= len(value) <= kind[2]):
            raise WireError(W_BAD_VALUE, f"{name} length")
    elif tag == "tstr":
        if not isinstance(value, str) or not (kind[1] <= len(value.encode("utf-8")) <= kind[2]):
            raise WireError(W_BAD_VALUE, f"{name} length")
    elif tag == "array_bstr":
        if (not isinstance(value, list) or len(value) > kind[1]
                or any(not isinstance(v, bytes) or len(v) > kind[2] for v in value)):
            raise WireError(W_BAD_VALUE, name)


def validate_message(obj: Any, raw_len: int) -> Tuple[str, Dict[str, Any]]:
    """Schema check of a decoded payload. Returns (message name, named fields)."""
    if not isinstance(obj, dict) or 0 not in obj:
        raise WireError(W_NOT_MAP)
    name = MSG_NAMES.get(obj[0]) if isinstance(obj[0], int) else None
    if name is None:
        raise WireError(W_UNKNOWN_TYPE, repr(obj[0]))
    schema = SCHEMA[name]
    for key in obj:
        if key != 0 and key not in schema:
            raise WireError(W_UNKNOWN_KEY, f"{name} key {key}")
    fields: Dict[str, Any] = {}
    for key, (fname, kind, required) in schema.items():
        if key not in obj:
            if required:
                raise WireError(W_MISSING_KEY, f"{name}.{fname}")
            continue
        _check_value(fname, kind, obj[key])
        fields[fname] = obj[key]
    if name == "DECISION":
        kind = fields["decision"]
        if ("sig" in fields) != (kind == DECISION_APPROVE):
            raise WireError(W_BAD_VALUE, "sig present exactly for approve")
        if ("reason" in fields) != (kind == DECISION_CANNOT_APPROVE):
            raise WireError(W_BAD_VALUE, "reason present exactly for cannot_approve")
        if any(fields["pad"]):
            raise WireError(W_BAD_VALUE, "pad must be zero bytes")
        if raw_len != DECISION_LEN:
            raise WireError(W_DECISION_LENGTH, f"{raw_len} != {DECISION_LEN}")
    return name, fields


def decode_message(data: bytes) -> Tuple[str, Dict[str, Any]]:
    """Plaintext cap, strict CBOR, then schema (§6.1-§6.2).

    The cap depends on the type, which is inside the map: reject anything above
    the larger cap first, then apply the 2048-byte cap to every other type."""
    if len(data) > ENROLL_OFFER_CAP:
        raise WireError(W_TOO_LARGE, f"{len(data)} bytes")
    obj = cbor_decode_strict(data)
    name, fields = validate_message(obj, len(data))
    if name != "ENROLL_OFFER" and len(data) > PLAINTEXT_CAP:
        raise WireError(W_TOO_LARGE, f"{name} {len(data)} bytes")
    return name, fields


def encode_message(name: str, fields: Dict[str, Any]) -> bytes:
    """Encodes named fields for message `name` (no validation of the result)."""
    schema = SCHEMA[name]
    by_name = {fname: key for key, (fname, _, _) in schema.items()}
    obj: Dict[int, Any] = {0: MSG[name]}
    for fname, value in fields.items():
        obj[by_name[fname]] = value
    return cbor_encode(obj)


def encode_decision(request_id: bytes, decision: int, sig: Optional[bytes] = None,
                    reason: Optional[int] = None) -> bytes:
    """DECISION padded so the encoding is exactly 144 bytes."""
    fields: Dict[str, Any] = {"request_id": request_id, "decision": decision}
    if sig is not None:
        fields["sig"] = sig
    if reason is not None:
        fields["reason"] = reason
    for pad_len in range(0, DECISION_LEN):
        fields["pad"] = bytes(pad_len)
        out = encode_message("DECISION", fields)
        if len(out) == DECISION_LEN:
            return out
        if len(out) > DECISION_LEN:
            break
    raise ValueError("no padding length gives 144 bytes")


# ==============================================================================
# 4. Signing inputs, SAS, keys, signatures (§6.3, §7.3)
# ==============================================================================

APPROVAL_PREFIX = b"PocketPAM-approval-v2\x00"
POP_PREFIX = b"PocketPAM-enroll-pop-v2\x00"
SAS_INFO = b"PocketPAM-enroll-sas-v2"
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
WIRE_VERSION = 2


def host_id(host_static_pub: bytes) -> bytes:
    if len(host_static_pub) != 32:
        raise ValueError("host static public key is 32 bytes (X25519)")
    return hashlib.sha256(host_static_pub).digest()


def approval_input(host_id_: bytes, enrollment_id: bytes, channel_binding: bytes, request_id: bytes,
                   nonce: bytes, account: str, service: str, deadline_s: int, issued_at: int) -> bytes:
    body = {1: WIRE_VERSION, 2: host_id_, 3: enrollment_id, 4: channel_binding, 5: request_id,
            6: nonce, 7: account, 8: service, 9: deadline_s, 10: issued_at}
    return APPROVAL_PREFIX + cbor_encode(body)


def pop_input(host_id_: bytes, invitation_id: bytes, channel_binding: bytes, approval_pub: bytes) -> bytes:
    body = {1: WIRE_VERSION, 2: host_id_, 3: invitation_id, 4: channel_binding, 5: approval_pub}
    return POP_PREFIX + cbor_encode(body)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def sas_code(channel_binding: bytes) -> str:
    """§7.3 step 5: first 4 bytes of HKDF, big-endian u32, mod 10^6, 6 digits."""
    first4 = hkdf_sha256(channel_binding, b"", SAS_INFO, 4)
    return f"{int.from_bytes(first4, 'big') % 1_000_000:06d}"


def approval_pub_from_point(x: int, y: int) -> bytes:
    return SPKI_PREFIX + b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def validate_approval_pub(spki: bytes) -> Tuple[int, int]:
    """§6.3: exact prefix, uncompressed point, coordinates below p, on the curve."""
    if len(spki) != 91:
        raise ValueError("bad_length")
    if spki[:26] != SPKI_PREFIX:
        raise ValueError("bad_prefix")
    if spki[26] != 0x04:
        raise ValueError("bad_point_format")
    x = int.from_bytes(spki[27:59], "big")
    y = int.from_bytes(spki[59:91], "big")
    if x >= v1.P256_P or y >= v1.P256_P:
        raise ValueError("coordinate_out_of_range")
    if (y * y - (x * x * x + v1.P256_A * x + v1.P256_B)) % v1.P256_P != 0:
        raise ValueError("not_on_curve")
    return x, y


def verify_signature(approval_pub: bytes, message: bytes, sig: bytes) -> bool:
    """Daemon rule: raw r || s, 1 <= r < n, 1 <= s <= n/2, valid ECDSA-SHA256."""
    if len(sig) != 64:
        return False
    try:
        point = validate_approval_pub(approval_pub)
    except ValueError:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    return v1.ecdsa_verify(point, message, r, s)  # enforces ranges and low-S


def _der_component(body: bytes) -> int:
    """One INTEGER's contents, in order: longer than 33 bytes is OVERLONG;
    negative is INVALID; a redundant leading zero is INVALID; a magnitude over
    32 bytes is OVERLONG."""
    if len(body) > 33:
        raise ValueError("REJECT_OVERLONG_COMPONENT")
    if body[0] & 0x80:
        raise ValueError("REJECT_INVALID_DER")
    if len(body) > 1 and body[0] == 0 and not body[1] & 0x80:
        raise ValueError("REJECT_INVALID_DER")
    magnitude = body[1:] if len(body) > 1 and body[0] == 0 else body
    if len(magnitude) > 32:
        raise ValueError("REJECT_OVERLONG_COMPONENT")
    return int.from_bytes(magnitude, "big")


def phone_der_to_raw_low_s(der: bytes) -> bytes:
    """Phone rule (§6.3): strict DER, then normalize s to low-S.

    Check order: outer tag 0x30, short-form length, 2 + length equal to the
    total; for r then s: tag 0x02, a length of at least 1 inside the SEQUENCE,
    then the _der_component rules; nothing after s; 1 <= r, s < n
    (REJECT_OUT_OF_RANGE); finally s > n/2 becomes n - s. Unlike
    tests/vectors/der.json (v1), a high-S input is normalized, not rejected."""
    if len(der) < 2 or der[0] != 0x30 or der[1] & 0x80 or 2 + der[1] != len(der):
        raise ValueError("REJECT_INVALID_DER")
    pos = 2
    values = []
    for _ in range(2):
        if pos + 2 > len(der) or der[pos] != 0x02:
            raise ValueError("REJECT_INVALID_DER")
        n = der[pos + 1]
        pos += 2
        if n == 0 or pos + n > len(der):
            raise ValueError("REJECT_INVALID_DER")
        values.append(_der_component(der[pos:pos + n]))
        pos += n
    if pos != len(der):
        raise ValueError("REJECT_INVALID_DER")
    r, s = values
    if not (1 <= r < v1.P256_N and 1 <= s < v1.P256_N):
        raise ValueError("REJECT_OUT_OF_RANGE")
    if s > v1.P256_N // 2:
        s = v1.P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# ==============================================================================
# 5. Enrollment QR payload (§7.3)
# ==============================================================================

QR_PREFIX = "PPAM2:"
QR_SCHEMA = {
    1: ("wire_version", _uint(2, 2)), 2: ("host_static_pub", _bstr(32, 32)),
    3: ("invitation_id", _bstr(16, 16)), 4: ("invitation_secret", _bstr(32, 32)),
    5: ("host_label", _tstr(0, 64)), 6: ("account", _tstr(1, 256)), 7: ("expires_at", _uint(*U64)),
}


def qr_encode(host_static_pub: bytes, invitation_id: bytes, invitation_secret: bytes,
              host_label: str, account: str, expires_at: int) -> str:
    body = cbor_encode({1: WIRE_VERSION, 2: host_static_pub, 3: invitation_id, 4: invitation_secret,
                        5: host_label, 6: account, 7: expires_at})
    return QR_PREFIX + base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")


def qr_decode(text: str) -> Dict[str, Any]:
    """Strict: prefix, unpadded canonical base64url, strict CBOR, exact schema."""
    if not text.startswith(QR_PREFIX):
        raise ValueError("bad_prefix")
    b64 = text[len(QR_PREFIX):]
    alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    if not b64 or any(c not in alphabet for c in b64) or len(b64) % 4 == 1:
        raise ValueError("bad_base64")
    raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != b64:
        raise ValueError("bad_base64")  # non-zero trailing bits
    try:
        obj = cbor_decode_strict(raw, max_depth=1)
    except CborError as e:
        raise ValueError(f"bad_cbor:{e.code}") from None
    if not isinstance(obj, dict) or set(obj) != set(QR_SCHEMA):
        raise ValueError("bad_fields")
    fields = {}
    for key, (fname, kind) in QR_SCHEMA.items():
        try:
            _check_value(fname, kind, obj[key])
        except WireError:
            raise ValueError("bad_fields") from None
        fields[fname] = obj[key]
    return fields


# ==============================================================================
# 6. Admin protocol, ctl <-> daemon (§7.2)
# ==============================================================================

ADMIN_MAX = 2048
A_TRUNCATED = "truncated"
A_BAD_LENGTH = "bad_length"
A_WRONG_DIRECTION = "wrong_direction"

ADMIN_TYPES = {
    "ENROLL_START": 0x01, "ENROLL_CODE": 0x02, "CANCEL": 0x03, "REVOKE": 0x04, "STATUS": 0x05,
    "INVITATION": 0x81, "CODE_NEEDED": 0x82, "DONE": 0x83, "FAILED": 0x84,
}
ADMIN_NAMES = {v: k for k, v in ADMIN_TYPES.items()}
FROM_CTL = {"ENROLL_START", "ENROLL_CODE", "CANCEL", "REVOKE", "STATUS"}

ADMIN_SCHEMA: Dict[str, Dict[int, Tuple[str, tuple, bool]]] = {
    "ENROLL_START": {1: ("account", _tstr(1, 256), True)},
    "ENROLL_CODE": {1: ("code", ("code6",), True)},
    "CANCEL": {},
    "REVOKE": {1: ("account", _tstr(1, 256), True)},
    "STATUS": {1: ("account", _tstr(1, 256), True)},
    "INVITATION": {1: ("qr", ("ascii", 1024), True), 2: ("expires_in_s", _uint(1, 120), True)},
    "CODE_NEEDED": {1: ("device_label", _tstr(0, 64), True)},
    "DONE": {1: ("outcome", _uint(1, 7), True)},
    "FAILED": {1: ("code", _uint(1, 10), True)},
}


def _check_admin_value(name: str, kind: tuple, value: Any) -> None:
    if kind[0] == "code6":
        if not isinstance(value, str) or len(value) != 6 or not all("0" <= c <= "9" for c in value):
            raise WireError(W_BAD_VALUE, f"{name} must be exactly 6 ASCII digits")
    elif kind[0] == "ascii":
        if (not isinstance(value, str) or len(value.encode("utf-8")) > kind[1]
                or not all(0x20 <= ord(c) <= 0x7E for c in value)):
            raise WireError(W_BAD_VALUE, f"{name} must be printable ASCII, at most {kind[1]} bytes")
    else:
        _check_value(name, kind, value)


def decode_admin_frame(buf: bytes, from_ctl: bool) -> Tuple[str, Dict[str, Any], int]:
    """One admin frame from the start of buf: len:u16 (1-2048, big-endian),
    then one canonical CBOR map (§6.1 rules) with key 0 the type. Checks, in
    order: header present, len range, body present, strict CBOR, map with a
    type, known type, direction, keys, values. Returns (name, fields, used)."""
    if len(buf) < 2:
        raise WireError(A_TRUNCATED, "header")
    n = int.from_bytes(buf[:2], "big")
    if n == 0:
        raise WireError(A_BAD_LENGTH, "len 0")
    if n > ADMIN_MAX:
        raise WireError(W_TOO_LARGE, f"len {n}")
    if len(buf) < 2 + n:
        raise WireError(A_TRUNCATED, "body")
    try:
        obj = cbor_decode_strict(buf[2:2 + n])
    except CborError as e:
        raise WireError(e.code, str(e)) from e
    if not isinstance(obj, dict) or 0 not in obj:
        raise WireError(W_NOT_MAP)
    name = ADMIN_NAMES.get(obj[0]) if isinstance(obj[0], int) else None
    if name is None:
        raise WireError(W_UNKNOWN_TYPE, repr(obj[0]))
    if (name in FROM_CTL) != from_ctl:
        raise WireError(A_WRONG_DIRECTION, name)
    schema = ADMIN_SCHEMA[name]
    for key in obj:
        if key != 0 and key not in schema:
            raise WireError(W_UNKNOWN_KEY, f"{name} key {key}")
    fields: Dict[str, Any] = {}
    for key, (fname, kind, required) in schema.items():
        if key not in obj:
            if required:
                raise WireError(W_MISSING_KEY, f"{name}.{fname}")
            continue
        _check_admin_value(fname, kind, obj[key])
        fields[fname] = obj[key]
    return name, fields, 2 + n


def encode_admin_frame(name: str, fields: Dict[str, Any]) -> bytes:
    by_name = {fname: key for key, (fname, _, _) in ADMIN_SCHEMA[name].items()}
    body = cbor_encode({0: ADMIN_TYPES[name], **{by_name[k]: v for k, v in fields.items()}})
    return len(body).to_bytes(2, "big") + body


class AdminSequence:
    """The daemon's view of one admin connection (§7.2), for ctl frame
    positions only: which ctl frame is allowed next. `ctl` returns "accept",
    "admin_error" (the daemon answers FAILED(8)), or "closed" (after the final
    frame or an admin error nothing is processed). It does not check the
    daemon's own frames; those come from the enrollment transaction."""

    def __init__(self) -> None:
        self.op: Optional[str] = None
        self.code_needed = False
        self.code_seen = False
        self.final = False

    def ctl(self, name: str) -> str:
        if self.final:
            return "closed"
        if self.op is None:
            if name in ("ENROLL_START", "REVOKE", "STATUS"):
                self.op = name
                return "accept"
            self.final = True
            return "admin_error"
        if self.op == "ENROLL_START":
            if name == "CANCEL":
                return "accept"
            if name == "ENROLL_CODE" and self.code_needed and not self.code_seen:
                self.code_seen = True
                return "accept"
        self.final = True
        return "admin_error"

    def daemon(self, name: str) -> None:
        if name == "CODE_NEEDED":
            self.code_needed = True
        if name in ("DONE", "FAILED"):
            self.final = True


# ==============================================================================
# 7. Transport helper socket, helper <-> daemon (§9.1)
# ==============================================================================

T_HEADER = 7
T_INCOMPLETE = "incomplete"  # more bytes needed; fatal only at EOF
T_BAD_TYPE = "bad_type"
T_BAD_CONN = "bad_conn"  # conn 0 on a per-connection type, or non-zero on WANT
T_BAD_LENGTH = "bad_length"
T_BAD_VALUE = "bad_value"

TRANSPORT_TYPES = {
    "OPENED": 0x01, "DATA": 0x02, "CLOSED": 0x03,
    "SEND": 0x81, "CLOSE": 0x82, "READY": 0x83, "WANT": 0x84,
}
TRANSPORT_NAMES = {v: k for k, v in TRANSPORT_TYPES.items()}
FROM_HELPER = {"OPENED", "DATA", "CLOSED"}
TRANSPORT_MAX_MESSAGE = 16400
TRANSPORT_LEN = {
    "OPENED": (1, 1), "DATA": (1, TRANSPORT_MAX_MESSAGE), "CLOSED": (1, 1),
    "SEND": (1, TRANSPORT_MAX_MESSAGE), "CLOSE": (0, 0), "READY": (0, 0), "WANT": (1, 1),
}
TRANSPORT_KIND_TCP = 1
TRANSPORT_KIND_BLE = 2  # Bluetooth LE (§9.3, revision 38)
TRANSPORT_KINDS = (TRANSPORT_KIND_TCP, TRANSPORT_KIND_BLE)
TRANSPORT_CLOSED_REASONS = range(1, 5)  # peer closed, I/O error, buffer full, over the §5.1 caps


def decode_transport_frame(buf: bytes, from_helper: bool) -> Tuple[str, int, bytes, int]:
    """One helper-socket frame from the start of buf: type:u8, conn:u32,
    len:u16 (big-endian), body. Checks, in order: a complete header, a known
    type for the direction, the conn rule (0 for WANT, non-zero otherwise), len
    within the type's bound (before
    the body is read), the body present, then the body's value. Returns
    (name, conn, body, used)."""
    if len(buf) < T_HEADER:
        raise WireError(T_INCOMPLETE, "header")
    name = TRANSPORT_NAMES.get(buf[0])
    if name is None or (name in FROM_HELPER) != from_helper:
        raise WireError(T_BAD_TYPE, f"type 0x{buf[0]:02x}")
    conn = int.from_bytes(buf[1:5], "big")
    if (conn == 0) != (name == "WANT"):
        raise WireError(T_BAD_CONN, f"{name} conn {conn}")
    n = int.from_bytes(buf[5:7], "big")
    lo, hi = TRANSPORT_LEN[name]
    if not lo <= n <= hi:
        raise WireError(T_BAD_LENGTH, f"{name} len {n}")
    if len(buf) < T_HEADER + n:
        raise WireError(T_INCOMPLETE, "body")
    body = buf[T_HEADER:T_HEADER + n]
    if name == "OPENED" and body[0] not in TRANSPORT_KINDS:
        raise WireError(T_BAD_VALUE, f"kind {body[0]}")
    if name == "CLOSED" and body[0] not in TRANSPORT_CLOSED_REASONS:
        raise WireError(T_BAD_VALUE, f"reason {body[0]}")
    if name == "WANT" and body[0] not in (0, 1):
        raise WireError(T_BAD_VALUE, f"want {body[0]}")
    return name, conn, body, T_HEADER + n


def encode_transport_frame(name: str, conn: int, body: bytes = b"") -> bytes:
    return bytes([TRANSPORT_TYPES[name]]) + conn.to_bytes(4, "big") + len(body).to_bytes(2, "big") + body


# ==============================================================================
# Bluetooth LE transport (docs/protocol_v2.md §9.3, ADR 0014, revision 38)
# ==============================================================================

BLE_SERVICE_UUID = "f997571b-730a-46cd-af84-91ca427168e4"
BLE_PSM_MIN, BLE_PSM_MAX = 0x0080, 0x00FF
BLE_AD_SERVICE_UUIDS_128, BLE_AD_SERVICE_DATA_128 = 0x07, 0x21


def ble_uuid_air_order() -> bytes:
    """The service UUID as it travels in AD structures: the canonical bytes reversed."""
    import uuid
    return bytes(reversed(uuid.UUID(BLE_SERVICE_UUID).bytes))


def ble_service_data(psm: int) -> bytes:
    """The data after the UUID in the scan response's service data: the PSM, u16 big-endian."""
    if not (BLE_PSM_MIN <= psm <= BLE_PSM_MAX):
        raise ValueError("psm_out_of_range")
    return psm.to_bytes(2, "big")


def ble_parse_service_data(data: bytes) -> int:
    """What the helper accepts from BlueZ's ServiceData entry for the UUID: exactly 2 bytes, a PSM in range."""
    if len(data) != 2:
        raise ValueError("bad_length")
    psm = int.from_bytes(data, "big")
    if not (BLE_PSM_MIN <= psm <= BLE_PSM_MAX):
        raise ValueError("psm_out_of_range")
    return psm


def ble_advertising_ad() -> bytes:
    u = ble_uuid_air_order()
    return bytes([len(u) + 1, BLE_AD_SERVICE_UUIDS_128]) + u


def ble_scan_response_ad(psm: int) -> bytes:
    u = ble_uuid_air_order()
    d = ble_service_data(psm)
    return bytes([len(u) + len(d) + 1, BLE_AD_SERVICE_DATA_128]) + u + d


# ==============================================================================
# Tailscale tailnet transport (docs/protocol_v2.md §9.4, ADR 0017, revision 42)
# ==============================================================================

TAILNET_PORT = 47861
TAILNET_NET, TAILNET_PREFIX = 0x64400000, 10  # 100.64.0.0/10
TAILNET_SERVICE = 0x64646464  # 100.100.100.100, Tailscale's own service address
TAILNET_FILE_MAX_BYTES = 4096
TAILNET_MAX_PEERS = 4
TAILNET_BLANKS = " \t\r"


def tailnet_parse_ipv4(text: str) -> int:
    """Strict dotted quad: four decimal parts 0-255, ASCII digits only, no leading zeros."""
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError("malformed_address")
    value = 0
    for p in parts:
        if not p or len(p) > 3 or any(c not in "0123456789" for c in p) or (len(p) > 1 and p[0] == "0"):
            raise ValueError("malformed_address")
        n = int(p)
        if n > 255:
            raise ValueError("malformed_address")
        value = (value << 8) | n
    return value


def tailnet_is_peer(addr: int) -> bool:
    """A tailnet address: inside 100.64.0.0/10 and not 100.100.100.100."""
    mask = (0xFFFFFFFF << (32 - TAILNET_PREFIX)) & 0xFFFFFFFF
    return (addr & mask) == TAILNET_NET and addr != TAILNET_SERVICE


def tailnet_parse_peer_file(data: bytes) -> list:
    """The addresses in /etc/pocket-pam/tailnet_peers, in file order, or ValueError naming the first failure:
    too_large, not_utf8, then per line malformed_address, not_tailnet, duplicate, too_many."""
    if len(data) > TAILNET_FILE_MAX_BYTES:
        raise ValueError("too_large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not_utf8") from None
    peers: list = []
    for line in text.split("\n"):
        line = line.strip(TAILNET_BLANKS)
        if not line or line.startswith("#"):
            continue
        addr = tailnet_parse_ipv4(line)
        if not tailnet_is_peer(addr):
            raise ValueError("not_tailnet")
        if addr in peers:
            raise ValueError("duplicate")
        if len(peers) == TAILNET_MAX_PEERS:
            raise ValueError("too_many")
        peers.append(addr)
    return peers


def ipv4_text(addr: int) -> str:
    return ".".join(str((addr >> s) & 0xFF) for s in (24, 16, 8, 0))

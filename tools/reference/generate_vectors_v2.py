#!/usr/bin/env python3
"""
Generate or check the PocketPAM protocol v2 test vectors (docs/protocol_v2.md §15).

    python3 tools/reference/generate_vectors_v2.py --write   # regenerate files (keeps valid signature fixtures)
    python3 tools/reference/generate_vectors_v2.py --write --new-key   # also new signature fixtures
    python3 tools/reference/generate_vectors_v2.py --check   # exit 1 on any drift

Outputs:
    tests/vectors/ipc_v3.json       IPC v3 frames, shim decisions (§3)
    tests/vectors/approval_v2.json  signing inputs, SAS, keys, signatures, QR (§6.3, §7.3)
    tests/vectors/wire_v2.json      strict CBOR and wire message schemas (§6.1-§6.2)
    tests/vectors/admin_v2.json     admin socket frames (§7.2)
    tests/vectors/transport_v2.json transport helper frames (§9.1)
    tests/vectors/ble_v2.json       Bluetooth LE advertisement and PSM encoding (§9.3)
    tests/vectors/tailnet_v2.json   tailnet address rule and peer file (§9.4)
    pam/tests/ipc_v3_vectors.h      C form of ipc_v3.json for the shim's tests

No private key is written anywhere. Signature vectors are made with a key that
exists only in memory during --write; --check verifies them against the stored
public key instead of regenerating them. Secret-typed fields (PSK, invitation
secret) hold fixed dummy patterns, never values from a real enrollment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import pocketpam_reference as v1  # noqa: E402
import protocol_v2_reference as r  # noqa: E402

SPEC = "docs/protocol_v2.md revision 44"
GEN = "tools/reference/generate_vectors_v2.py"
IPC_PATH = ROOT / "tests/vectors/ipc_v3.json"
APPROVAL_PATH = ROOT / "tests/vectors/approval_v2.json"
WIRE_PATH = ROOT / "tests/vectors/wire_v2.json"
ADMIN_PATH = ROOT / "tests/vectors/admin_v2.json"
TRANSPORT_PATH = ROOT / "tests/vectors/transport_v2.json"
BLE_PATH = ROOT / "tests/vectors/ble_v2.json"
TAILNET_PATH = ROOT / "tests/vectors/tailnet_v2.json"
C_HEADER_PATH = ROOT / "pam/tests/ipc_v3_vectors.h"


def hx(b: Optional[bytes]) -> Optional[str]:
    return None if b is None else b.hex()


def u(text: str) -> bytes:
    return text.encode("utf-8")


# ==============================================================================
# IPC v3
# ==============================================================================

IID = bytes(range(1, 17))          # the shim's ipc_id in every vector
OTHER_IID = bytes(range(0xA1, 0xB1))


NOTICE_CONTROL_MSG = b"\x1b[2Jcheck your phone\r\n"
# RESULT text with an OSC title sequence, BEL, and CR: shown only after sanitizing.
RESULT_CONTROL_MSG = b"\x1b]0;pwned\x07Denied on phone\r\n"


def frame_record(fr: r.Frame) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"type": r.FRAME_NAMES[fr.type], "ipc_id": fr.ipc_id.hex()}
    if fr.type == r.BEGIN:
        rec.update(user=fr.user.hex(), service=fr.service.hex(), ruser=fr.ruser.hex())
    if fr.type in (r.NOTICE, r.RESULT):
        rec["msg"] = fr.msg.hex()
    if fr.type == r.RESULT:
        rec.update(status=fr.status, reason=fr.reason)
    return rec


def valid_frames() -> List[Dict[str, Any]]:
    cases = [
        ("greeting", "GREETING: all-zero ipc_id, empty body (§3.3)", "daemon_to_shim", r.encode_greeting()),
        ("begin_basic", "BEGIN for alice/sudo requested by alice", "shim_to_daemon",
         r.encode_begin(IID, b"alice", b"sudo", b"alice")),
        ("begin_empty_ruser", "BEGIN with PAM_RUSER unset: ruser_len 0", "shim_to_daemon",
         r.encode_begin(IID, b"alice", b"sudo", None)),
        ("begin_utf8_user", "Non-ASCII user name without control characters is valid", "shim_to_daemon",
         r.encode_begin(IID, u("josé"), b"sudo", u("josé"))),
        ("begin_max_lengths", "user 256, service 64, ruser 256 bytes: body 582, frame 608 (the maximum)",
         "shim_to_daemon", r.encode_begin(IID, b"u" * 256, b"s" * 64, b"u" * 256)),
        ("notice_basic", "NOTICE with the terminal cue", "daemon_to_shim",
         r.encode_notice(IID, b"PocketPAM: approve this request on your phone")),
        ("notice_empty", "NOTICE with an empty msg", "daemon_to_shim", r.encode_notice(IID, b"")),
        ("notice_max_msg", "NOTICE with a 256-byte msg", "daemon_to_shim", r.encode_notice(IID, b"m" * 256)),
        ("notice_control_chars", "Control characters are valid on the wire; the shim strips them for display",
         "daemon_to_shim", r.encode_notice(IID, NOTICE_CONTROL_MSG)),
        ("prepared", "PREPARED", "daemon_to_shim", r.encode_prepared(IID)),
        ("commit", "COMMIT", "shim_to_daemon", r.encode_commit(IID)),
        ("abort", "ABORT", "shim_to_daemon", r.encode_abort(IID)),
        ("result_approved", "RESULT APPROVED", "daemon_to_shim", r.encode_result(IID, r.APPROVED, 0, b"Approved")),
        ("result_denied", "RESULT DENIED reason 1", "daemon_to_shim", r.encode_result(IID, r.DENIED, 1)),
        ("result_not_dispatched", "RESULT NOT_DISPATCHED reason 4", "daemon_to_shim",
         r.encode_result(IID, r.NOT_DISPATCHED, 4)),
        ("result_no_enrollment", "RESULT NO_ENROLLMENT reason 2", "daemon_to_shim",
         r.encode_result(IID, r.NO_ENROLLMENT, 2)),
        ("result_internal_error", "RESULT INTERNAL_ERROR", "daemon_to_shim", r.encode_result(IID, r.INTERNAL_ERROR, 0)),
        ("result_failed_after_dispatch", "RESULT FAILED_AFTER_DISPATCH reason 6", "daemon_to_shim",
         r.encode_result(IID, r.FAILED_AFTER_DISPATCH, 6)),
        ("result_user_chose_password", "RESULT USER_CHOSE_PASSWORD", "daemon_to_shim",
         r.encode_result(IID, r.USER_CHOSE_PASSWORD, 0)),
        ("result_unknown_status", "An unknown status is a well-formed frame; the decision rules map it to PAM_AUTH_ERR",
         "daemon_to_shim", r.encode_result(IID, 0x07, 0)),
        ("result_any_reason", "The reason byte is for audit only; any value decodes", "daemon_to_shim",
         r.encode_result(IID, r.NOT_DISPATCHED, 200)),
        ("result_max_msg", "RESULT with a 256-byte msg (body 260)", "daemon_to_shim",
         r.encode_result(IID, r.DENIED, 1, b"d" * 256)),
        ("result_control_chars", "RESULT text is display text too; the shim strips control characters from it "
         "(display case result_text_control_chars)", "daemon_to_shim",
         r.encode_result(IID, r.DENIED, 1, RESULT_CONTROL_MSG)),
    ]
    out = []
    for name, why, direction, data in cases:
        fr, used = r.decode_frame(data, direction)
        assert used == len(data)
        out.append({"name": name, "why": why, "direction": direction, "bytes": data.hex(),
                    "frame": frame_record(fr)})
    return out


def invalid_frames() -> List[Dict[str, Any]]:
    def f(t, iid, body=b"", **kw):
        return r.encode_frame(t, iid, body, **kw)

    def begin_body(user, service, ruser, lens=None):
        ul, sl, rl = lens or (len(user), len(service), len(ruser))
        return struct.pack(">HHH", ul, sl, rl) + user + service + ruser

    notice_ok = r.encode_notice(IID, b"hello")
    D, S = "daemon_to_shim", "shim_to_daemon"
    cases = [
        ("truncated_header", "25 bytes cannot hold a header", D, r.encode_greeting()[:25], r.E_TRUNCATED),
        ("bad_magic", "magic PPAX", D, f(r.GREETING, r.ZERO_ID, magic=b"PPAX"), r.E_BAD_MAGIC),
        ("version_1", "v1 frames are never accepted (§3)", D, f(r.GREETING, r.ZERO_ID, version=1), r.E_BAD_VERSION),
        ("version_2", "the archived experiment's version", D, f(r.GREETING, r.ZERO_ID, version=2), r.E_BAD_VERSION),
        ("version_4", "unknown later version", D, f(r.GREETING, r.ZERO_ID, version=4), r.E_BAD_VERSION),
        ("type_zero", "type 0x00 is unassigned", D, f(0x00, IID), r.E_BAD_TYPE),
        ("type_0x08", "type 0x08 is unassigned", D, f(0x08, IID), r.E_BAD_TYPE),
        ("shim_type_to_shim", "a BEGIN-type frame from the daemon", D, r.encode_begin(IID, b"a", b"sudo", None),
         r.E_BAD_TYPE),
        ("commit_type_to_shim", "a COMMIT-type frame from the daemon", D, r.encode_commit(IID), r.E_BAD_TYPE),
        ("flags_low_bit", "flags 0x0001", D, f(r.PREPARED, IID, flags=1), r.E_BAD_FLAGS),
        ("flags_high_bit", "flags 0x8000", D, f(r.PREPARED, IID, flags=0x8000), r.E_BAD_FLAGS),
        ("greeting_nonzero_ipc_id", "GREETING must carry an all-zero ipc_id", D, f(r.GREETING, IID),
         r.E_BAD_IPC_ID),
        ("notice_zero_ipc_id", "frames after GREETING never carry a zero ipc_id", D,
         f(r.NOTICE, r.ZERO_ID, struct.pack(">H", 0)), r.E_BAD_IPC_ID),
        ("greeting_body", "GREETING body_len 1", D, f(r.GREETING, r.ZERO_ID, b"\x00"), r.E_BODY_TOO_LONG),
        ("prepared_body", "PREPARED body_len 1", D, f(r.PREPARED, IID, b"\x00"), r.E_BODY_TOO_LONG),
        ("notice_body_259", "NOTICE body_len 259 > 258", D, f(r.NOTICE, IID, struct.pack(">H", 257) + b"m" * 257),
         r.E_BODY_TOO_LONG),
        ("result_body_261", "RESULT body_len 261 > 260", D,
         f(r.RESULT, IID, bytes([1, 1]) + struct.pack(">H", 257) + b"d" * 257), r.E_BODY_TOO_LONG),
        ("body_len_ffff", "body_len 0xFFFF is rejected from the header alone (bounded memory)", D,
         notice_ok[:24] + b"\xff\xff", r.E_BODY_TOO_LONG),
        ("notice_msg_len_mismatch", "NOTICE msg_len 4 in a 7-byte body", D,
         f(r.NOTICE, IID, struct.pack(">H", 4) + b"hello"), r.E_BAD_LENGTH),
        ("notice_body_1", "NOTICE body shorter than msg_len", D, f(r.NOTICE, IID, b"\x00"), r.E_BAD_LENGTH),
        ("result_body_3", "RESULT body shorter than its fixed fields", D, f(r.RESULT, IID, b"\x00\x00\x00"),
         r.E_BAD_LENGTH),
        ("result_msg_len_mismatch", "RESULT msg_len 9 with 2 msg bytes", D,
         f(r.RESULT, IID, bytes([1, 1]) + struct.pack(">H", 9) + b"hi"), r.E_BAD_LENGTH),
        ("notice_invalid_utf8", "NOTICE msg 0xFF is not UTF-8", D, f(r.NOTICE, IID, struct.pack(">H", 1) + b"\xff"),
         r.E_BAD_UTF8),
        ("result_overlong_utf8", "overlong UTF-8 (C0 AF) is invalid", D,
         f(r.RESULT, IID, bytes([1, 1]) + struct.pack(">H", 2) + b"\xc0\xaf"), r.E_BAD_UTF8),
        ("notice_truncated_body", "body_len 7, only 3 body bytes present", D, notice_ok[:29], r.E_TRUNCATED),
        ("begin_zero_ipc_id", "BEGIN with an all-zero ipc_id", S,
         f(r.BEGIN, r.ZERO_ID, begin_body(b"alice", b"sudo", b"")), r.E_BAD_IPC_ID),
        ("begin_user_empty", "user_len 0", S, f(r.BEGIN, IID, begin_body(b"", b"sudo", b"")), r.E_BAD_FIELD_LENGTH),
        ("begin_user_257", "user_len 257", S, f(r.BEGIN, IID, begin_body(b"u" * 257, b"sudo", b"")),
         r.E_BAD_FIELD_LENGTH),
        ("begin_service_empty", "service_len 0", S, f(r.BEGIN, IID, begin_body(b"alice", b"", b"")),
         r.E_BAD_FIELD_LENGTH),
        ("begin_service_65", "service_len 65", S, f(r.BEGIN, IID, begin_body(b"alice", b"s" * 65, b"")),
         r.E_BAD_FIELD_LENGTH),
        ("begin_ruser_257", "ruser_len 257", S, f(r.BEGIN, IID, begin_body(b"alice", b"sudo", b"u" * 257)),
         r.E_BAD_FIELD_LENGTH),
        ("begin_lengths_exceed_body", "field lengths sum past body_len", S,
         f(r.BEGIN, IID, begin_body(b"alice", b"sudo", b"", lens=(6, 4, 0))), r.E_BAD_LENGTH),
        ("begin_lengths_short_of_body", "field lengths sum short of body_len", S,
         f(r.BEGIN, IID, begin_body(b"alice", b"sudo", b"x", lens=(5, 4, 0))), r.E_BAD_LENGTH),
        ("begin_body_5", "BEGIN body shorter than its three length fields", S, f(r.BEGIN, IID, b"\x00" * 5),
         r.E_BAD_LENGTH),
        ("begin_body_583", "BEGIN body_len 583 > 582", S,
         f(r.BEGIN, IID, begin_body(b"u" * 256, b"s" * 64, b"r" * 257)), r.E_BODY_TOO_LONG),
        ("begin_user_c0", "C0 character in user", S, f(r.BEGIN, IID, begin_body(b"al\x01ce", b"sudo", b"")),
         r.E_BAD_CHARACTERS),
        ("begin_user_lf", "LF in user", S, f(r.BEGIN, IID, begin_body(b"alice\n", b"sudo", b"")),
         r.E_BAD_CHARACTERS),
        ("begin_service_del", "DEL in service", S, f(r.BEGIN, IID, begin_body(b"alice", b"su\x7fdo", b"")),
         r.E_BAD_CHARACTERS),
        ("begin_ruser_c1", "C1 U+0085 in ruser", S, f(r.BEGIN, IID, begin_body(b"alice", b"sudo", u("al\u0085"))),
         r.E_BAD_CHARACTERS),
        ("begin_user_invalid_utf8", "user bytes are not UTF-8", S, f(r.BEGIN, IID, begin_body(b"\xffalice", b"sudo", b"")),
         r.E_BAD_UTF8),
        ("commit_body", "COMMIT body_len 1", S, f(r.COMMIT, IID, b"\x00"), r.E_BODY_TOO_LONG),
        ("notice_to_daemon", "a NOTICE-type frame from the shim", S, notice_ok, r.E_BAD_TYPE),
        ("greeting_to_daemon", "a GREETING-type frame from the shim", S, r.encode_greeting(), r.E_BAD_TYPE),
        ("begin_version_1", "BEGIN with version 1", S, f(r.BEGIN, IID, begin_body(b"alice", b"sudo", b""), version=1),
         r.E_BAD_VERSION),
    ]
    out = []
    for name, why, direction, data, err in cases:
        try:
            r.decode_frame(data, direction)
        except r.IpcError as e:
            assert e.code == err, (name, e.code, err)
        else:
            raise AssertionError(f"{name} decoded")
        out.append({"name": name, "why": why, "direction": direction, "bytes": data.hex(), "error": err})
    return out


def begin_encoding() -> List[Dict[str, Any]]:
    cases = [
        ("basic", "user, service, and ruser all valid", IID, b"alice", b"sudo", b"alice"),
        ("ruser_unset", "PAM_RUSER unset: ruser_len 0", IID, b"alice", b"sudo", None),
        ("ruser_empty", "PAM_RUSER empty: ruser_len 0", IID, b"alice", b"sudo", b""),
        ("ruser_control_char", "invalid PAM_RUSER is sent as length 0 (§3.6 rule 1)", IID, b"alice", b"sudo",
         b"ali\x1bce"),
        ("ruser_invalid_utf8", "invalid PAM_RUSER is sent as length 0", IID, b"alice", b"sudo", b"\xfe"),
        ("ruser_257", "overlong PAM_RUSER is sent as length 0", IID, b"alice", b"sudo", b"r" * 257),
        ("max_lengths", "maximum field lengths", IID, b"u" * 256, b"s" * 64, b"r" * 256),
        ("user_empty", "refused before writing: PAM_AUTHINFO_UNAVAIL", IID, b"", b"sudo", None),
        ("user_257", "refused before writing", IID, b"u" * 257, b"sudo", None),
        ("user_c1", "refused before writing: C1 U+009B in user", IID, u("a\u009bb"), b"sudo", None),
        ("user_invalid_utf8", "refused before writing", IID, b"\xc3", b"sudo", None),
        ("service_empty", "refused before writing", IID, b"alice", b"", None),
        ("service_65", "refused before writing", IID, b"alice", b"s" * 65, None),
        ("zero_ipc_id", "a CSPRNG result of all zeros must not be used (retry or refuse)", r.ZERO_ID,
         b"alice", b"sudo", None),
    ]
    out = []
    for name, why, iid, user, service, ruser in cases:
        rec: Dict[str, Any] = {"name": name, "why": why, "ipc_id": iid.hex(), "user": user.hex(),
                               "service": service.hex(), "ruser": hx(ruser)}
        try:
            rec["expected"] = r.encode_begin(iid, user, service, ruser).hex()
            rec["error"] = None
        except r.IpcError as e:
            rec["expected"] = None
            rec["error"] = e.code
        out.append(rec)
    return out


def display_sanitization() -> List[Dict[str, Any]]:
    cases = [
        ("plain", "unchanged ASCII", b"Approve on your phone"),
        ("lf_kept", "LF is the one C0 character kept", b"line one\nline two"),
        ("tab_cr_removed", "TAB and CR are C0 and removed", b"a\tb\r\n"),
        ("esc_removed", "ESC removed, so escape sequences cannot act", b"\x1b[31mred\x1b[0m"),
        ("nul_removed", "NUL removed", b"a\x00b"),
        ("del_removed", "DEL removed", b"a\x7fb"),
        ("c1_nel_removed", "C1 NEL U+0085 removed", u("a\u0085b")),
        ("c1_csi_removed", "C1 CSI U+009B removed (a one-character escape on some terminals)", u("\u009b31mred")),
        ("nbsp_kept", "U+00A0 is not C1 and is kept", u("a b")),
        ("non_ascii_kept", "accented, CJK, and emoji text kept", u("café 承認 🔐")),
        ("bidi_kept", "bidi controls are not removed from msg: msg is only daemon text (§3.3)", u("a‮b")),
        ("empty", "empty msg", b""),
        ("notice_text_control_chars", "the msg of frame notice_control_chars", NOTICE_CONTROL_MSG),
        ("result_text_control_chars", "the msg of frame result_control_chars", RESULT_CONTROL_MSG),
    ]
    return [{"name": n, "why": w, "msg": m.hex(), "expected": r.sanitize_display(m).hex()} for n, w, m in cases]


def shim_sequences() -> List[Dict[str, Any]]:
    G = r.encode_greeting()
    N = r.encode_notice(IID, b"PocketPAM: approve on your phone")
    P = r.encode_prepared(IID)

    def res(status, reason=0, msg=b"", iid=IID):
        return r.encode_result(iid, status, reason, msg)

    user, service, ruser = b"alice", b"sudo", b"alice"
    seq = []

    def add(name, why, stream, end, user_=user, delivery="all"):
        out = r.shim_run(stream, end, IID, user_, service, ruser)
        seq.append({"name": name, "why": why, "ipc_id": IID.hex(), "user": user_.hex(), "service": service.hex(),
                    "ruser": ruser.hex(), "daemon_bytes": stream.hex(), "delivery": delivery, "end": end,
                    "expected_pam": out.pam, "shim_writes": b"".join(out.writes).hex(),
                    "notices": [n.hex() for n in out.notices]})

    # Before BEGIN: nothing sent, password path.
    add("no_greeting_eof", "daemon closes at once", b"", "eof")
    add("no_greeting_timeout", "daemon silent (for example the v1 daemon, which waits for a request)", b"", "timeout")
    add("partial_greeting_eof", "10 of 26 greeting bytes, then EOF", G[:10], "eof")
    add("partial_greeting_timeout", "10 of 26 greeting bytes, then silence", G[:10], "timeout")
    add("greeting_bad_magic", "wrong magic", r.encode_frame(r.GREETING, r.ZERO_ID, magic=b"PPAX"), "eof")
    add("greeting_version_1", "a v1 frame instead of a greeting", r.encode_frame(r.GREETING, r.ZERO_ID, version=1), "eof")
    add("v1_daemon_internal_response", "what the Slice 1 daemon sends after its read timeout",
        v1.encode_ipc_response(v1.IPC_STATUS_INTERNAL, bytes(16), "read timeout or network error"), "eof")
    add("greeting_wrong_type", "a RESULT where the greeting belongs", res(r.NOT_DISPATCHED, 1), "eof")
    add("greeting_bad_flags", "greeting with flags 1", r.encode_frame(r.GREETING, r.ZERO_ID, flags=1), "eof")
    add("greeting_nonzero_ipc_id", "greeting with a non-zero ipc_id", r.encode_frame(r.GREETING, IID), "eof")
    add("greeting_with_body", "greeting with body_len 1", r.encode_frame(r.GREETING, r.ZERO_ID, b"\x00"), "eof")
    add("user_refused", "empty PAM_USER: refused before connecting to the stream", G + res(r.NOT_DISPATCHED, 1),
        "eof", user_=b"")
    # No dispatch: the only fallbacks after BEGIN.
    for reason in range(1, 6):
        add(f"not_dispatched_reason_{reason}", "first-frame NOT_DISPATCHED: password",
            G + res(r.NOT_DISPATCHED, reason), "eof")
    for reason in range(1, 6):
        add(f"no_enrollment_reason_{reason}", "first-frame NO_ENROLLMENT: password",
            G + res(r.NO_ENROLLMENT, reason), "eof")
    add("deny_window_first_frame", "DENIED reason 2 without dispatch: no password", G + res(r.DENIED, 2), "eof")
    # Dispatched.
    add("denied_on_phone", "NOTICE then DENIED: no password", G + N + res(r.DENIED, 1), "eof")
    for reason in range(1, 7):
        add(f"failed_after_dispatch_reason_{reason}", "NOTICE then FAILED_AFTER_DISPATCH: no password",
            G + N + res(r.FAILED_AFTER_DISPATCH, reason), "eof")
    add("internal_error_after_notice", "NOTICE then INTERNAL_ERROR", G + N + res(r.INTERNAL_ERROR), "eof")
    add("user_chose_password", "NOTICE then USER_CHOSE_PASSWORD: the one fallback after dispatch",
        G + N + res(r.USER_CHOSE_PASSWORD), "eof")
    add("approved", "NOTICE, PREPARED, COMMIT, APPROVED, EOF: success", G + N + P + res(r.APPROVED), "eof")
    add("commit_window_expired", "PREPARED, COMMIT, then FAILED_AFTER_DISPATCH 4", G + N + P + res(r.FAILED_AFTER_DISPATCH, 4),
        "eof")
    add("revoked_after_prepared", "PREPARED, COMMIT, then FAILED_AFTER_DISPATCH 6", G + N + P + res(r.FAILED_AFTER_DISPATCH, 6),
        "eof")
    add("internal_error_after_prepared", "PREPARED, COMMIT, then INTERNAL_ERROR", G + N + P + res(r.INTERNAL_ERROR), "eof")
    # Fail closed after BEGIN.
    add("eof_after_begin", "EOF right after BEGIN", G, "eof")
    add("timeout_after_begin", "silence after BEGIN", G, "timeout")
    add("eof_after_notice", "EOF after NOTICE", G + N, "eof")
    add("timeout_after_notice", "silence after NOTICE", G + N, "timeout")
    add("eof_after_prepared", "EOF after PREPARED (COMMIT was sent)", G + N + P, "eof")
    add("timeout_after_prepared", "silence after PREPARED", G + N + P, "timeout")
    add("not_dispatched_after_notice", "fallback status after NOTICE is a violation",
        G + N + res(r.NOT_DISPATCHED, 1), "eof")
    add("no_enrollment_after_notice", "fallback status after NOTICE is a violation",
        G + N + res(r.NO_ENROLLMENT, 1), "eof")
    add("user_chose_password_after_prepared", "use-password after PREPARED is a violation",
        G + N + P + res(r.USER_CHOSE_PASSWORD), "eof")
    add("not_dispatched_after_prepared", "fallback status after PREPARED", G + N + P + res(r.NOT_DISPATCHED, 1), "eof")
    add("no_enrollment_after_prepared", "fallback status after PREPARED", G + N + P + res(r.NO_ENROLLMENT, 1), "eof")
    add("denied_after_prepared", "DENIED after PREPARED", G + N + P + res(r.DENIED, 1), "eof")
    add("user_chose_password_first_frame", "use-password without NOTICE", G + res(r.USER_CHOSE_PASSWORD), "eof")
    add("internal_error_first_frame", "INTERNAL_ERROR before NOTICE", G + res(r.INTERNAL_ERROR), "eof")
    add("failed_after_dispatch_first_frame", "FAILED_AFTER_DISPATCH before NOTICE", G + res(r.FAILED_AFTER_DISPATCH, 1),
        "eof")
    add("approved_first_frame", "APPROVED without NOTICE, PREPARED, or COMMIT", G + res(r.APPROVED), "eof")
    add("approved_without_prepared", "APPROVED after NOTICE but without COMMIT", G + N + res(r.APPROVED), "eof")
    add("prepared_without_notice", "PREPARED without NOTICE: no COMMIT is sent", G + P + res(r.APPROVED), "eof")
    add("two_notices", "second NOTICE", G + N + N + res(r.DENIED, 1), "eof")
    add("two_prepared", "second PREPARED: only one COMMIT", G + N + P + P + res(r.APPROVED), "eof")
    add("notice_after_prepared", "NOTICE after PREPARED", G + N + P + N + res(r.APPROVED), "eof")
    add("greeting_after_begin", "a second GREETING", G + G + res(r.NOT_DISPATCHED, 1), "eof")
    add("unknown_status_first_frame", "status 7", G + res(0x07), "eof")
    add("unknown_status_after_prepared", "status 7 after PREPARED", G + N + P + res(0x07), "eof")
    add("approved_then_trailing_result", "bytes after RESULT", G + N + P + res(r.APPROVED) + res(r.APPROVED), "eof")
    add("not_dispatched_then_trailing_byte", "one byte after a fallback RESULT", G + res(r.NOT_DISPATCHED, 1) + b"\x00",
        "eof")
    add("approved_then_timeout", "APPROVED but no EOF before T", G + N + P + res(r.APPROVED), "timeout")
    add("fallback_then_timeout", "USER_CHOSE_PASSWORD but no EOF before T", G + N + res(r.USER_CHOSE_PASSWORD), "timeout")
    add("result_other_ipc_id", "RESULT with another ipc_id", G + res(r.NOT_DISPATCHED, 1, iid=OTHER_IID), "eof")
    add("notice_other_ipc_id", "NOTICE with another ipc_id", G + r.encode_notice(OTHER_IID, b"x") + res(r.DENIED, 1),
        "eof")
    add("result_version_1_after_begin", "wrong version after BEGIN fails closed (not the password)",
        G + r.encode_frame(r.RESULT, IID, bytes([r.NOT_DISPATCHED, 1, 0, 0]), version=1), "eof")
    add("notice_bad_flags", "NOTICE with flags set", G + r.encode_frame(r.NOTICE, IID, b"\x00\x00", flags=1), "eof")
    add("result_body_too_long", "RESULT body_len 0xFFFF", G + res(r.NOT_DISPATCHED, 1)[:24] + b"\xff\xff", "eof")
    add("notice_invalid_utf8", "NOTICE msg not UTF-8", G + r.encode_frame(r.NOTICE, IID, b"\x00\x01\xff"), "eof")
    add("begin_type_from_daemon", "a BEGIN-type frame from the daemon", G + r.encode_begin(IID, b"a", b"sudo", None), "eof")
    add("greeting_then_garbage", "bytes after the greeting are read only after BEGIN (no peek)", G + b"garbage!", "eof")
    add("notice_display_sanitized", "NOTICE text is shown with control characters removed",
        G + r.encode_notice(IID, b"\x1b[31mapprove\x1b[0m on phone") + res(r.DENIED, 1), "eof")
    add("prepared_other_ipc_id", "PREPARED with another ipc_id: no COMMIT", G + N + r.encode_prepared(OTHER_IID)
        + res(r.APPROVED), "eof")
    add("prepared_malformed", "PREPARED with body_len 1: no COMMIT", G + N + r.encode_frame(r.PREPARED, IID, b"\x00")
        + res(r.APPROVED), "eof")
    add("prepared_bad_version", "PREPARED with version 2: no COMMIT", G + N + r.encode_frame(r.PREPARED, IID, version=2)
        + res(r.APPROVED), "eof")
    # The same streams delivered one byte at a time: frames arrive in pieces.
    add("approved_bytewise", "approval delivered one byte at a time", G + N + P + res(r.APPROVED), "eof",
        delivery="bytewise")
    add("not_dispatched_bytewise", "first-frame fallback delivered one byte at a time",
        G + res(r.NOT_DISPATCHED, 1), "eof", delivery="bytewise")
    add("user_chose_password_bytewise", "use-password delivered one byte at a time",
        G + N + res(r.USER_CHOSE_PASSWORD), "eof", delivery="bytewise")
    add("denied_bytewise", "deny delivered one byte at a time", G + N + res(r.DENIED, 1), "eof", delivery="bytewise")
    add("greeting_bytewise_then_timeout", "greeting in pieces, then silence after BEGIN", G, "timeout",
        delivery="bytewise")
    add("not_dispatched_after_notice_bytewise", "a violation delivered one byte at a time",
        G + N + res(r.NOT_DISPATCHED, 1), "eof", delivery="bytewise")
    add("partial_result_then_timeout", "10 bytes of a RESULT header, then silence", G + res(r.NOT_DISPATCHED, 1)[:10],
        "timeout")
    add("partial_notice_then_eof", "a NOTICE cut off inside its body, then EOF", G + N[:30], "eof")
    return seq


def precedence_frames() -> List[Dict[str, Any]]:
    """Frames with two faults: the error is the first failing check (§3.3, F7)."""
    def f(t, iid, body=b"", **kw):
        return r.encode_frame(t, iid, body, **kw)

    D, S = "daemon_to_shim", "shim_to_daemon"
    p16 = lambda n: struct.pack(">H", n)  # noqa: E731
    cases = [
        ("magic_then_version", "bad magic and version 1", D, f(r.GREETING, r.ZERO_ID, magic=b"XXXX", version=1),
         r.E_BAD_MAGIC),
        ("version_then_type", "version 1 and type 0x00", D, f(0x00, IID, version=1), r.E_BAD_VERSION),
        ("type_then_flags", "type 0x08 and flags 1", D, f(0x08, IID, flags=1), r.E_BAD_TYPE),
        ("flags_then_ipc_id", "flags 1 and a zero ipc_id on NOTICE", D, f(r.NOTICE, r.ZERO_ID, p16(0), flags=1),
         r.E_BAD_FLAGS),
        ("ipc_id_then_body_len", "GREETING with a non-zero ipc_id and body_len 1", D, f(r.GREETING, IID, b"\x00"),
         r.E_BAD_IPC_ID),
        ("body_len_then_utf8", "NOTICE over 258 bytes of invalid UTF-8", D, f(r.NOTICE, IID, p16(257) + b"\xff" * 257),
         r.E_BODY_TOO_LONG),
        ("truncated_then_utf8", "missing body bytes; present bytes invalid UTF-8", D,
         f(r.NOTICE, IID, p16(4) + b"\xff" * 4)[:29], r.E_TRUNCATED),
        ("length_then_utf8", "msg_len mismatch and invalid UTF-8", D, f(r.NOTICE, IID, p16(9) + b"\xff"),
         r.E_BAD_LENGTH),
        ("user_then_service", "empty user and a control character in service: user first", S,
         f(r.BEGIN, IID, struct.pack(">HHH", 0, 5, 0) + b"su\x01do"), r.E_BAD_FIELD_LENGTH),
        ("service_then_ruser", "service 65 bytes and ruser invalid UTF-8: service first", S,
         f(r.BEGIN, IID, struct.pack(">HHH", 5, 65, 1) + b"alice" + b"s" * 65 + b"\xff"), r.E_BAD_FIELD_LENGTH),
        ("utf8_then_characters", "user both invalid UTF-8 and with C0: UTF-8 first", S,
         f(r.BEGIN, IID, struct.pack(">HHH", 3, 4, 0) + b"\x01\xff\x02" + b"sudo"), r.E_BAD_UTF8),
    ]
    out = []
    for name, why, direction, data, err in cases:
        try:
            r.decode_frame(data, direction)
        except r.IpcError as e:
            assert e.code == err, (name, e.code, err)
        else:
            raise AssertionError(f"{name} decoded")
        out.append({"name": name, "why": why, "direction": direction, "bytes": data.hex(), "error": err})
    return out


def build_ipc() -> Dict[str, Any]:
    return {
        "spec": SPEC + ", §3",
        "generator": GEN,
        "notes": [
            "Bytes are lowercase hex. Strings in BEGIN are UTF-8 bytes in hex so invalid input can be expressed.",
            "Each invalid frame has one deliberate fault; later faults may follow from it (an oversized body_len "
            "also means the body is absent or a field is too long). The error is the first failing check.",
            "Frame decoding checks, in order: header length, magic, version, type for the direction, flags, "
            "ipc_id rule, body_len maximum, body present, then the body's fields.",
            "shim_sequences: the fake daemon writes daemon_bytes, then for end=eof half-closes its write side "
            "(the shim sees EOF while its own writes still succeed), for end=timeout stays silent until the "
            "shim's deadline. shim_writes is everything the shim must write (BEGIN, then COMMIT if any). "
            "The shim must use the vector's ipc_id (test hook) and reads exactly one GREETING before writing "
            "BEGIN; later bytes are handled after BEGIN.",
            "notices lists the sanitized NOTICE text the shim passes to pam_conv, in hex.",
            "delivery=bytewise: the fake daemon writes daemon_bytes one byte at a time with a short pause, so "
            "frames arrive in pieces; the expected result is unchanged.",
            "precedence_frames have two or more deliberate faults; the error is the first failing check in the order above "
            "(within a BEGIN body: user, then service, then ruser; each by length, UTF-8, then characters).",
            "On a connection, the shim compares a frame's ipc_id with its own at the header stage, before "
            "reading the body.",
        ],
        "frames": valid_frames(),
        "invalid_frames": invalid_frames(),
        "precedence_frames": precedence_frames(),
        "begin_encoding": begin_encoding(),
        "display_sanitization": display_sanitization(),
        "shim_sequences": shim_sequences(),
    }


# ==============================================================================
# Approval, SAS, keys, signatures, QR
# ==============================================================================

RFC7748_ALICE_PUB = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
RFC7748_BOB_PUB = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
ENROLLMENT_ID = bytes(range(0x10, 0x20))
CHANNEL_BINDING = hashlib.sha256(b"PocketPAM v2 vector channel binding").digest()
REQUEST_ID = bytes(range(0x20, 0x30))
NONCE = bytes(range(0x30, 0x50))
INVITATION_ID = bytes(range(0x50, 0x60))
DUMMY_SECRET = bytes([0xA5]) * 32   # dummy pattern, not a secret
DUMMY_PSK = bytes([0x5A]) * 32      # dummy pattern, not a secret
ISSUED_AT = 1790000000
G_SPKI = r.approval_pub_from_point(v1.P256_GX, v1.P256_GY)


def jnum(v: int) -> Any:
    """Many JSON parsers lose precision above 2^53 - 1, so larger unsigned
    integers are written as decimal strings."""
    return v if v < 2**53 else str(v)


def approval_cases() -> List[Dict[str, Any]]:
    base = dict(host_static_pub=RFC7748_ALICE_PUB, enrollment_id=ENROLLMENT_ID, channel_binding=CHANNEL_BINDING,
                request_id=REQUEST_ID, nonce=NONCE, account="alice", service="sudo", deadline_s=30,
                issued_at=ISSUED_AT)
    variants = [
        ("basic", "typical request (§6.3)", {}),
        ("deadline_23", "deadline_s 23 encodes in the initial byte", {"deadline_s": 23}),
        ("deadline_24", "deadline_s 24 needs a one-byte argument", {"deadline_s": 24}),
        ("issued_at_zero", "issued_at 0", {"issued_at": 0}),
        ("issued_at_2_32", "issued_at 2^32 needs an eight-byte argument", {"issued_at": 2**32}),
        ("issued_at_max", "issued_at 2^64 - 1 (a decimal string in JSON)", {"issued_at": 2**64 - 1}),
        ("account_23_bytes", "23-byte account: one-byte text header", {"account": "a" * 23}),
        ("account_24_bytes", "24-byte account: two-byte text header", {"account": "a" * 24}),
        ("account_256_bytes", "maximum account length", {"account": "a" * 256}),
        ("account_utf8", "text length counts UTF-8 bytes", {"account": "josé"}),
        # Each bound field changed alone: the signed bytes must change.
        ("other_host", "another host key, so host_id differs", {"host_static_pub": RFC7748_BOB_PUB}),
        ("other_enrollment", "enrollment_id differs", {"enrollment_id": ENROLLMENT_ID[:-1] + b"\x00"}),
        ("other_channel_binding", "channel_binding (the session) differs",
         {"channel_binding": hashlib.sha256(b"another session").digest()}),
        ("other_request_id", "request_id differs", {"request_id": REQUEST_ID[:-1] + b"\x00"}),
        ("other_nonce", "nonce differs", {"nonce": NONCE[:-1] + b"\x00"}),
        ("other_account", "account differs", {"account": "bob"}),
        ("other_service", "service differs", {"service": "login"}),
    ]
    out = []
    for name, why, over in variants:
        v = dict(base, **over)
        hid = r.host_id(v["host_static_pub"])
        full = r.approval_input(hid, v["enrollment_id"], v["channel_binding"], v["request_id"], v["nonce"],
                                v["account"], v["service"], v["deadline_s"], v["issued_at"])
        rec_in = {"host_static_pub": v["host_static_pub"].hex(), "host_id": hid.hex(),
                  "enrollment_id": v["enrollment_id"].hex(), "channel_binding": v["channel_binding"].hex(),
                  "request_id": v["request_id"].hex(), "nonce": v["nonce"].hex(), "account": v["account"],
                  "service": v["service"], "deadline_s": jnum(v["deadline_s"]), "issued_at": jnum(v["issued_at"])}
        out.append({"name": name, "why": why, "input": rec_in,
                    "expected_cbor": full[len(r.APPROVAL_PREFIX):].hex(), "expected": full.hex()})
    return out


# The v1 DER samples (tests/vectors/der.json), pinned here so that editing the v1
# file cannot change v2 coverage.
V1_DER_INPUTS = {
    "der_to_raw_normal":
        "3045022100801111111111111111111111111111111111111111111111111111111111111102207022222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_valid_sign_padding":
        "30450221009a1111111111111111111111111111111111111111111111111111111111111102200122222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_short_r":
        "3043021f1111111111111111111111111111111111111111111111111111111111111102207022222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_short_s":
        "30440221008011111111111111111111111111111111111111111111111111111111111111021f22222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_short_both_r_and_s":
        "3041021f11111111111111111111111111111111111111111111111111111111111111021e222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_negative_r":
        "30440220801111111111111111111111111111111111111111111111111111111111111102202022222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_redundant_zero_r":
        "30460221000111111111111111111111111111111111111111111111111111111111111102202022222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_high_s":
        "3045022020111111111111111111111111111111111111111111111111111111111111110221008022222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_overlong_r":
        "3046022101111111111111111111111111111111111111111111111111111111111111111102202222222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_overlong_s":
        "3046022011111111111111111111111111111111111111111111111111111111111111110221012222222222222222222222222222222222222222222222222222222222222222",
    "der_to_raw_reject_truncated":
        "3020021011111111111111111111111111111111",
    "der_to_raw_reject_trailing_bytes":
        "3045022100801111111111111111111111111111111111111111111111111111111111111102207022222222222222222222222222222222222222222222222222222222222222deadbeef",
}


def der_int(value: int) -> bytes:
    """Minimal DER INTEGER contents for value >= 0."""
    b = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + b if b[0] & 0x80 else b


def der_seq(r_contents: bytes, s_contents: bytes) -> bytes:
    """SEQUENCE { INTEGER, INTEGER } with correct outer and inner lengths."""
    body = b"\x02" + bytes([len(r_contents)]) + r_contents + b"\x02" + bytes([len(s_contents)]) + s_contents
    return b"\x30" + bytes([len(body)]) + body


def der_cases() -> List[Dict[str, Any]]:
    n = v1.P256_N
    half = n // 2
    r_ok, s_ok = int("11" * 32, 16), int("22" * 32, 16)
    out = []
    renamed = {
        "der_to_raw_reject_redundant_zero_r": "v1_input_redundant_zero_r_bad_outer_length",
        "der_to_raw_reject_overlong_r": "v1_input_overlong_r_bad_outer_length",
        "der_to_raw_reject_overlong_s": "v1_input_overlong_s_bad_outer_length",
    }
    for name in ["der_to_raw_normal", "der_to_raw_valid_sign_padding", "der_to_raw_short_r", "der_to_raw_short_s",
                 "der_to_raw_short_both_r_and_s", "der_to_raw_reject_high_s", "der_to_raw_reject_negative_r",
                 "der_to_raw_reject_redundant_zero_r", "der_to_raw_reject_overlong_r",
                 "der_to_raw_reject_overlong_s", "der_to_raw_reject_truncated", "der_to_raw_reject_trailing_bytes"]:
        der = bytes.fromhex(V1_DER_INPUTS[name])
        why = "same input as tests/vectors/der.json " + name
        if name == "der_to_raw_reject_high_s":
            why += "; v2 phones NORMALIZE high-S to n - s instead of rejecting (v1 der.json rejects)"
        if name in renamed:
            why += ("; that v1 sample declares the wrong SEQUENCE length, so it is rejected before its "
                    "component check (the component checks are covered by the cases below)")
        out.append(_der_record(renamed.get(name, name.replace("der_to_raw_", "v1_input_")), why, der))
    cases = [
        ("redundant_zero_r", "33-byte r with a 0x00 that is not a sign byte", der_seq(b"\x00" + b"\x11" * 32, der_int(s_ok)),
         "REJECT_INVALID_DER"),
        ("redundant_zero_s", "33-byte s with a 0x00 that is not a sign byte", der_seq(der_int(r_ok), b"\x00" + b"\x22" * 32),
         "REJECT_INVALID_DER"),
        ("overlong_r_33", "33-byte r magnitude", der_seq(b"\x01" + b"\x11" * 32, der_int(s_ok)),
         "REJECT_OVERLONG_COMPONENT"),
        ("overlong_s_33", "33-byte s magnitude", der_seq(der_int(r_ok), b"\x01" + b"\x22" * 32),
         "REJECT_OVERLONG_COMPONENT"),
        ("overlong_r_34_sign_padded", "sign byte plus a 33-byte magnitude", der_seq(b"\x00\x81" + b"\x11" * 32, der_int(s_ok)),
         "REJECT_OVERLONG_COMPONENT"),
        ("negative_s", "s with its top bit set and no sign byte", der_seq(der_int(r_ok), b"\x81" + b"\x22" * 31),
         "REJECT_INVALID_DER"),
        ("empty_s", "zero-length INTEGER", der_seq(der_int(r_ok), b""), "REJECT_INVALID_DER"),
        ("r_zero", "r = 0", der_seq(der_int(0), der_int(s_ok)), "REJECT_OUT_OF_RANGE"),
        ("s_zero", "s = 0", der_seq(der_int(r_ok), der_int(0)), "REJECT_OUT_OF_RANGE"),
        ("r_equals_n", "r = n", der_seq(der_int(n), der_int(s_ok)), "REJECT_OUT_OF_RANGE"),
        ("s_equals_n", "s = n (checked before normalization)", der_seq(der_int(r_ok), der_int(n)),
         "REJECT_OUT_OF_RANGE"),
        ("outer_tag_31", "outer tag 0x31 (SET) instead of 0x30 (SEQUENCE)",
         b"\x31" + der_seq(der_int(r_ok), der_int(s_ok))[1:], "REJECT_INVALID_DER"),
        ("outer_long_form_length", "outer length in long form (30 81 LL)",
         b"\x30\x81" + der_seq(der_int(r_ok), der_int(s_ok))[1:], "REJECT_INVALID_DER"),
        ("integer_tag_03", "r's tag is 0x03 (BIT STRING) instead of 0x02",
         der_seq(der_int(r_ok), der_int(s_ok)).replace(b"\x30\x44\x02", b"\x30\x44\x03", 1), "REJECT_INVALID_DER"),
        ("extra_byte_in_sequence", "a 0x00 after s inside the SEQUENCE",
         b"\x30\x45" + der_seq(der_int(r_ok), der_int(s_ok))[2:] + b"\x00", "REJECT_INVALID_DER"),
        ("redundant_zero_r_32", "32-byte r with a redundant leading zero", der_seq(b"\x00" + b"\x11" * 31, der_int(s_ok)),
         "REJECT_INVALID_DER"),
        ("negative_r_33", "33-byte r whose first byte is 0x80 (negative, not a sign byte)",
         der_seq(b"\x80" + b"\x11" * 32, der_int(s_ok)), "REJECT_INVALID_DER"),
        ("s_one", "s = 1 stays", der_seq(der_int(r_ok), der_int(1)), r_ok.to_bytes(32, "big") + (1).to_bytes(32, "big")),
        ("s_half", "s = floor(n/2) is low-S and stays", der_seq(der_int(r_ok), der_int(half)),
         r_ok.to_bytes(32, "big") + half.to_bytes(32, "big")),
        ("s_half_plus_one", "s = floor(n/2) + 1 is high-S: normalized to floor(n/2)", der_seq(der_int(r_ok), der_int(half + 1)),
         r_ok.to_bytes(32, "big") + half.to_bytes(32, "big")),
        ("s_n_minus_one", "s = n - 1 is high-S: normalized to 1", der_seq(der_int(r_ok), der_int(n - 1)),
         r_ok.to_bytes(32, "big") + (1).to_bytes(32, "big")),
    ]
    for name, why, der, want in cases:
        rec = _der_record(name, why, der)
        if isinstance(want, bytes):
            assert rec["expected"] == want.hex(), (name, rec)
        else:
            assert rec["error"] == want, (name, rec)
        out.append(rec)
    return out


def _der_record(name: str, why: str, der: bytes) -> Dict[str, Any]:
    try:
        return {"name": name, "why": why, "der": der.hex(), "expected": r.phone_der_to_raw_low_s(der).hex(),
                "error": None}
    except ValueError as e:
        return {"name": name, "why": why, "der": der.hex(), "expected": None, "error": str(e)}


def qr_cases() -> List[Dict[str, Any]]:
    import base64

    good = {1: 2, 2: RFC7748_ALICE_PUB, 3: INVITATION_ID, 4: DUMMY_SECRET, 5: "workstation", 6: "alice",
            7: ISSUED_AT + 120}
    body = r.cbor_encode(good)
    qr_ok = r.qr_encode(RFC7748_ALICE_PUB, INVITATION_ID, DUMMY_SECRET, "workstation", "alice", ISSUED_AT + 120)

    def qr_of(obj_or_raw) -> str:
        raw = obj_or_raw if isinstance(obj_or_raw, bytes) else r.cbor_encode(obj_or_raw)
        return "PPAM2:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def pairs(order, extra=b"") -> bytes:
        items = [r.cbor_encode(k) + (r.cbor_encode(good[k]) if k != 7 or not extra else extra) for k in order]
        return bytes([0xA0 + len(order)]) + b"".join(items)

    def flip_unused_bit() -> str:
        """A valid QR whose base64 ends with unused bits, with the lowest one set."""
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for k in range(1, 12):
            text = r.qr_encode(RFC7748_ALICE_PUB, INVITATION_ID, DUMMY_SECRET, "w" * k, "alice", ISSUED_AT + 120)
            if len(text[6:]) % 4 in (2, 3):
                last = alphabet.index(text[-1]) ^ 1  # the lowest bit of the last character is unused
                return text[:-1] + alphabet[last]
        raise AssertionError("no label length gives unused bits")

    valid = [
        ("basic", "typical invitation; the secret is a dummy pattern", "workstation", ISSUED_AT + 120),
        ("max_expiry", "expires_at 2^64 - 1 (display only; a decimal string in JSON)", "workstation", 2**64 - 1),
        ("empty_label", "host_label may be empty", "", ISSUED_AT + 120),
    ]
    out = []
    for name, why, label, expires in valid:
        text = r.qr_encode(RFC7748_ALICE_PUB, INVITATION_ID, DUMMY_SECRET, label, "alice", expires)
        assert r.qr_decode(text)["expires_at"] == expires
        out.append({"name": name, "why": why,
                    "input": {"host_static_pub": RFC7748_ALICE_PUB.hex(), "invitation_id": INVITATION_ID.hex(),
                              "invitation_secret": DUMMY_SECRET.hex(), "host_label": label, "account": "alice",
                              "expires_at": jnum(expires)},
                    "expected": text, "error": None})
    bad = [
        ("prefix_v1", "wrong prefix", "PPAM1:" + qr_ok[6:], "bad_prefix"),
        ("base64_padding", "padding characters are not allowed", qr_ok + "=" * (-len(qr_ok[6:]) % 4 or 4),
         "bad_base64"),
        ("base64_plus", "standard base64 '+' instead of base64url", qr_ok[:10] + "+" + qr_ok[11:], "bad_base64"),
        ("base64_trailing_bits", "non-zero unused bits in the last character", flip_unused_bit(), "bad_base64"),
        ("extra_key", "unknown key 8", qr_of({**good, 8: 0}), "bad_fields"),
        ("missing_key", "no account", qr_of({k: v for k, v in good.items() if k != 6}), "bad_fields"),
        ("duplicate_key", "key 6 twice, key 7 missing", qr_of(pairs([1, 2, 3, 4, 5, 6, 6])), "bad_cbor:duplicate_key"),
        ("unsorted_keys", "key 2 before key 1", qr_of(pairs([2, 1, 3, 4, 5, 6, 7])), "bad_cbor:unsorted_keys"),
        ("non_shortest_expiry", "expires_at in an eight-byte argument",
         qr_of(pairs([1, 2, 3, 4, 5, 6, 7], extra=b"\x1b" + (ISSUED_AT + 120).to_bytes(8, "big"))),
         "bad_cbor:non_shortest"),
        ("negative_expiry", "expires_at -1", qr_of(pairs([1, 2, 3, 4, 5, 6, 7], extra=b"\x20")), "bad_fields"),
        ("expiry_as_bytes", "expires_at as a byte string", qr_of({**good, 7: b"\x00"}), "bad_fields"),
        ("short_host_key", "31-byte host key", qr_of({**good, 2: RFC7748_ALICE_PUB[:31]}), "bad_fields"),
        ("long_host_key", "33-byte host key", qr_of({**good, 2: RFC7748_ALICE_PUB + b"\x00"}), "bad_fields"),
        ("short_invitation_id", "15-byte invitation_id", qr_of({**good, 3: INVITATION_ID[:15]}), "bad_fields"),
        ("long_secret", "33-byte invitation_secret", qr_of({**good, 4: DUMMY_SECRET + b"\x00"}), "bad_fields"),
        ("long_invitation_id", "17-byte invitation_id", qr_of({**good, 3: INVITATION_ID + b"\x00"}), "bad_fields"),
        ("short_secret", "31-byte invitation_secret", qr_of({**good, 4: DUMMY_SECRET[:31]}), "bad_fields"),
        ("empty_account", "account must be 1-256 bytes", qr_of({**good, 6: ""}), "bad_fields"),
        ("account_257", "account over 256 bytes", qr_of({**good, 6: "a" * 257}), "bad_fields"),
        ("long_label", "host_label over 64 bytes", qr_of({**good, 5: "h" * 65}), "bad_fields"),
        ("wire_version_3", "unknown wire_version", qr_of({**good, 1: 3}), "bad_fields"),
        ("control_char_label", "text rules apply (§6.1)", qr_of(body.replace(b"kworkstation", b"kworkstatio\x07")),
         "bad_cbor:bad_text"),
        ("nested_value", "an array where host_label belongs (depth 2)", qr_of({**good, 5: ["x"]}), "bad_cbor:too_deep"),
        ("trailing_cbor", "bytes after the map", qr_of(body + b"\x00"), "bad_cbor:trailing_bytes"),
    ]
    for name, why, text, err in bad:
        try:
            r.qr_decode(text)
            got = None
        except ValueError as e:
            got = str(e)
        assert got == err, (name, got, err)
        out.append({"name": name, "why": why, "qr": text, "expected": None, "error": err})
    return out


def build_approval_deterministic() -> Dict[str, Any]:
    hid = r.host_id(RFC7748_ALICE_PUB)
    pop = r.pop_input(hid, INVITATION_ID, CHANNEL_BINDING, G_SPKI)
    sas_inputs = [("zero_binding", bytes(32)), ("vector_binding", CHANNEL_BINDING)]
    i = 0
    while True:  # deterministic search for a code with a leading zero
        cb = hashlib.sha256(b"sas leading zero %d" % i).digest()
        if r.sas_code(cb).startswith("0"):
            sas_inputs.append(("leading_zero", cb))
            break
        i += 1
    sig_pattern = bytes(range(0x40, 0x80))
    decisions = [
        ("approve", "approve with a 64-byte signature: pad 51", r.DECISION_APPROVE, sig_pattern, None),
        ("deny", "deny: pad 118", r.DECISION_DENY, None, None),
        ("deny_no_window", "deny without the deny window (ADR 0013): the keys of deny, pad 118",
         r.DECISION_DENY_NO_WINDOW, None, None),
        ("use_password", "use_password: pad 118", r.DECISION_USE_PASSWORD, None, None),
        ("use_password_no_window", "use_password without the password window (ADR 0015): the keys of use_password, pad 118",
         r.DECISION_PASSWORD_NO_WINDOW, None, None),
        ("cannot_approve_1", "cannot_approve reason 1: pad 116", r.DECISION_CANNOT_APPROVE, None, 1),
        ("cannot_approve_2", "cannot_approve reason 2", r.DECISION_CANNOT_APPROVE, None, 2),
        ("cannot_approve_3", "cannot_approve reason 3", r.DECISION_CANNOT_APPROVE, None, 3),
    ]
    dec = []
    for name, why, kind, sig, reason in decisions:
        enc = r.encode_decision(REQUEST_ID, kind, sig, reason)
        _, fields = r.decode_message(enc)
        dec.append({"name": name, "why": why,
                    "input": {"request_id": REQUEST_ID.hex(), "decision": kind, "sig": hx(sig), "reason": reason},
                    "pad_len": len(fields["pad"]), "expected": enc.hex()})
    not_on_curve = r.approval_pub_from_point(v1.P256_GX, (v1.P256_GY + 1) % v1.P256_P)
    secp256k1 = bytes.fromhex("3056301006072a8648ce3d020106052b8104000a034200") + b"\x04" + bytes(64)
    pubs = [
        ("generator_point", "the P-256 base point G is a valid key encoding", G_SPKI, None),
        ("length_90", "one byte short", G_SPKI[:90], "bad_length"),
        ("length_92", "one byte long", G_SPKI + b"\x00", "bad_length"),
        ("other_curve_oid", "secp256k1 SubjectPublicKeyInfo", secp256k1[:91].ljust(91, b"\x00"), "bad_prefix"),
        ("compressed_marker", "0x02 instead of the uncompressed 0x04 marker", G_SPKI[:26] + b"\x02" + G_SPKI[27:],
         "bad_point_format"),
        ("x_equals_p", "x coordinate equal to p", r.approval_pub_from_point(v1.P256_P, v1.P256_GY),
         "coordinate_out_of_range"),
        ("not_on_curve", "G with y + 1", not_on_curve, "not_on_curve"),
        ("all_zero_point", "(0, 0) is not on the curve", r.approval_pub_from_point(0, 0), "not_on_curve"),
    ]
    pub_cases = []
    for name, why, spki, err in pubs:
        try:
            r.validate_approval_pub(spki)
            got = None
        except ValueError as e:
            got = str(e)
        assert got == err, (name, got, err)
        pub_cases.append({"name": name, "why": why, "approval_pub": spki.hex(), "error": err})
    return {
        "host_id": [{"name": n, "why": "SHA-256 of the 32-byte X25519 public key (RFC 7748 §6.1 test key)",
                     "host_static_pub": k.hex(), "expected": r.host_id(k).hex()}
                    for n, k in [("rfc7748_alice", RFC7748_ALICE_PUB), ("rfc7748_bob", RFC7748_BOB_PUB)]],
        "approval_input": approval_cases(),
        "pop_input": [{"name": "basic", "why": "enrollment proof of possession input (§6.3)",
                       "input": {"host_id": hid.hex(), "invitation_id": INVITATION_ID.hex(),
                                 "channel_binding": CHANNEL_BINDING.hex(), "approval_pub": G_SPKI.hex()},
                       "expected": pop.hex()}],
        "sas": [{"name": n, "why": "§7.3 step 5", "channel_binding": cb.hex(), "expected": r.sas_code(cb)}
                for n, cb in sas_inputs],
        "decision": dec,
        "approval_pub": pub_cases,
        "phone_der_to_raw": der_cases(),
        "qr": qr_cases(),
    }


APPROVAL_NOTES = [
    "Byte strings are hex. Unsigned integers of 2^53 or more are decimal strings. No private key is stored.",
    "Secret-typed fields (invitation secret, PSK) use fixed dummy patterns.",
    "phone_der_to_raw supersedes tests/vectors/der.json for v2 phones: a high-S DER signature is normalized "
    "to n - s after the range checks, never rejected.",
    "Signature verification (daemon) accepts only raw r || s with 1 <= r < n and 1 <= s <= n/2.",
    "keyed is rebuilt by --check from keyed.fixtures (real signatures, verified), so every case, verdict, and "
    "derived negative is fixed.",
]
KEYED_NOTES = "Made with an in-memory P-256 key that was discarded; only the public key and signatures are stored."


def _basic_approval_input() -> bytes:
    return r.approval_input(r.host_id(RFC7748_ALICE_PUB), ENROLLMENT_ID, CHANNEL_BINDING, REQUEST_ID, NONCE,
                            "alice", "sudo", 30, ISSUED_AT)


def _der_components(der: bytes) -> Tuple[int, int]:
    """r and s of a strict DER signature, before any normalization."""
    pos, vals = 2, []
    for _ in range(2):
        n = der[pos + 1]
        vals.append(int.from_bytes(v1.parse_der_integer(der[pos + 2:pos + 2 + n]), "big"))
        pos += 2 + n
    return vals[0], vals[1]


def keyed_from_fixtures(pub: bytes, der_low: bytes, der_high: bytes, pop_sig: bytes) -> Dict[str, Any]:
    """Every signature case, derived from three real signatures by one key."""
    n = v1.P256_N
    msg = _basic_approval_input()
    pop = r.pop_input(r.host_id(RFC7748_ALICE_PUB), INVITATION_ID, CHANNEL_BINDING, pub)
    raw_lo = r.phone_der_to_raw_low_s(der_low)
    raw_hi_norm = r.phone_der_to_raw_low_s(der_high)
    s_lo = int.from_bytes(raw_lo[32:], "big")
    raw_lo_as_high = raw_lo[:32] + (n - s_lo).to_bytes(32, "big")
    tampered = msg[:-1] + bytes([msg[-1] ^ 1])

    def case(name, why, message, sig, expected, other_pub=None):
        return {"name": name, "why": why, "message": message.hex(), "sig": sig.hex(),
                "approval_pub": hx(other_pub), "expected": expected}

    return {
        "approval_pub": pub.hex(),
        "notes": KEYED_NOTES,
        "fixtures": {"der_low_s": der_low.hex(), "der_high_s": der_high.hex(), "pop_sig": pop_sig.hex()},
        "signatures": [
            case("valid_low_s", "valid signature over the basic approval_input", msg, raw_lo, True),
            case("normalized_from_high_s", "phone-normalized form of a high-S signature is valid", msg, raw_hi_norm,
                 True),
            case("high_s_rejected", "the valid_low_s signature with s' = n - s (high-S) is rejected (§6.3)", msg,
                 raw_lo_as_high, False),
            case("tampered_message", "last byte of approval_input flipped", tampered, raw_lo, False),
            case("wrong_key", "verified with another valid key (G)", msg, raw_lo, False, other_pub=G_SPKI),
            case("r_zero", "r = 0", msg, bytes(32) + raw_lo[32:], False),
            case("s_zero", "s = 0", msg, raw_lo[:32] + bytes(32), False),
            case("r_equals_n", "r = n", msg, n.to_bytes(32, "big") + raw_lo[32:], False),
            case("short_signature", "63 bytes", msg, raw_lo[:63], False),
            case("long_signature", "65 bytes", msg, raw_lo + b"\x00", False),
            case("pop_valid", "valid proof of possession over pop_input for this key", pop, pop_sig, True),
        ],
        "der_samples": [
            {"name": "keystore_like_high_s", "why": "a real high-S DER signature; the phone normalizes it",
             "der": der_high.hex(), "expected": raw_hi_norm.hex()},
            {"name": "keystore_like_low_s", "why": "a real low-S DER signature, unchanged", "der": der_low.hex(),
             "expected": raw_lo.hex()},
        ],
    }


def build_approval_keyed() -> Dict[str, Any]:
    """Fresh fixtures from an in-memory key that is never stored."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    msg = _basic_approval_input()
    n = v1.P256_N

    def sign(m: bytes, want_high: bool) -> bytes:
        while True:
            der = key.sign(m, ec.ECDSA(hashes.SHA256()))
            if (decode_dss_signature(der)[1] > n // 2) == want_high:
                return der

    pop = r.pop_input(r.host_id(RFC7748_ALICE_PUB), INVITATION_ID, CHANNEL_BINDING, pub)
    pop_sig = r.phone_der_to_raw_low_s(sign(pop, want_high=False))
    return keyed_from_fixtures(pub, sign(msg, want_high=False), sign(msg, want_high=True), pop_sig)


def check_keyed(keyed: Dict[str, Any]) -> List[str]:
    """The fixtures must be genuine, and the whole section must be what they imply."""
    errors = []
    try:
        pub = bytes.fromhex(keyed["approval_pub"])
        fx = keyed["fixtures"]
        der_low, der_high = bytes.fromhex(fx["der_low_s"]), bytes.fromhex(fx["der_high_s"])
        pop_sig = bytes.fromhex(fx["pop_sig"])
        r.validate_approval_pub(pub)
        n = v1.P256_N
        if not _der_components(der_low)[1] <= n // 2:
            errors.append("fixture der_low_s is not low-S")
        if not _der_components(der_high)[1] > n // 2:
            errors.append("fixture der_high_s is not high-S")
        if _der_components(der_high)[0] == _der_components(der_low)[0]:
            errors.append("fixtures der_low_s and der_high_s share r (a malleated copy, not two signatures)")
        msg = _basic_approval_input()
        for label, der in (("der_low_s", der_low), ("der_high_s", der_high)):
            if not r.verify_signature(pub, msg, r.phone_der_to_raw_low_s(der)):
                errors.append(f"fixture {label} does not verify over the basic approval_input")
        pop = r.pop_input(r.host_id(RFC7748_ALICE_PUB), INVITATION_ID, CHANNEL_BINDING, pub)
        if not r.verify_signature(pub, pop, pop_sig):
            errors.append("fixture pop_sig does not verify over pop_input")
        rebuilt = json.loads(json.dumps(keyed_from_fixtures(pub, der_low, der_high, pop_sig)))
        if keyed != rebuilt:
            errors.append("keyed section differs from what its fixtures imply (cases, verdicts, or derived negatives)")
        for c in rebuilt["signatures"]:  # the reference must agree with every stored verdict
            other = bytes.fromhex(c["approval_pub"]) if c["approval_pub"] else pub
            if r.verify_signature(other, bytes.fromhex(c["message"]), bytes.fromhex(c["sig"])) != c["expected"]:
                errors.append(f"signature {c['name']} verdict differs from the reference")
    except (KeyError, ValueError, IndexError, TypeError, AttributeError) as e:
        errors.append(f"keyed section malformed: {e!r}")
    return errors


# ==============================================================================
# Wire: strict CBOR and message schemas
# ==============================================================================

def cbor_rejections() -> List[Dict[str, Any]]:
    cases = [
        ("trailing_bytes", "one item followed by a byte", "a1010100"),
        ("unsorted_keys", "key 2 before key 1", "a202010102"),
        ("duplicate_key", "key 1 twice", "a201010102"),
        ("non_shortest_uint", "5 in a one-byte argument", "a1011805"),
        ("non_shortest_uint16", "255 in a two-byte argument", "a1011900ff"),
        ("non_shortest_length", "bstr length 1 in a one-byte argument", "a101580100"),
        ("non_shortest_key", "key 1 in a one-byte argument", "a1180101"),
        ("indefinite_map", "indefinite-length map", "bf0101ff"),
        ("indefinite_bstr", "indefinite-length byte string", "a1015f4100ff"),
        ("indefinite_array", "indefinite-length array", "a1019fff"),
        ("tag", "tag 1 (epoch time)", "a101c11a00000000"),
        ("float_half", "half-precision float", "a101f93c00"),
        ("float_single", "single-precision float", "a101fa3f800000"),
        ("float_double", "double-precision float", "a101fb3ff0000000000000"),
        ("simple_false", "false", "a101f4"),
        ("simple_true", "true", "a101f5"),
        ("simple_null", "null", "a101f6"),
        ("simple_undefined", "undefined", "a101f7"),
        ("simple_small", "simple value 0", "a101e0"),
        ("reserved_info", "additional information 28", "a1011c"),
        ("invalid_utf8", "0xFF in a text string", "a10161ff"),
        ("overlong_utf8", "overlong encoding of '/'", "a10162c0af"),
        ("surrogate_utf8", "UTF-8-encoded surrogate U+D800", "a10163eda080"),
        ("text_c0", "U+0001 in a text string", "a1016101"),
        ("text_lf", "LF is C0 and not allowed in wire text", "a101610a"),
        ("text_tab", "TAB", "a1016109"),
        ("text_del", "DEL", "a101617f"),
        ("text_c1", "U+0085", "a10162c285"),
        ("text_bidi_rlo", "U+202E right-to-left override", "a10163e280ae"),
        ("text_bidi_isolate", "U+2066 left-to-right isolate", "a10163e281a6"),
        ("text_replacement_char", "U+FFFD", "a10163efbfbd"),
        ("key_text", "text key", "a1616101"),
        ("key_negative", "negative integer key", "a12001"),
        ("key_bytes", "byte-string key", "a1410001"),
        ("too_deep", "map in array in map (depth 3)", "a10181a10101"),
        ("too_deep_arrays", "array in array in map", "a1018181 00".replace(" ", "")),
        ("truncated_map", "map of 2 with one pair", "a20101"),
        ("truncated_bstr", "bstr length 32 with no bytes", "a1015820"),
        ("truncated_head", "one-byte argument missing", "a10118"),
        ("non_shortest_text_length", "text length 1 in a one-byte argument", "a101780161"),
        ("non_shortest_map_length", "map length 1 in a one-byte argument", "b8010101"),
        ("non_shortest_array_length", "array length 1 in a one-byte argument", "a101980101"),
        ("indefinite_text", "indefinite-length text string", "a1017f6161ff"),
        ("nested_tag", "tag on a value inside the map", "a101c101"),
        ("text_c1_first", "U+0080, first C1", "a10162c280"),
        ("text_c1_last", "U+009F, last C1", "a10162c29f"),
        ("text_bidi_lre", "U+202A, first of the embedding range", "a10163e280aa"),
        ("text_bidi_pdi", "U+2069, last of the isolate range", "a10163e281a9"),
        ("non_shortest_negative", "-1 in a one-byte argument", "a1013800"),
        ("non_shortest_uint32", "5 in a four-byte argument", "a1011a00000005"),
        ("non_shortest_uint64", "5 in an eight-byte argument", "a1011b0000000000000005"),
        ("non_shortest_bstr_length16", "bstr length 1 in a two-byte argument", "a101590001ff"),
        ("non_shortest_bstr_length32", "bstr length 1 in a four-byte argument", "a1015a00000001ff"),
        ("non_shortest_text_length16", "text length 1 in a two-byte argument", "a10179000161"),
        ("non_shortest_text_length32", "text length 1 in a four-byte argument", "a1017a0000000161"),
        ("non_shortest_array_length16", "array length 1 in a two-byte argument", "a10199000101"),
        ("non_shortest_map_length16", "map length 1 in a two-byte argument", "b900010101"),
        ("simple_extended", "extended simple value 32", "a101f820"),
    ]
    out = []
    for name, why, h in cases:
        data = bytes.fromhex(h)
        try:
            r.cbor_decode_strict(data)
        except r.CborError as e:
            out.append({"name": name, "why": why, "bytes": h, "error": e.code})
            continue
        raise AssertionError(f"{name} accepted")
    return out


def text_accepts() -> List[Dict[str, Any]]:
    texts = [("ascii", "alice"), ("accented", "josé"), ("cjk", "承認"), ("emoji", "🔐"),
             ("rlm_mark", "a‏b"), ("nbsp", "a b"), ("empty", ""),
             # Just outside each rejected range (revision 21 boundaries).
             ("space_and_tilde", " ~"), ("u2029_before_bidi", "a\u2029b"), ("u202f_after_bidi", "a\u202fb"),
             ("u2065_before_isolates", "a\u2065b"), ("u206a_after_isolates", "a\u206ab"),
             ("ufffc_before_replacement", "a\ufffcb"), ("ufffe_after_replacement", "a\ufffeb")]
    out = []
    for name, t in texts:
        data = r.cbor_encode({1: t})
        assert r.cbor_decode_strict(data) == {1: t}
        why = "accepted"
        if name == "rlm_mark":
            why = "U+200F is not in the §6.1 bidi ranges, so it is accepted"
        out.append({"name": name, "why": why, "bytes": data.hex(), "text": t})
    return out


def named_json(fields: Dict[str, Any]) -> Dict[str, Any]:
    def conv(v):
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, list):
            return [x.hex() for x in v]
        if isinstance(v, int):
            return jnum(v)
        return v
    return {k: conv(v) for k, v in fields.items()}


def messages_valid() -> List[Dict[str, Any]]:
    att3 = [bytes([i]) * 10 for i in range(1, 4)]
    att_max = [bytes([i]) * 4096 for i in range(1, 4)]
    msgs = [
        ("hello_session", "HELLO mode 1", "HELLO",
         {"wire_version": 2, "mode": 1, "id": ENROLLMENT_ID, "sent_at": ISSUED_AT}),
        ("hello_enrollment", "HELLO mode 2", "HELLO",
         {"wire_version": 2, "mode": 2, "id": INVITATION_ID, "sent_at": ISSUED_AT}),
        ("hello_sent_at_max", "HELLO sent_at 2^64 - 1 (decodes; the clock window rejects it)", "HELLO",
         {"wire_version": 2, "mode": 1, "id": ENROLLMENT_ID, "sent_at": 2**64 - 1}),
        ("hello_ack", "HELLO_ACK", "HELLO_ACK", {"wire_version": 2, "host_label": "workstation"}),
        ("hello_ack_empty_label", "host_label may be empty", "HELLO_ACK", {"wire_version": 2, "host_label": ""}),
        ("request", "REQUEST", "REQUEST", {"request_id": REQUEST_ID, "nonce": NONCE, "account": "alice",
                                            "service": "sudo", "deadline_s": 30, "issued_at": ISSUED_AT}),
        ("request_bounds", "REQUEST at its bounds", "REQUEST",
         {"request_id": REQUEST_ID, "nonce": NONCE, "account": "a" * 256, "service": "s" * 64,
          "deadline_s": 120, "issued_at": 2**40}),
        ("received", "RECEIVED", "RECEIVED", {"request_id": REQUEST_ID}),
        ("close", "CLOSE approved_used", "CLOSE", {"request_id": REQUEST_ID, "outcome": 1}),
        ("close_rejected", "CLOSE rejected", "CLOSE", {"request_id": REQUEST_ID, "outcome": 7}),
        ("ping_zero", "PING seq 0 (the readiness message)", "PING", {"seq": 0}),
        ("ping_seq_2_63", "PING seq 2^63 (above the signed 64-bit range)", "PING", {"seq": 2**63}),
        ("pong_seq_max", "PONG seq 2^64 - 1", "PONG", {"seq": 2**64 - 1}),
        ("request_issued_at_max", "REQUEST issued_at 2^64 - 1", "REQUEST",
         {"request_id": REQUEST_ID, "nonce": NONCE, "account": "alice", "service": "sudo", "deadline_s": 30,
          "issued_at": 2**64 - 1}),
        ("pong_large", "PONG with a 9-byte seq", "PONG", {"seq": 2**40}),
        ("error", "ERROR without detail", "ERROR", {"code": 1}),
        ("error_detail", "ERROR with detail", "ERROR", {"code": 4, "detail": "internal"}),
        ("enroll_offer", "ENROLL_OFFER without attestation", "ENROLL_OFFER",
         {"approval_pub": G_SPKI, "device_label": "Pixel", "pop_sig": bytes(range(64))}),
        ("enroll_offer_attestation", "ENROLL_OFFER with three small certificates", "ENROLL_OFFER",
         {"approval_pub": G_SPKI, "device_label": "Pixel", "pop_sig": bytes(range(64)), "attestation": att3}),
        ("enroll_offer_max_attestation", "three 4096-byte certificates stay within the 16384-byte cap",
         "ENROLL_OFFER", {"approval_pub": G_SPKI, "device_label": "d" * 64, "pop_sig": bytes(range(64)),
                          "attestation": att_max}),
        ("enroll_confirmed", "ENROLL_CONFIRMED", "ENROLL_CONFIRMED", {}),
        ("enroll_accept", "ENROLL_ACCEPT; the PSK is a dummy pattern", "ENROLL_ACCEPT",
         {"enrollment_id": ENROLLMENT_ID, "psk": DUMMY_PSK, "account": "alice", "host_label": "workstation"}),
        ("enroll_done", "ENROLL_DONE", "ENROLL_DONE", {"enrollment_id": ENROLLMENT_ID}),
        ("enroll_reject", "ENROLL_REJECT reason 5", "ENROLL_REJECT", {"reason": 5}),
        ("enroll_active", "ENROLL_ACTIVE", "ENROLL_ACTIVE", {"enrollment_id": ENROLLMENT_ID}),
        ("enroll_offer_label_unicode", "device_label with accents, CJK, emoji, and U+200F (all allowed)",
         "ENROLL_OFFER", {"approval_pub": G_SPKI, "device_label": "José 承認 🔐\u200f", "pop_sig": bytes(range(64))}),
        ("error_detail_unicode", "ERROR detail with non-ASCII text", "ERROR", {"code": 1, "detail": "délai 承認"}),
        ("enroll_offer_label_64_bytes", "device_label of exactly 64 bytes in two-byte characters", "ENROLL_OFFER",
         {"approval_pub": G_SPKI, "device_label": "\u00e9" * 32, "pop_sig": bytes(range(64))}),
        ("error_detail_128_bytes", "detail of exactly 128 bytes in two-byte characters", "ERROR",
         {"code": 1, "detail": "\u00e9" * 64}),
    ]
    out = []
    for name, why, mname, fields in msgs:
        data = r.encode_message(mname, fields)
        got_name, got = r.decode_message(data)
        assert got_name == mname and got == fields, name
        out.append({"name": name, "why": why, "message": mname, "fields": named_json(fields), "bytes": data.hex()})
    for case in [c for c in json.loads(json.dumps(build_approval_deterministic()["decision"]))]:
        out.append({"name": "decision_" + case["name"], "why": case["why"], "message": "DECISION",
                    "fields": {k: v for k, v in dict(case["input"], pad="00" * case["pad_len"]).items()
                               if v is not None},
                    "bytes": case["expected"]})
    return out


def raw_decision_144(fields: Dict[int, Any]) -> bytes:
    """A DECISION map with key 5 padding chosen so the whole encoding is
    exactly 144 bytes, bypassing the encoder's field checks (so only the
    deliberate fault remains)."""
    for pad_len in range(0, r.DECISION_LEN):
        out = r.cbor_encode({**fields, 5: bytes(pad_len)})
        if len(out) == r.DECISION_LEN:
            return out
    raise ValueError("no padding length gives 144 bytes")


# Every character class §6.1 rejects in text, with both ends of each range.
FORBIDDEN_TEXT = [
    ("tab", "\t"), ("lf", "\n"), ("esc", "\x1b"), ("nul", "\x00"), ("us", "\x1f"), ("del", "\x7f"),
    ("c1_first", "\u0080"), ("c1_last", "\u009f"),
    ("lre", "\u202a"), ("rle", "\u202b"), ("pdf", "\u202c"), ("lro", "\u202d"), ("rlo", "\u202e"),
    ("lri", "\u2066"), ("rli", "\u2067"), ("fsi", "\u2068"), ("pdi", "\u2069"), ("replacement", "\ufffd"),
]


def structural_message_cases(raw) -> List[Any]:
    """T11 (Codex R1): §6.1 structural faults inside an otherwise valid ERROR
    message, rejected by the message decoder itself, plus a two-fault case
    showing that text rules come before the schema."""
    base = "a3" "0007" "0101" "026178"  # {0: 7, 1: 1, 2: "x"}
    cases = [
        ("msg_duplicate_key", "ERROR with key 1 twice", "a3" "0007" "0101" "0101", "duplicate_key"),
        ("msg_unsorted_keys", "ERROR with key 2 before key 1", "a3" "0007" "026178" "0101", "unsorted_keys"),
        ("msg_tag", "ERROR code tagged", "a3" "0007" "01c101" "026178", "tag"),
        ("msg_float", "ERROR code as a half float", "a3" "0007" "01f93c00" "026178", "float_or_simple"),
        ("msg_simple", "ERROR code as true", "a3" "0007" "01f5" "026178", "float_or_simple"),
        ("msg_indefinite_map", "ERROR as an indefinite-length map", "bf" "0007" "0101" "026178" "ff",
         "indefinite_length"),
        ("msg_non_shortest_value", "ERROR code 1 in a one-byte argument", "a3" "0007" "011801" "026178",
         "non_shortest"),
        ("msg_non_shortest_type", "type 7 in a one-byte argument", "a3" "001807" "0101" "026178", "non_shortest"),
        ("msg_invalid_utf8", "ERROR detail not UTF-8", "a3" "0007" "0101" "0261ff", "invalid_utf8"),
        ("msg_trailing", "ERROR followed by a byte", base + "00", "trailing_bytes"),
        ("msg_truncated", "ERROR missing its last byte", base[:-2], "truncated"),
    ]
    out = [(n, w, bytes.fromhex(h), e) for n, w, h, e in cases]
    out.append(("msg_too_deep", "ENROLL_OFFER attestation holding an array (depth 3)",
                raw({0: 0x10, 1: G_SPKI, 2: "x", 3: bytes(64), 4: [[b"a"]]}), "too_deep"))
    out.append(("msg_bad_text_before_schema", "ERROR code 5 (bad value) and an ESC in detail: text rules first",
                raw({0: 0x07, 1: 5, 2: "a\x1bb"}), "bad_text"))
    return out


def label_text_cases(raw) -> List[Any]:
    """T11: control and bidi characters in device_label, detail, and host_label."""
    out = []
    for cname, ch in FORBIDDEN_TEXT:
        label = "Pix" + ch + "el"
        out.append((f"device_label_{cname}", f"ENROLL_OFFER device_label with {cname}",
                    raw({0: 0x10, 1: G_SPKI, 2: label, 3: bytes(range(64))}), "bad_text"))
        out.append((f"error_detail_{cname}", f"ERROR detail with {cname}",
                    raw({0: 0x07, 1: 1, 2: label}), "bad_text"))
    for cname, ch in [("esc", "\x1b"), ("rlo", "\u202e"), ("replacement", "\ufffd")]:
        out.append((f"host_label_{cname}", f"HELLO_ACK host_label with {cname}",
                    raw({0: 0x21, 1: 2, 2: "work" + ch + "station"}), "bad_text"))
    return out


def messages_invalid() -> List[Dict[str, Any]]:
    req = {"request_id": REQUEST_ID, "nonce": NONCE, "account": "alice", "service": "sudo",
           "deadline_s": 30, "issued_at": ISSUED_AT}

    def m(name, **over):
        f = dict(req if name == "REQUEST" else {}, **over)
        return r.encode_message(name, f)

    def raw(obj):
        return r.cbor_encode(obj)

    dec_ok = r.encode_decision(REQUEST_ID, r.DECISION_DENY)
    cases = [
        ("array_top", "top level is an array", raw([1]), r.W_NOT_MAP),
        ("map_without_type", "no key 0", raw({1: REQUEST_ID}), r.W_NOT_MAP),
        ("unknown_type", "type 0x08", raw({0: 0x08}), r.W_UNKNOWN_TYPE),
        ("unknown_type_0x22", "type 0x22", raw({0: 0x22}), r.W_UNKNOWN_TYPE),
        ("type_as_text", "type is not an integer", raw({0: "REQUEST"}), r.W_UNKNOWN_TYPE),
        ("request_missing_nonce", "REQUEST without nonce",
         raw({0: 1, 1: REQUEST_ID, 3: "alice", 4: "sudo", 5: 30, 6: ISSUED_AT}), r.W_MISSING_KEY),
        ("request_extra_key", "REQUEST with key 7", raw({0: 1, 1: REQUEST_ID, 2: NONCE, 3: "alice", 4: "sudo",
                                                         5: 30, 6: ISSUED_AT, 7: 0}), r.W_UNKNOWN_KEY),
        ("request_deadline_0", "deadline_s 0", m("REQUEST", deadline_s=0), r.W_BAD_VALUE),
        ("request_deadline_121", "deadline_s 121", m("REQUEST", deadline_s=121), r.W_BAD_VALUE),
        ("request_account_empty", "account empty", m("REQUEST", account=""), r.W_BAD_VALUE),
        ("request_account_257", "account 257 bytes", m("REQUEST", account="a" * 257), r.W_BAD_VALUE),
        ("request_service_65", "service 65 bytes", m("REQUEST", service="s" * 65), r.W_BAD_VALUE),
        ("request_id_15", "request_id 15 bytes", m("REQUEST", request_id=REQUEST_ID[:15]), r.W_BAD_VALUE),
        ("request_account_bytes", "account as a byte string", m("REQUEST", account=b"alice"), r.W_BAD_VALUE),
        ("request_nonce_text", "nonce as text", m("REQUEST", nonce="n" * 32), r.W_BAD_VALUE),
        ("request_negative_deadline", "deadline_s -1",
         bytes.fromhex(m("REQUEST").hex().replace("05181e", "0520")), r.W_BAD_VALUE),
        ("hello_version_3", "wire_version 3",
         m("HELLO", wire_version=3, mode=1, id=ENROLLMENT_ID, sent_at=ISSUED_AT), r.W_BAD_VALUE),
        ("hello_mode_3", "mode 3", m("HELLO", wire_version=2, mode=3, id=ENROLLMENT_ID, sent_at=ISSUED_AT),
         r.W_BAD_VALUE),
        ("hello_missing_sent_at", "HELLO without sent_at (revision 20)",
         raw({0: 0x20, 1: 2, 2: 1, 3: ENROLLMENT_ID}), r.W_MISSING_KEY),
        ("hello_sent_at_text", "sent_at as text",
         raw({0: 0x20, 1: 2, 2: 1, 3: ENROLLMENT_ID, 4: "1790000000"}), r.W_BAD_VALUE),
        ("close_outcome_8", "outcome 8", m("CLOSE", request_id=REQUEST_ID, outcome=8), r.W_BAD_VALUE),
        ("error_code_5", "code 5", m("ERROR", code=5), r.W_BAD_VALUE),
        ("error_detail_129", "detail 129 bytes", m("ERROR", code=1, detail="d" * 129), r.W_BAD_VALUE),
        ("decision_approve_without_sig", "approve needs sig (padded to 144 so only sig is wrong)",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 1, "pad": bytes(118)}),
         r.W_BAD_VALUE),
        ("decision_deny_with_sig", "deny must not carry sig",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 2, "sig": bytes(64), "pad": bytes(51)}),
         r.W_BAD_VALUE),
        ("decision_cannot_approve_without_reason", "cannot_approve needs reason",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 4, "pad": bytes(118)}), r.W_BAD_VALUE),
        ("decision_approve_with_reason", "reason only for cannot_approve",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 1, "sig": bytes(64), "reason": 1,
                                       "pad": bytes(49)}), r.W_BAD_VALUE),
        ("decision_reason_4", "reason 4",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 4, "reason": 4, "pad": bytes(116)}),
         r.W_BAD_VALUE),
        ("decision_kind_7", "decision 7 (6 is use_password without the password window since revision 40)",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 7, "pad": bytes(118)}), r.W_BAD_VALUE),
        ("decision_password_no_window_with_sig", "use_password without the password window must not carry sig",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 6, "sig": bytes(64), "pad": bytes(51)}),
         r.W_BAD_VALUE),
        ("decision_deny_no_window_with_sig", "deny without the deny window must not carry sig",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 5, "sig": bytes(64), "pad": bytes(51)}),
         r.W_BAD_VALUE),
        ("decision_nonzero_pad", "pad must be zero bytes", dec_ok[:-1] + b"\x01", r.W_BAD_VALUE),
        ("decision_143", "one pad byte short",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 2, "pad": bytes(117)}),
         r.W_DECISION_LENGTH),
        ("decision_145", "one pad byte long",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 2, "pad": bytes(119)}),
         r.W_DECISION_LENGTH),
        ("decision_sig_63", "approve with a 63-byte signature, padded to exactly 144 bytes",
         raw_decision_144({0: 3, 1: REQUEST_ID, 2: 1, 3: bytes(range(63))}), r.W_BAD_VALUE),
        ("decision_sig_65", "approve with a 65-byte signature, padded to exactly 144 bytes",
         raw_decision_144({0: 3, 1: REQUEST_ID, 2: 1, 3: bytes(range(65))}), r.W_BAD_VALUE),
        ("decision_missing_pad", "pad is required",
         r.encode_message("DECISION", {"request_id": REQUEST_ID, "decision": 2}), r.W_MISSING_KEY),
        ("enroll_offer_pub_90", "approval_pub 90 bytes",
         m("ENROLL_OFFER", approval_pub=G_SPKI[:90], device_label="x", pop_sig=bytes(64)), r.W_BAD_VALUE),
        ("enroll_offer_4_certs", "four attestation entries",
         m("ENROLL_OFFER", approval_pub=G_SPKI, device_label="x", pop_sig=bytes(64), attestation=[b"a"] * 4),
         r.W_BAD_VALUE),
        ("enroll_offer_cert_4097", "one attestation entry of 4097 bytes",
         m("ENROLL_OFFER", approval_pub=G_SPKI, device_label="x", pop_sig=bytes(64), attestation=[b"a" * 4097]),
         r.W_BAD_VALUE),
        ("enroll_offer_label_65", "device_label 65 bytes",
         m("ENROLL_OFFER", approval_pub=G_SPKI, device_label="x" * 65, pop_sig=bytes(64)), r.W_BAD_VALUE),
        ("enroll_accept_account_empty", "ENROLL_ACCEPT account empty",
         m("ENROLL_ACCEPT", enrollment_id=ENROLLMENT_ID, psk=DUMMY_PSK, account="", host_label="h"), r.W_BAD_VALUE),
        ("enroll_reject_reason_6", "reason 6", m("ENROLL_REJECT", reason=6), r.W_BAD_VALUE),
        ("enroll_confirmed_extra_key", "ENROLL_CONFIRMED carries no fields", raw({0: 0x11, 1: 0}), r.W_UNKNOWN_KEY),
        ("oversized", "16385 bytes are rejected before parsing", b"\x00" * 16385, r.W_TOO_LARGE),
        ("request_bidi_account", "text rules reach message fields",
         bytes.fromhex(m("REQUEST", account="alic‮").hex()), "bad_text"),
    ] + label_text_cases(raw) + structural_message_cases(raw) + [
        # T11 (Codex R3): remaining field limits, with multibyte byte-length boundaries.
        ("request_service_empty", "service empty", m("REQUEST", service=""), r.W_BAD_VALUE),
        ("hello_ack_host_label_65", "host_label 65 bytes", raw({0: 0x21, 1: 2, 2: "h" * 65}), r.W_BAD_VALUE),
        ("enroll_offer_pop_sig_63", "pop_sig 63 bytes",
         raw({0: 0x10, 1: G_SPKI, 2: "x", 3: bytes(63)}), r.W_BAD_VALUE),
        ("enroll_offer_attestation_text", "an attestation entry that is text, not bytes",
         raw({0: 0x10, 1: G_SPKI, 2: "x", 3: bytes(64), 4: ["a"]}), r.W_BAD_VALUE),
        ("enroll_offer_label_65_bytes_33_chars", "device_label of 65 bytes but 33 characters",
         raw({0: 0x10, 1: G_SPKI, 2: "\u00e9" * 32 + "a", 3: bytes(64)}), r.W_BAD_VALUE),
        ("error_detail_129_bytes_65_chars", "detail of 129 bytes but 65 characters",
         raw({0: 0x07, 1: 1, 2: "\u00e9" * 64 + "a"}), r.W_BAD_VALUE),
    ]
    out = []
    for name, why, data, err in cases:
        try:
            r.decode_message(data)
            got = None
        except r.WireError as e:
            got = e.code
        except r.CborError as e:
            got = e.code
        assert got == err, (name, got, err)
        out.append({"name": name, "why": why, "bytes": data.hex(), "error": err})
    return out


def display_escape() -> List[Dict[str, Any]]:
    cases = [
        ("plain", "printable ASCII is unchanged", "Pixel 8 (work)"),
        ("backslash", "a backslash is doubled", "a\\b"),
        ("literal_escape_text", "text that looks like an escape stays unambiguous", "a\\u{41}"),
        ("esc_sequence", "an ANSI escape cannot act", "\x1b[31mred\x1b[0m"),
        ("newline", "LF and CR", "a\nb\rc"),
        ("nul_del", "NUL and DEL", "a\x00b\x7fc"),
        ("c1", "C1 U+009B (a one-character CSI)", "\u009b31m"),
        ("bidi", "U+202E right-to-left override", "abc\u202edef"),
        ("accented", "non-ASCII letters", "José"),
        ("cjk_emoji", "CJK and a supplementary-plane emoji", "承認🔐"),
        ("replacement", "U+FFFD", "a\ufffdb"),
        ("empty", "empty", ""),
        ("ascii_boundaries", "U+001F and U+007F are escaped; U+0020 and U+007E are not", "\x1f ~\x7f"),
        ("max_scalar", "U+10FFFF, the largest code point", "\U0010ffff"),
        ("longest_detail", "a 128-byte detail of two-byte characters", "\u00e9" * 64),
        ("longest_label_4byte", "a 64-byte label of four-byte characters", "\U0001f510" * 16),
    ]
    out = []
    for name, why, text in cases:
        esc = r.escape_display(text)
        assert all(0x20 <= ord(c) <= 0x7E for c in esc), name
        out.append({"name": name, "why": why, "text_utf8": text.encode("utf-8").hex(), "escaped": esc})
    return out


def build_wire() -> Dict[str, Any]:
    return {
        "spec": SPEC + ", §6.1-§6.2",
        "generator": GEN,
        "notes": [
            "cbor_rejections are rejected by the strict decoder alone; message schemas are not involved.",
            "A top-level map is depth 1; an array or map inside it is depth 2; deeper nesting is rejected.",
            "messages_valid gives each message's named fields (byte strings in hex, text as strings, "
            "unsigned integers as numbers, or as decimal strings from 2^53 up) and its exact canonical encoding.",
            "messages_invalid cases are rejected by decoding then schema checks; the error names the first "
            "failing check.",
            "DECISION is always exactly 144 bytes: pad lengths 51 (approve), 118 (deny, use_password), "
            "116 (cannot_approve).",
            "display_escape gives the UTF-8 of phone-supplied text and exactly how ctl and logs show it "
            "(§6.1, revision 21).",
        ],
        "cbor_rejections": cbor_rejections(),
        "text_accepts": text_accepts(),
        "messages_valid": messages_valid(),
        "messages_invalid": messages_invalid(),
        "display_escape": display_escape(),
    }


# ==============================================================================
# Admin protocol (§7.2, §15 T12)
# ==============================================================================

def build_admin() -> Dict[str, Any]:
    def frame(name: str, **fields: Any) -> bytes:
        return r.encode_admin_frame(name, fields)

    def raw(obj: Dict[int, Any]) -> bytes:
        body = r.cbor_encode(obj)
        return len(body).to_bytes(2, "big") + body

    valid = [
        ("enroll_start", "ENROLL_START", True, {"account": "alice"}),
        ("enroll_start_256", "account of 256 bytes", True, {"account": "a" * 256}),
        ("enroll_start_unicode", "non-ASCII account", True, {"account": "jos\u00e9"}),
        ("enroll_code", "ENROLL_CODE", True, {"code": "012345"}),
        ("cancel", "CANCEL", True, {}),
        ("revoke", "REVOKE", True, {"account": "alice"}),
        ("status", "STATUS", True, {"account": "alice"}),
        ("invitation", "INVITATION", False, {"qr": "PPAM2:" + "A" * 100, "expires_in_s": 120}),
        ("invitation_qr_1024", "qr of 1024 bytes", False, {"qr": "P" * 1024, "expires_in_s": 1}),
        ("code_needed", "CODE_NEEDED", False, {"device_label": "Pixel"}),
        ("code_needed_empty", "empty device_label", False, {"device_label": ""}),
        ("code_needed_label_64", "device_label of 64 bytes in two-byte characters", False,
         {"device_label": "\u00e9" * 32}),
        ("done", "DONE", False, {"outcome": 7}),
        ("failed", "FAILED", False, {"code": 10}),
    ]
    frames_valid = []
    for name, why, from_ctl, fields in valid:
        mtype = name.upper() if name.upper() in r.ADMIN_TYPES else {
            "ENROLL_START_256": "ENROLL_START", "ENROLL_START_UNICODE": "ENROLL_START",
            "INVITATION_QR_1024": "INVITATION", "CODE_NEEDED_EMPTY": "CODE_NEEDED",
            "CODE_NEEDED_LABEL_64": "CODE_NEEDED"}[name.upper()]
        data = frame(mtype, **fields)
        got_name, got_fields, used = r.decode_admin_frame(data, from_ctl)
        assert (got_name, got_fields, used) == (mtype, fields, len(data)), name
        frames_valid.append({"name": name, "why": why, "from_ctl": from_ctl, "type": mtype,
                             "fields": named_json(fields), "bytes": data.hex()})

    start = frame("ENROLL_START", account="alice")
    invalid = [
        ("empty", "no header", b"", True, "truncated"),
        ("half_header", "one header byte", b"\x00", True, "truncated"),
        ("len_zero", "len 0", b"\x00\x00", True, "bad_length"),
        ("len_2049", "len above 2048, rejected before the body is read", b"\x08\x01", True, "too_large"),
        ("short_body", "len says one more byte than present", start[:-1], True, "truncated"),
        ("not_canonical", "a non-shortest integer inside", b"\x00\x04\xa1\x00\x18\x01", True, "non_shortest"),
        ("body_trailing", "len covers a byte after the map", (len(start) - 1).to_bytes(2, "big") + start[2:] + b"\x00", True, "trailing_bytes"),
        ("bidi_account", "account with U+202E", raw({0: 0x01, 1: "al\u202eice"}), True, "bad_text"),
        ("not_a_map", "an array", raw_array([1]), True, "not_a_map"),
        ("unknown_type", "type 0x06", raw({0: 0x06}), True, "unknown_type"),
        ("unknown_type_0x85", "type 0x85", raw({0: 0x85}), False, "unknown_type"),
        ("wrong_direction_to_daemon", "DONE sent by ctl", raw({0: 0x83, 1: 1}), True, "wrong_direction"),
        ("wrong_direction_to_ctl", "REVOKE sent by the daemon", raw({0: 0x04, 1: "alice"}), False, "wrong_direction"),
        ("missing_account", "ENROLL_START without account", raw({0: 0x01}), True, "missing_key"),
        ("extra_key", "CANCEL with key 1", raw({0: 0x03, 1: 0}), True, "unknown_key"),
        ("account_empty", "empty account", raw({0: 0x01, 1: ""}), True, "bad_value"),
        ("account_257", "account of 257 bytes", raw({0: 0x01, 1: "a" * 257}), True, "bad_value"),
        ("account_bytes", "account as a byte string", raw({0: 0x05, 1: b"alice"}), True, "bad_value"),
        ("code_5_digits", "12345", raw({0: 0x02, 1: "12345"}), True, "bad_value"),
        ("code_7_digits", "1234567", raw({0: 0x02, 1: "1234567"}), True, "bad_value"),
        ("code_letter", "12a456", raw({0: 0x02, 1: "12a456"}), True, "bad_value"),
        ("code_fullwidth", "fullwidth digits", raw({0: 0x02, 1: "\uff11\uff12\uff13\uff14\uff15\uff16"}), True, "bad_value"),
        ("code_as_integer", "code as an integer", raw({0: 0x02, 1: 123456}), True, "bad_value"),
        ("qr_1025", "qr of 1025 bytes", raw({0: 0x81, 1: "P" * 1025, 2: 1}), False, "bad_value"),
        ("qr_non_ascii", "qr with a non-ASCII character", raw({0: 0x81, 1: "PPAM2:\u00e9", 2: 1}), False, "bad_value"),
        ("expires_0", "expires_in_s 0", raw({0: 0x81, 1: "PPAM2:A", 2: 0}), False, "bad_value"),
        ("expires_121", "expires_in_s 121", raw({0: 0x81, 1: "PPAM2:A", 2: 121}), False, "bad_value"),
        ("label_65", "device_label of 65 bytes", raw({0: 0x82, 1: "d" * 65}), False, "bad_value"),
        ("done_8", "DONE outcome 8", raw({0: 0x83, 1: 8}), False, "bad_value"),
        ("failed_11", "FAILED code 11", raw({0: 0x84, 1: 11}), False, "bad_value"),
        ("failed_0", "FAILED code 0", raw({0: 0x84, 1: 0}), False, "bad_value"),
        # Boundaries and precedence (Codex T12b R4).
        ("len_1", "len 1 passes the length check (then no type)", b"\x00\x01\xa0", True, "not_a_map"),
        ("len_2048", "len 2048 passes the length check (then an unknown key)",
         pad_to_2048({0: 0x03}), True, "unknown_key"),
        ("done_0", "DONE outcome 0", raw({0: 0x83, 1: 0}), False, "bad_value"),
        ("map_without_type", "a map without key 0", raw({1: "alice"}), True, "not_a_map"),
        ("type_as_text", "type is text", raw({0: "CANCEL"}), True, "unknown_type"),
        ("label_65_multibyte", "device_label of 65 bytes, 33 characters",
         raw({0: 0x82, 1: "\u00e9" * 32 + "a"}), False, "bad_value"),
        ("cbor_before_direction", "DONE from ctl, with a non-shortest outcome: CBOR is checked first",
         b"\x00\x07\xa2\x00\x18\x83\x01\x18\x01", True, "non_shortest"),
        ("direction_before_fields", "DONE from ctl without outcome: the direction is checked first",
         raw({0: 0x83}), True, "wrong_direction"),
        ("type_before_fields", "an unknown type with extra keys", raw({0: 0x06, 7: 0}), True, "unknown_type"),
    ] + [
        # The whole strict-CBOR corpus, framed (§6.1 applies to admin frames).
        (f"cbor_{c['name']}", f"framed: {c['why']}",
         len(bytes.fromhex(c["bytes"])).to_bytes(2, "big") + bytes.fromhex(c["bytes"]), True, c["error"])
        for c in cbor_rejections()
    ]
    frames_invalid = []
    for name, why, data, from_ctl, err in invalid:
        try:
            r.decode_admin_frame(data, from_ctl)
            got = None
        except r.WireError as e:
            got = e.code
        assert got == err, (name, got, err)
        frames_invalid.append({"name": name, "why": why, "from_ctl": from_ctl, "bytes": data.hex(), "error": err})

    # Sequences: ("ctl", type) steps carry the verdict the daemon must reach.
    seqs = [
        ("enroll_full", "ENROLL_START, INVITATION, CODE_NEEDED, ENROLL_CODE, DONE",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("daemon", "CODE_NEEDED"), ("ctl", "ENROLL_CODE"),
          ("daemon", "DONE"), ("ctl", "CANCEL")]),
        ("code_before_code_needed", "ENROLL_CODE before CODE_NEEDED",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("ctl", "ENROLL_CODE")]),
        ("second_code", "a second ENROLL_CODE",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("daemon", "CODE_NEEDED"), ("ctl", "ENROLL_CODE"),
          ("ctl", "ENROLL_CODE")]),
        ("cancel_before_invitation", "CANCEL straight after ENROLL_START",
         [("ctl", "ENROLL_START"), ("ctl", "CANCEL"), ("daemon", "DONE"), ("ctl", "CANCEL")]),
        ("cancel_after_code_needed", "CANCEL after CODE_NEEDED",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("daemon", "CODE_NEEDED"), ("ctl", "CANCEL"),
          ("daemon", "DONE")]),
        ("cancel_after_code", "CANCEL after ENROLL_CODE, before the final frame",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("daemon", "CODE_NEEDED"), ("ctl", "ENROLL_CODE"),
          ("ctl", "CANCEL"), ("daemon", "DONE")]),
        ("second_operation", "a second ENROLL_START on one connection",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("ctl", "ENROLL_START")]),
        ("revoke_then_frame", "any frame after REVOKE",
         [("ctl", "REVOKE"), ("ctl", "STATUS")]),
        ("status_then_cancel", "CANCEL is not an operation of its own",
         [("ctl", "STATUS"), ("ctl", "CANCEL")]),
        ("first_frame_code", "ENROLL_CODE as the first frame", [("ctl", "ENROLL_CODE")]),
        ("first_frame_cancel", "CANCEL as the first frame", [("ctl", "CANCEL")]),
        ("after_failed", "nothing is processed after FAILED",
         [("ctl", "REVOKE"), ("daemon", "FAILED"), ("ctl", "REVOKE")]),
        ("after_admin_error", "after an admin error nothing more is processed",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("ctl", "STATUS"), ("ctl", "CANCEL"),
          ("ctl", "ENROLL_CODE")]),
        ("after_cancel_done", "after CANCEL and its DONE nothing more is processed",
         [("ctl", "ENROLL_START"), ("daemon", "INVITATION"), ("ctl", "CANCEL"), ("daemon", "DONE"),
          ("ctl", "ENROLL_CODE"), ("ctl", "CANCEL")]),
    ]
    sequences = []
    for name, why, steps in seqs:
        m = r.AdminSequence()
        out_steps = []
        for side, t in steps:
            if side == "ctl":
                out_steps.append({"from": "ctl", "type": t, "expect": m.ctl(t)})
            else:
                m.daemon(t)
                out_steps.append({"from": "daemon", "type": t})
        sequences.append({"name": name, "why": why, "steps": out_steps})
    return {
        "spec": SPEC + ", §7.2",
        "generator": GEN,
        "notes": [
            "A frame is len:u16 (big-endian, 1-2048) and one canonical CBOR map with the §6.1 rules; key 0 is the type.",
            "Decoders check, in order: header, len range, body present, strict CBOR, a map with a type, a known "
            "type, the direction, keys, values; the error names the first failing check.",
            "Sequences are the daemon's view of ctl frame positions only: each ctl step's expect is accept, "
            "admin_error (answered with FAILED(8), after which nothing more is processed), or closed (after the "
            "final frame or an admin error). The daemon's own frames and outcomes come from the enrollment "
            "transaction (crates/daemon/tests/enrollment.rs).",
        ],
        "frames_valid": frames_valid,
        "frames_invalid": frames_invalid,
        "sequences": sequences,
    }


def build_transport() -> Dict[str, Any]:
    """Helper-socket frames (§9.1): valid frames of every type and bound,
    invalid frames with the first failing check, and precedence cases."""
    def fr(name: str, conn: int, body: bytes = b"") -> bytes:
        return r.encode_transport_frame(name, conn, body)

    def raw(t: int, conn: int, n: int, body: bytes = b"") -> bytes:
        return bytes([t]) + conn.to_bytes(4, "big") + n.to_bytes(2, "big") + body

    big = bytes(range(256)) * 64 + bytes(range(16))  # 16400 bytes
    valid = [
        ("opened_tcp", "OPENED, kind 1 (TCP)", fr("OPENED", 1, b"\x01")),
        ("opened_ble", "OPENED, kind 2 (Bluetooth LE, §9.3)", fr("OPENED", 1, b"\x02")),
        ("data_1", "DATA, one byte", fr("DATA", 2, b"\x00")),
        ("data_16400", "DATA at the 16400-byte bound", fr("DATA", 3, big)),
        ("closed_peer", "CLOSED, reason 1", fr("CLOSED", 4, b"\x01")),
        ("closed_io_error", "CLOSED, reason 2", fr("CLOSED", 4, b"\x02")),
        ("closed_buffer_full", "CLOSED, reason 3", fr("CLOSED", 4, b"\x03")),
        ("closed_over_cap", "CLOSED, reason 4", fr("CLOSED", 4, b"\x04")),
        ("conn_max", "conn 0xffffffff", fr("DATA", 0xFFFFFFFF, b"\xaa")),
        ("send_1", "SEND, one byte", fr("SEND", 5, b"\x01")),
        ("send_16400", "SEND at the bound", fr("SEND", 5, big)),
        ("close", "CLOSE, empty", fr("CLOSE", 6)),
        ("ready", "READY, empty", fr("READY", 7)),
        ("want_0", "WANT 0 (conn is always 0)", fr("WANT", 0, b"\x00")),
        ("want_1", "WANT 1", fr("WANT", 0, b"\x01")),
    ]
    frames_valid = []
    for name, why, b in valid:
        t, conn, body, used = r.decode_transport_frame(b, b[0] < 0x80)
        assert used == len(b)
        frames_valid.append({"name": name, "why": why, "from_helper": b[0] < 0x80, "type": t,
                             "conn": conn, "body": hx(body), "bytes": hx(b)})

    invalid = [
        ("empty", "no bytes", True, b""),
        ("header_6", "six header bytes", True, fr("DATA", 1, b"\x00")[:6]),
        ("header_5_bad_fields", "five bytes of a header whose type and conn would be invalid", True,
         raw(0xFF, 0, 0)[:5]),
        ("type_0x00", "type 0x00", True, raw(0x00, 1, 1, b"\x01")),
        ("type_0x04", "type 0x04", True, raw(0x04, 1, 1, b"\x01")),
        ("type_0x80", "type 0x80", False, raw(0x80, 1, 0)),
        ("type_0x85", "type 0x85", False, raw(0x85, 1, 0)),
        ("type_0xff", "type 0xff", False, raw(0xFF, 1, 0)),
        ("send_from_helper", "SEND sent by the helper", True, fr("SEND", 1, b"\x01")),
        ("want_from_helper", "WANT sent by the helper", True, fr("WANT", 0, b"\x01")),
        ("data_from_daemon", "DATA sent by the daemon", False, fr("DATA", 1, b"\x01")),
        ("opened_from_daemon", "OPENED sent by the daemon", False, fr("OPENED", 1, b"\x01")),
        ("zero_conn_helper", "conn 0 from the helper", True, raw(0x02, 0, 1, b"\x00")),
        ("zero_conn_daemon", "conn 0 on READY", False, raw(0x83, 0, 0)),
        ("want_conn_nonzero", "WANT with conn 1", False, raw(0x84, 1, 1, b"\x01")),
        ("data_len_0", "DATA with len 0", True, raw(0x02, 1, 0)),
        ("data_len_16401", "DATA over the bound (checked before the body)", True, raw(0x02, 1, 16401)),
        ("send_len_0", "SEND with len 0", False, raw(0x81, 1, 0)),
        ("send_len_16401", "SEND over the bound", False, raw(0x81, 1, 16401)),
        ("opened_len_0", "OPENED without kind", True, raw(0x01, 1, 0)),
        ("opened_len_2", "OPENED with two bytes", True, raw(0x01, 1, 2, b"\x01\x00")),
        ("closed_len_0", "CLOSED without a reason", True, raw(0x03, 1, 0)),
        ("closed_len_2", "CLOSED with two bytes", True, raw(0x03, 1, 2, b"\x01\x00")),
        ("close_len_1", "CLOSE with a body", False, raw(0x82, 1, 1, b"\x00")),
        ("ready_len_1", "READY with a body", False, raw(0x83, 1, 1, b"\x00")),
        ("want_len_0", "WANT without a value", False, raw(0x84, 0, 0)),
        ("want_len_2", "WANT with two bytes", False, raw(0x84, 0, 2, b"\x01\x00")),
        ("data_body_short", "DATA whose body has not all arrived", True, raw(0x02, 1, 10, b"\x00" * 9)),
        ("opened_body_missing", "OPENED header only", True, raw(0x01, 1, 1)),
        ("opened_kind_0", "OPENED kind 0", True, fr("OPENED", 1, b"\x00")),
        ("opened_kind_3", "OPENED kind 3", True, fr("OPENED", 1, b"\x03")),
        ("closed_reason_0", "CLOSED reason 0", True, fr("CLOSED", 1, b"\x00")),
        ("closed_reason_5", "CLOSED reason 5", True, fr("CLOSED", 1, b"\x05")),
        ("want_2", "WANT 2", False, fr("WANT", 0, b"\x02")),
        # Precedence: the first failing check names the class.
        ("bad_type_before_conn", "unknown type and conn 0", True, raw(0x09, 0, 1, b"\x01")),
        ("direction_before_conn", "wrong direction and conn 0", True, raw(0x81, 0, 1, b"\x01")),
        ("conn_before_length", "conn 0 and len over the bound", True, raw(0x02, 0, 16401)),
        ("want_conn_before_length", "WANT with conn 1 and len 2", False, raw(0x84, 1, 2, b"\x01\x00")),
        ("length_before_body", "len over the bound with no body", True, raw(0x03, 1, 9)),
        ("length_before_value", "OPENED len 2 with a bad kind", True, raw(0x01, 1, 2, b"\x07\x07")),
    ]
    frames_invalid = []
    for name, why, from_helper, b in invalid:
        try:
            r.decode_transport_frame(b, from_helper)
        except r.WireError as e:
            frames_invalid.append({"name": name, "why": why, "from_helper": from_helper,
                                   "error": e.code, "bytes": hx(b)})
            continue
        raise AssertionError(f"{name} decoded")
    return {
        "spec": SPEC + ", §9.1",
        "generator": GEN,
        "notes": [
            "Frame: type:u8, conn:u32, len:u16 (big-endian), then len body bytes.",
            "Error classes, in check order: incomplete (header), bad_type (unknown, or the other side's type), "
            "bad_conn (0 on a per-connection type, non-zero on WANT), bad_length (checked before the body is read), "
            "incomplete (body), bad_value.",
            "incomplete means the decoder needs more bytes; at EOF it is fatal like every other class.",
            "A decoder consumes exactly one frame; bytes after it are the next frame.",
        ],
        "frames_valid": frames_valid,
        "frames_invalid": frames_invalid,
    }


def pad_to_2048(obj: Dict[int, Any]) -> bytes:
    """A frame whose body is exactly 2048 bytes: obj plus a byte string under key 1."""
    for n in range(2048, 0, -1):
        body = r.cbor_encode({**obj, 1: bytes(n)})
        if len(body) == 2048:
            return (2048).to_bytes(2, "big") + body
    raise ValueError("cannot pad to 2048")


def raw_array(items: List[Any]) -> bytes:
    body = r.cbor_encode(items)
    return len(body).to_bytes(2, "big") + body


# ==============================================================================
# C header for the shim tests
# ==============================================================================

def c_str(s: Optional[str]) -> str:
    return "NULL" if s is None else json.dumps(s)


def build_c_header(ipc: Dict[str, Any]) -> str:
    L = ["/*",
         " * Generated by tools/reference/generate_vectors_v2.py from tests/vectors/ipc_v3.json.",
         " * Do not edit; run `python3 tools/reference/generate_vectors_v2.py --write`.",
         " */",
         "#ifndef PPAM3_VECTORS_H",
         "#define PPAM3_VECTORS_H",
         "",
         "#include <stddef.h>",
         "",
         "struct ppam3_vec_frame {",
         "    const char *name;",
         "    const char *direction;   /* \"daemon_to_shim\" or \"shim_to_daemon\" */",
         "    const char *bytes_hex;",
         "    const char *error;       /* NULL for a valid frame */",
         "    const char *type;        /* valid frames only */",
         "    const char *ipc_id_hex;",
         "    const char *user_hex;",
         "    const char *service_hex;",
         "    const char *ruser_hex;",
         "    int status;              /* -1 unless RESULT */",
         "    int reason;",
         "    const char *msg_hex;",
         "};",
         "",
         "struct ppam3_vec_begin {",
         "    const char *name;",
         "    const char *ipc_id_hex;",
         "    const char *user_hex;",
         "    const char *service_hex;",
         "    const char *ruser_hex;   /* NULL: PAM_RUSER unset */",
         "    const char *expected_hex; /* NULL: refused before writing */",
         "    const char *error;",
         "};",
         "",
         "struct ppam3_vec_sanitize {",
         "    const char *name;",
         "    const char *msg_hex;",
         "    const char *expected_hex;",
         "};",
         "",
         "struct ppam3_vec_sequence {",
         "    const char *name;",
         "    const char *ipc_id_hex;",
         "    const char *user_hex;",
         "    const char *service_hex;",
         "    const char *ruser_hex;",
         "    const char *daemon_hex;",
         "    int bytewise;            /* 1: the fake daemon writes one byte at a time */",
         "    int end_is_eof;          /* 0: the daemon stays silent until the shim's deadline */",
         "    const char *expected_pam;",
         "    const char *shim_writes_hex;",
         "    size_t notice_count;",
         "    const char *notice_hex;  /* sanitized text of the first NOTICE, or NULL */",
         "};",
         ""]
    L.append("static const struct ppam3_vec_frame ppam3_vec_frames[] = {")
    for c in ipc["frames"]:
        f = c["frame"]
        L.append("    {%s, %s, %s, NULL, %s, %s, %s, %s, %s, %d, %d, %s}," % (
            c_str(c["name"]), c_str(c["direction"]), c_str(c["bytes"]), c_str(f["type"]), c_str(f["ipc_id"]),
            c_str(f.get("user")), c_str(f.get("service")), c_str(f.get("ruser")),
            f.get("status", -1), f.get("reason", -1), c_str(f.get("msg"))))
    for c in ipc["invalid_frames"] + ipc["precedence_frames"]:
        L.append("    {%s, %s, %s, %s, NULL, NULL, NULL, NULL, NULL, -1, -1, NULL}," % (
            c_str(c["name"]), c_str(c["direction"]), c_str(c["bytes"]), c_str(c["error"])))
    L += ["};", ""]
    L.append("static const struct ppam3_vec_begin ppam3_vec_begins[] = {")
    for c in ipc["begin_encoding"]:
        L.append("    {%s, %s, %s, %s, %s, %s, %s}," % (
            c_str(c["name"]), c_str(c["ipc_id"]), c_str(c["user"]), c_str(c["service"]), c_str(c["ruser"]),
            c_str(c["expected"]), c_str(c["error"])))
    L += ["};", ""]
    L.append("static const struct ppam3_vec_sanitize ppam3_vec_sanitizes[] = {")
    for c in ipc["display_sanitization"]:
        L.append("    {%s, %s, %s}," % (c_str(c["name"]), c_str(c["msg"]), c_str(c["expected"])))
    L += ["};", ""]
    L.append("static const struct ppam3_vec_sequence ppam3_vec_sequences[] = {")
    for c in ipc["shim_sequences"]:
        L.append("    {%s, %s, %s, %s, %s, %s, %d, %d, %s, %s, %d, %s}," % (
            c_str(c["name"]), c_str(c["ipc_id"]), c_str(c["user"]), c_str(c["service"]), c_str(c["ruser"]),
            c_str(c["daemon_bytes"]), 1 if c["delivery"] == "bytewise" else 0, 1 if c["end"] == "eof" else 0,
            c_str(c["expected_pam"]),
            c_str(c["shim_writes"]), len(c["notices"]), c_str(c["notices"][0] if c["notices"] else None)))
    L += ["};", "", "#endif /* PPAM3_VECTORS_H */", ""]
    return "\n".join(L)


# ==============================================================================
# Main
# ==============================================================================

def build_ble() -> Dict[str, Any]:
    ok = [("psm_min", "the lowest dynamic LE PSM", 0x80), ("psm_typical", "a PSM in the middle of the range", 0xA5),
          ("psm_max", "the highest dynamic LE PSM", 0xFF)]
    encode = [{"name": n, "why": w, "psm": p, "service_data": r.ble_service_data(p).hex(),
               "scan_response_ad": r.ble_scan_response_ad(p).hex()} for n, w, p in ok]
    bad_psm = [("psm_0", 0), ("psm_0x7f", 0x7F), ("psm_0x100", 0x100), ("psm_0xffff", 0xFFFF)]
    encode_rejected = []
    for n, p in bad_psm:
        try:
            r.ble_service_data(p)
            raise AssertionError(n)
        except ValueError as e:
            encode_rejected.append({"name": n, "psm": p, "error": str(e)})
    parse = [{"name": n, "why": w, "service_data": r.ble_service_data(p).hex(), "psm": p} for n, w, p in ok]
    bad_data = [("empty", b""), ("one_byte", b"\x80"), ("three_bytes", b"\x00\x80\x00"), ("below_range", b"\x00\x7f"),
                ("above_range", b"\x01\x00"), ("zero", b"\x00\x00"), ("little_endian_psm", b"\xa5\x00")]
    parse_rejected = []
    for n, d in bad_data:
        try:
            r.ble_parse_service_data(d)
            raise AssertionError(n)
        except ValueError as e:
            parse_rejected.append({"name": n, "service_data": d.hex(), "error": str(e)})
    return {
        "spec": SPEC + ", §9.3", "generator": GEN,
        "notes": ["The service data is what BlueZ reports for the UUID (the bytes after it); the AD structures are what the phone "
                  "puts on the air, with the UUID reversed (Bluetooth Core order). The phone's platform builds the AD structures, "
                  "so only service_data is consumed by implementations; the AD hex is reference.",
                  "A PSM is accepted only in 0x0080-0x00FF and only as exactly 2 bytes, big-endian."],
        "service_uuid": r.BLE_SERVICE_UUID, "service_uuid_air_order": r.ble_uuid_air_order().hex(),
        "psm_min": r.BLE_PSM_MIN, "psm_max": r.BLE_PSM_MAX, "advertising_ad": r.ble_advertising_ad().hex(),
        "encode": encode, "encode_rejected": encode_rejected, "parse": parse, "parse_rejected": parse_rejected,
    }


def build_tailnet() -> Dict[str, Any]:
    addrs = [
        ("lowest", "100.64.0.0", "the first address of 100.64.0.0/10"),
        ("typical", "100.101.102.103", "an address Tailscale assigns"),
        ("highest", "100.127.255.255", "the last address of 100.64.0.0/10"),
        ("below_range", "100.63.255.255", "just below 100.64.0.0/10"),
        ("above_range", "100.128.0.0", "just above 100.64.0.0/10"),
        ("service", "100.100.100.100", "Tailscale's own service address (MagicDNS)"),
        ("service_neighbour", "100.100.100.101", "next to the service address, a normal tailnet address"),
        ("private_lan", "192.168.0.2", "a LAN address"),
        ("rfc1918_10", "10.0.0.1", "a LAN address"),
        ("loopback", "127.0.0.1", "loopback"),
        ("unspecified", "0.0.0.0", "unspecified"),
        ("broadcast", "255.255.255.255", "limited broadcast"),
        ("multicast", "224.0.0.251", "the mDNS group"),
    ]
    address_rule = [{"name": n, "why": w, "address": a, "tailnet": r.tailnet_is_peer(r.tailnet_parse_ipv4(a))}
                    for n, a, w in addrs]
    files_ok = [
        ("empty", b"", "no file content: no peers"),
        ("one", b"100.101.102.103\n", "one address"),
        ("no_final_newline", b"100.101.102.103", "the last line needs no newline"),
        ("comments_and_blanks", b"# phone\n\n  100.101.102.103  \n\t# old: 100.70.1.2\n", "comments, blank lines, and blanks around an address"),
        ("crlf", b"100.101.102.103\r\n100.70.1.2\r\n", "CRLF line ends"),
        ("four", b"100.64.0.1\n100.64.0.2\n100.64.0.3\n100.64.0.4\n", "the maximum of 4"),
        ("comment_after_hash_only", b"#100.64.0.9\n100.64.0.1\n", "a commented-out address is not a peer"),
        ("exactly_4096_bytes", b"#" * 4084 + b"\n100.64.0.1\n", "the largest file accepted"),
    ]
    parse = [{"name": n, "why": w, "file": d.hex(), "peers": [r.ipv4_text(a) for a in r.tailnet_parse_peer_file(d)]}
             for n, d, w in files_ok]
    files_bad = [
        ("too_large", b"#" * 4096 + b"\n", "4097 bytes"),
        ("not_utf8", b"100.64.0.1\n\xff\n", "a byte that is not UTF-8"),
        ("leading_zero", b"100.064.0.1\n", "no leading zeros (no octal reading)"),
        ("three_parts", b"100.64.1\n", "a dotted quad has four parts"),
        ("part_over_255", b"100.64.0.256\n", "a part above 255"),
        ("hostname", b"phone.tail1234.ts.net\n", "names are never dialled"),
        ("with_port", b"100.64.0.1:47861\n", "the port is fixed"),
        ("with_prefix", b"100.64.0.0/10\n", "addresses, not ranges"),
        ("trailing_comment", b"100.64.0.1 # phone\n", "a comment must have its own line"),
        ("ipv6", b"fd7a:115c:a1e0::1\n", "IPv6 tailnet addresses are not used in version 2"),
        ("full_width_digit", "100.64.0.\uff11\n".encode("utf-8"), "ASCII digits only"),
        ("lan_address", b"192.168.0.20\n", "not a tailnet address"),
        ("service_address", b"100.100.100.100\n", "Tailscale's service address"),
        ("duplicate", b"100.64.0.1\n100.64.0.1\n", "the same address twice"),
        ("five", b"100.64.0.1\n100.64.0.2\n100.64.0.3\n100.64.0.4\n100.64.0.5\n", "more than 4"),
        ("bad_after_good", b"100.64.0.1\n10.0.0.1\n", "one bad line refuses the whole file"),
    ]
    parse_rejected = []
    for n, d, w in files_bad:
        try:
            r.tailnet_parse_peer_file(d)
            raise AssertionError(n)
        except ValueError as e:
            parse_rejected.append({"name": n, "why": w, "file": d.hex(), "error": str(e)})
    return {
        "spec": SPEC + ", §9.4", "generator": GEN,
        "notes": ["A tailnet address is IPv4 inside 100.64.0.0/10 other than 100.100.100.100.",
                  "The peer file is UTF-8, at most 4096 bytes, one address per line; blanks (space, tab, CR) around a line "
                  "are ignored; blank lines and lines starting with # are ignored. The first failing check names the error: "
                  "too_large, not_utf8, then line by line malformed_address, not_tailnet, duplicate, too_many. "
                  "Any error refuses the whole file. Owner and mode checks are not vectors (§9.4).",
                  "Files are hex because some cases are not UTF-8."],
        "port": r.TAILNET_PORT, "max_peers": r.TAILNET_MAX_PEERS, "max_file_bytes": r.TAILNET_FILE_MAX_BYTES,
        "address_rule": address_rule, "parse": parse, "parse_rejected": parse_rejected,
    }


def dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    ap.add_argument("--new-key", action="store_true",
                    help="with --write: make new signature fixtures even if the stored ones are valid")
    args = ap.parse_args()

    ipc = build_ipc()
    wire = build_wire()
    deterministic = build_approval_deterministic()
    header = build_c_header(ipc)
    admin = build_admin()
    transport = build_transport()
    ble = build_ble()
    tailnet = build_tailnet()
    approval_fixed = {"spec": SPEC + ", §6.3, §7.3", "generator": GEN, "notes": APPROVAL_NOTES, **deterministic}
    if args.write:
        keyed = None
        if APPROVAL_PATH.exists() and not args.new_key:
            stored_keyed = json.loads(APPROVAL_PATH.read_text()).get("keyed")
            if not isinstance(stored_keyed, dict):
                print("FAIL: approval_v2.json has no valid keyed section; use --new-key to make new fixtures")
                return 1
            if isinstance(stored_keyed, dict):
                problems = check_keyed(stored_keyed)
                if problems:
                    print("FAIL: stored signature fixtures are invalid; use --new-key to replace them:")
                    for p in problems:
                        print("  ", p)
                    return 1
                fx = stored_keyed["fixtures"]  # rebuild from the verified fixtures, never copy verbatim
                keyed = keyed_from_fixtures(bytes.fromhex(stored_keyed["approval_pub"]), bytes.fromhex(fx["der_low_s"]),
                                            bytes.fromhex(fx["der_high_s"]), bytes.fromhex(fx["pop_sig"]))
        approval = {**approval_fixed, "keyed": keyed or build_approval_keyed()}
        IPC_PATH.write_text(dump(ipc))
        ADMIN_PATH.write_text(dump(admin))
        TRANSPORT_PATH.write_text(dump(transport))
        BLE_PATH.write_text(dump(ble))
        TAILNET_PATH.write_text(dump(tailnet))
        WIRE_PATH.write_text(dump(wire))
        APPROVAL_PATH.write_text(dump(approval))
        C_HEADER_PATH.write_text(header)
        print(f"wrote {IPC_PATH.relative_to(ROOT)}, {APPROVAL_PATH.relative_to(ROOT)}, "
              f"{WIRE_PATH.relative_to(ROOT)}, {ADMIN_PATH.relative_to(ROOT)}, "
              f"{TRANSPORT_PATH.relative_to(ROOT)}, {BLE_PATH.relative_to(ROOT)}, "
              f"{TAILNET_PATH.relative_to(ROOT)}, {C_HEADER_PATH.relative_to(ROOT)}")
        return 0
    problems = []
    for path, want in [(IPC_PATH, dump(ipc)), (WIRE_PATH, dump(wire)), (ADMIN_PATH, dump(admin)), (TRANSPORT_PATH, dump(transport)), (BLE_PATH, dump(ble)), (TAILNET_PATH, dump(tailnet)), (C_HEADER_PATH, header)]:
        if not path.exists() or path.read_text() != want:
            problems.append(f"{path.relative_to(ROOT)} differs from the reference")
    if not APPROVAL_PATH.exists():
        problems.append("approval_v2.json missing")
    else:
        stored = json.loads(APPROVAL_PATH.read_text())
        want = json.loads(json.dumps(approval_fixed))
        if list(stored) != list(want) + ["keyed"]:
            problems.append(f"approval_v2.json top-level keys differ: {list(stored)}")
        for key, value in want.items():
            if stored.get(key) != value:
                problems.append(f"approval_v2.json section {key} differs from the reference")
        keyed = stored.get("keyed")
        if not isinstance(keyed, dict):
            problems.append("approval_v2.json keyed section missing or not an object")
        else:
            problems += check_keyed(keyed)
            if not problems:
                # Byte-exact: JSON type changes (false vs 0, 30 vs 30.0) must fail too.
                fx = keyed["fixtures"]
                rebuilt = keyed_from_fixtures(bytes.fromhex(keyed["approval_pub"]), bytes.fromhex(fx["der_low_s"]),
                                              bytes.fromhex(fx["der_high_s"]), bytes.fromhex(fx["pop_sig"]))
                if APPROVAL_PATH.read_text() != dump({**approval_fixed, "keyed": rebuilt}):
                    problems.append("approval_v2.json is not byte-identical to its canonical form")
    for p in problems:
        print("FAIL:", p)
    if not problems:
        print("vectors match the reference")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

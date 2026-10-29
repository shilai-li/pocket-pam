#!/usr/bin/env python3
"""Generate tests/vectors/noise_v2.json (docs/protocol_v2.md §5, §15 T9).

  --write   regenerate the file
  --check   fail unless the file is byte-identical to a fresh generation

Every key here is a published or derived **test-only** value (RFC 7748 §6.1
test keys and SHA-256 of fixed labels), never a deployment key. The handshakes
are cross-checked against Rust `snow` by crates/auth_core/tests/noise_v2_snow.rs.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import noise_v2_reference as n  # noqa: E402
import protocol_v2_reference as r  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "tests/vectors/noise_v2.json"
SPEC = "docs/protocol_v2.md revision 20, §5"
GEN = "tools/reference/generate_noise_vectors_v2.py"


def label(text: str) -> bytes:
    return hashlib.sha256(("PocketPAM test-only: " + text).encode()).digest()


# RFC 7748 §6.1 test keys: Bob is the host, Alice the phone.
HOST_S = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
PHONE_S = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
OTHER_HOST_S = label("other host static")
OTHER_PHONE_S = label("other phone static")
E_I = label("initiator ephemeral")
E_R = label("responder ephemeral")
E_R2 = label("responder ephemeral for the replayed message 1")
PSK = label("enrollment psk")
INVITE = label("invitation secret")
WRONG_PSK = label("wrong psk")
ENROLLMENT_ID = bytes(range(0xE0, 0xF0))
SENT_AT = 1_790_000_000  # HELLO sent_at (revision 20)
INVITATION_ID = bytes(range(0xA0, 0xB0))

NOTES = [
    "All keys are test-only: RFC 7748 §6.1 keys and SHA-256 of fixed labels. Never use them outside tests.",
    "Phone = initiator, daemon = responder; prologue 'PocketPAM-wire-v2'; the responder sets the PSK after reading message 1.",
    "channel_binding is the handshake hash after message 2. Transport nonces start at 0 in each direction.",
    "Each negative case names the step that must fail and its error class (too_short, too_long, decrypt, dh); "
    "nothing after it may be produced.",
    "low_order_* cases are otherwise correctly authenticated (snow 0.9.6, which does not check for an all-zero "
    "X25519 result, accepts them): only the §5.2 all-zero check can reject them.",
]

# X25519 points of small order (RFC 7748 §6.1 notes; the 8-torsion subgroup and non-canonical encodings).
LOW_ORDER = [
    ("zero", bytes(32)),
    ("one", (1).to_bytes(32, "little")),
    ("order8", bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")),
    ("order8_other", bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")),
    ("p_minus_1", bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
]


def hx(b: bytes) -> str:
    return b.hex()


def handshake(name: str, why: str, mode: int, psk: bytes, hello_id: bytes, ack_label: str,
              phone_first: bytes, host_first: bytes) -> Dict[str, Any]:
    p1 = r.encode_message("HELLO", {"wire_version": 2, "mode": mode, "id": hello_id, "sent_at": SENT_AT})
    p2 = r.encode_message("HELLO_ACK", {"wire_version": 2, "host_label": ack_label})
    ini = n.Initiator(PHONE_S, n.public_key(HOST_S), psk, E_I)
    res = n.Responder(HOST_S, E_R)
    m1 = ini.write_message1(p1)
    rs, got1 = res.read_message1(m1)
    assert rs == n.public_key(PHONE_S) and got1 == p1
    m2, host_t = res.write_message2(psk, p2)
    got2, phone_t = ini.read_message2(m2)
    assert got2 == p2 and phone_t.handshake_hash == host_t.handshake_hash
    assert len(m1) <= n.MSG1_MAX and len(m2) <= n.MSG2_MAX
    ping1 = r.encode_message("PING", {"seq": 1})
    host_second = r.encode_message("PING", {"seq": 7})
    transport = []
    for direction, sender, receiver, pt in [
        ("phone_to_host", phone_t, host_t, phone_first),
        ("host_to_phone", host_t, phone_t, host_first),
        ("phone_to_host", phone_t, host_t, ping1),
        ("host_to_phone", host_t, phone_t, host_second),
    ]:
        ct = sender.encrypt(pt)
        assert receiver.decrypt(ct) == pt
        transport.append({"direction": direction, "plaintext": hx(pt), "ciphertext": hx(ct)})
    return {
        "name": name, "why": why, "mode": mode, "psk": hx(psk),
        "message1_payload": hx(p1), "message1": hx(m1), "message1_frame": hx(n.frame(m1)),
        "message2_payload": hx(p2), "message2": hx(m2), "message2_frame": hx(n.frame(m2)),
        "phone_static_public": hx(rs), "channel_binding": hx(host_t.handshake_hash),
        "transport": transport,
    }


def fails(step: Callable[[], Any]) -> Any:
    """The error class the step fails with, or False if it succeeds."""
    try:
        step()
    except n.NoiseError as exc:
        return str(exc)
    return False


def flip(b: bytes, i: int) -> bytes:
    out = bytearray(b)
    out[i] ^= 0x01
    return bytes(out)


def negatives(base: Dict[str, Any]) -> List[Dict[str, Any]]:
    p1 = bytes.fromhex(base["message1_payload"])
    p2 = bytes.fromhex(base["message2_payload"])
    m1 = bytes.fromhex(base["message1"])
    m2 = bytes.fromhex(base["message2"])
    host_pub = n.public_key(HOST_S)
    out = []

    def add(name: str, why: str, step: str, error: Any = "decrypt", **fields: Any) -> None:
        # The reference must fail at that step with exactly that class.
        if step != "responder_check_phone_key":
            m1 = bytes.fromhex(fields["message1"])
            if step == "responder_read_message1":
                got = fails(lambda: n.Responder(HOST_S, E_R).read_message1(m1))
            else:
                ini = n.Initiator(PHONE_S, n.public_key(OTHER_HOST_S) if name == "wrong_host_key" else host_pub,
                                  bytes.fromhex(fields.get("initiator_psk", PSK.hex())), E_I)
                ini.write_message1(p1)
                got = fails(lambda: ini.read_message2(bytes.fromhex(fields["message2"])))
            assert got == error, (name, got, error)
        out.append({"name": name, "why": why, "fails_at": step, "error": error, **fields})

    # Wrong host key: the phone encrypts to another host; the daemon cannot read message 1.
    m1_other = n.Initiator(PHONE_S, n.public_key(OTHER_HOST_S), PSK, E_I).write_message1(p1)
    assert fails(lambda: n.Responder(HOST_S, E_R).read_message1(m1_other))
    add("wrong_host_key", "phone uses another host static key", "responder_read_message1", message1=hx(m1_other))

    # Wrong PSK at the phone: message 1 is PSK-independent (psk2); message 2 fails at the phone.
    ini = n.Initiator(PHONE_S, host_pub, WRONG_PSK, E_I)
    assert ini.write_message1(p1) == m1
    assert fails(lambda: ini.read_message2(m2))
    add("wrong_psk_at_phone", "phone holds another PSK: message 1 is unchanged, message 2 does not decrypt",
        "initiator_read_message2", initiator_psk=hx(WRONG_PSK), message1=hx(m1), message2=hx(m2))

    # Wrong PSK at the host: the daemon's message 2 does not decrypt at the phone.
    res = n.Responder(HOST_S, E_R)
    res.read_message1(m1)
    m2_wrong, _ = res.write_message2(WRONG_PSK, p2)
    ini = n.Initiator(PHONE_S, host_pub, PSK, E_I)
    ini.write_message1(p1)
    assert fails(lambda: ini.read_message2(m2_wrong))
    add("wrong_psk_at_host", "daemon picked another PSK for this phone", "initiator_read_message2",
        responder_psk=hx(WRONG_PSK), message1=hx(m1), message2=hx(m2_wrong))

    # An unknown phone static key: message 1 decrypts, but the key is not enrolled (§5.2 step 3).
    m1_unknown = n.Initiator(OTHER_PHONE_S, host_pub, PSK, E_I).write_message1(p1)
    rs, _ = n.Responder(HOST_S, E_R).read_message1(m1_unknown)
    add("unknown_phone_key", "decrypts, but the revealed phone key is not the enrolled one: close without message 2",
        "responder_check_phone_key", None, message1=hx(m1_unknown), phone_static_public=hx(rs))

    # Tampering: one bit in each region.
    for name, i in [("tampered_message1_ephemeral", 0), ("tampered_message1_static", 40),
                    ("tampered_message1_static_tag", 32 + 32 + 5), ("tampered_message1_payload", len(m1) - 20),
                    ("tampered_message1_payload_tag", len(m1) - 1)]:
        bad = flip(m1, i)
        assert fails(lambda: n.Responder(HOST_S, E_R).read_message1(bad)), name
        add(name, f"bit flipped at byte {i}", "responder_read_message1", message1=hx(bad))
    for name, i in [("tampered_message2_ephemeral", 0), ("tampered_message2_payload", 33),
                    ("tampered_message2_tag", len(m2) - 1)]:
        bad = flip(m2, i)
        ini = n.Initiator(PHONE_S, host_pub, PSK, E_I)
        ini.write_message1(p1)
        assert fails(lambda: ini.read_message2(bad)), name
        add(name, f"bit flipped at byte {i}", "initiator_read_message2", message1=hx(m1), message2=hx(bad))

    # Truncation and oversize (§5.1 caps are checked before any crypto).
    add("message1_truncated", "one byte short of the minimum 96 bytes", "responder_read_message1", "too_short",
        message1=hx(m1[:95]))
    add("message1_over_cap", "257 bytes: over the 256-byte cap", "responder_read_message1", "too_long",
        message1=hx(m1 + bytes(257 - len(m1))))
    add("message2_truncated", "one byte short of the minimum 48 bytes", "initiator_read_message2", "too_short",
        message1=hx(m1), message2=hx(m2[:47]))
    add("message2_over_cap", "129 bytes: over the 128-byte cap", "initiator_read_message2", "too_long",
        message1=hx(m1), message2=hx(m2 + bytes(129 - len(m2))))

    # Low-order ephemerals, otherwise correctly authenticated: only the all-zero DH check rejects them.
    for lname, point in LOW_ORDER:
        bad1 = n.Initiator(PHONE_S, host_pub, PSK, E_I).write_message1(p1, low_order_e=point)
        assert fails(lambda: n.Responder(HOST_S, E_R).read_message1(bad1)), lname
        add(f"low_order_message1_ephemeral_{lname}", "message 1 with a small-order ephemeral: es is all zero",
            "responder_read_message1", "dh", message1=hx(bad1))
        res = n.Responder(HOST_S, E_R)
        res.read_message1(m1)
        bad2, _ = res.write_message2(PSK, p2, low_order_e=point)
        ini = n.Initiator(PHONE_S, host_pub, PSK, E_I)
        ini.write_message1(p1)
        assert fails(lambda: ini.read_message2(bad2)), lname
        add(f"low_order_message2_ephemeral_{lname}", "message 2 with a small-order ephemeral: ee and se are all zero",
            "initiator_read_message2", "dh", message1=hx(m1), message2=hx(bad2))
        # A small-order *static* key in message 1: es is fine, only ss is zero.
        bad3 = n.Initiator(PHONE_S, host_pub, PSK, E_I).write_message1(p1, low_order_s=point)
        assert fails(lambda: n.Responder(HOST_S, E_R).read_message1(bad3)), lname
        add(f"low_order_message1_static_{lname}", "message 1 revealing a small-order static key: only ss is all zero",
            "responder_read_message1", "dh", message1=hx(bad3), phone_static_public=hx(point))
    return out


def initiator_negatives() -> List[Dict[str, Any]]:
    """The phone must refuse to start a handshake with a small-order host key
    (es would be all zero): it never writes message 1."""
    out = []
    p1 = r.encode_message("HELLO", {"wire_version": 2, "mode": 1, "id": ENROLLMENT_ID, "sent_at": SENT_AT})
    for lname, point in LOW_ORDER:
        assert fails(lambda: n.Initiator(PHONE_S, point, PSK, E_I).write_message1(p1)) == "dh", lname
        out.append({"name": f"low_order_host_static_{lname}", "why": "the phone holds a small-order host static key",
                    "host_static_public": hx(point), "message1_payload": hx(p1), "fails_at": "initiator_write_message1",
                    "error": "dh"})
    return out


def transport_negatives(base: Dict[str, Any]) -> List[Dict[str, Any]]:
    t = base["transport"]
    first = bytes.fromhex(t[0]["ciphertext"])
    second = bytes.fromhex(t[2]["ciphertext"])
    return [
        {"name": "transport_tampered", "why": "bit flipped in the phone's first transport message",
         "host_receives": [hx(flip(first, 3))], "fails_at_index": 0},
        {"name": "transport_replayed", "why": "the phone's first message delivered twice: the nonce has moved on",
         "host_receives": [hx(first), hx(first)], "fails_at_index": 1},
        {"name": "transport_reordered", "why": "the phone's second message before its first",
         "host_receives": [hx(second), hx(first)], "fails_at_index": 0},
        {"name": "transport_reflected", "why": "the host's own message sent back to it (other direction's key)",
         "host_receives": [t[1]["ciphertext"]], "fails_at_index": 0},
    ]


def replay(base: Dict[str, Any]) -> Dict[str, Any]:
    m1 = bytes.fromhex(base["message1"])
    p2 = bytes.fromhex(base["message2_payload"])
    res = n.Responder(HOST_S, E_R2)
    rs, _ = res.read_message1(m1)
    m2, host_t = res.write_message2(PSK, p2)
    return {
        "name": "replayed_message1",
        "why": "IK message 1 is replayable: the daemon decrypts it again and answers with a new message 2. The "
               "replayer lacks the phone's keys, so it can never send the first transport message, and the "
               "session never becomes ready (§5.2 readiness).",
        "message1": hx(m1), "phone_static_public": hx(rs),
        "responder_ephemeral_private": hx(E_R2), "message2": hx(m2),
        "channel_binding": hx(host_t.handshake_hash),
        "differs_from_original_channel_binding": host_t.handshake_hash.hex() != base["channel_binding"],
    }


def build() -> Dict[str, Any]:
    ping0 = r.encode_message("PING", {"seq": 0})
    request = r.encode_message("REQUEST", {"request_id": bytes(range(16)), "nonce": bytes(range(32)),
                                            "account": "alice", "service": "sudo", "deadline_s": 30,
                                            "issued_at": 1_790_000_000})
    confirmed = r.encode_message("ENROLL_CONFIRMED", {})
    offer = r.encode_message("ENROLL_OFFER", {"approval_pub": bytes.fromhex(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200"
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        "device_label": "Pixel", "pop_sig": bytes(range(64))})
    session = handshake("session_mode1", "mode 1 session: HELLO with the enrollment ID, readiness by PING seq 0",
                        1, PSK, ENROLLMENT_ID, "workstation", ping0, request)
    enrollment = handshake("enrollment_mode2", "mode 2 enrollment: PSK is the invitation secret, readiness by ENROLL_OFFER",
                           2, INVITE, INVITATION_ID, "workstation", offer, confirmed)
    return {
        "spec": SPEC,
        "generator": GEN,
        "notes": NOTES,
        "protocol_name": n.PROTOCOL_NAME.decode(),
        "prologue": hx(n.PROLOGUE),
        "caps": {"message1": n.MSG1_MAX, "message2": n.MSG2_MAX,
                 "transport_mode1": n.TRANSPORT_MAX[1], "transport_mode2": n.TRANSPORT_MAX[2]},
        "keys": {
            "host_static_private": hx(HOST_S), "host_static_public": hx(n.public_key(HOST_S)),
            "phone_static_private": hx(PHONE_S), "phone_static_public": hx(n.public_key(PHONE_S)),
            "other_host_static_public": hx(n.public_key(OTHER_HOST_S)),
            "other_phone_static_private": hx(OTHER_PHONE_S),
            "initiator_ephemeral_private": hx(E_I), "responder_ephemeral_private": hx(E_R),
            "psk": hx(PSK), "invitation_secret": hx(INVITE), "wrong_psk": hx(WRONG_PSK),
        },
        "handshakes": [session, enrollment],
        "handshake_negatives": negatives(session),
        "initiator_negatives": initiator_negatives(),
        "transport_negatives": transport_negatives(session),
        "replay": replay(session),
    }


def dump(obj: Any) -> str:
    return json.dumps(obj, indent=2) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate tests/vectors/noise_v2.json")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = ap.parse_args()
    text = dump(build())
    if args.write:
        PATH.write_text(text)
        print(f"wrote {PATH.relative_to(ROOT)}")
        return 0
    if not PATH.exists() or PATH.read_text() != text:
        print(f"FAIL: {PATH.relative_to(ROOT)} differs from the reference")
        return 1
    print("noise vectors match the reference")
    return 0


if __name__ == "__main__":
    sys.exit(main())

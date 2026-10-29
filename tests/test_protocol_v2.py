#!/usr/bin/env python3
"""Tests for the protocol v2 vectors (docs/protocol_v2.md §15).

Two kinds of check:
1. The committed vectors match tools/reference/protocol_v2_reference.py
   (generate_vectors_v2.py --check).
2. Independent checks that do not use the reference encoder: hand-built bytes,
   and the `cryptography` library for HKDF, ECDSA, and key parsing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "tests" / "vectors"
sys.path.insert(0, str(ROOT / "tools" / "reference"))
import protocol_v2_reference as ref  # noqa: E402

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

IPC = json.loads((VEC / "ipc_v3.json").read_text())
APPROVAL = json.loads((VEC / "approval_v2.json").read_text())
WIRE = json.loads((VEC / "wire_v2.json").read_text())
TRANSPORT = json.loads((VEC / "transport_v2.json").read_text())
N = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)


def by_name(cases, name):
    return next(c for c in cases if c["name"] == name)


class TestVectorsMatchReference(unittest.TestCase):
    def test_generator_check(self):
        run = subprocess.run([sys.executable, str(ROOT / "tools/reference/generate_vectors_v2.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


class TestIpcByHand(unittest.TestCase):
    IID = bytes(range(1, 17))

    def test_greeting(self):
        want = "5050414d" + "03" + "07" + "0000" + "00" * 16 + "0000"
        self.assertEqual(by_name(IPC["frames"], "greeting")["bytes"], want)

    def test_begin_basic(self):
        body = struct.pack(">HHH", 5, 4, 5) + b"alice" + b"sudo" + b"alice"
        want = b"PPAM\x03\x01\x00\x00" + self.IID + struct.pack(">H", len(body)) + body
        self.assertEqual(by_name(IPC["frames"], "begin_basic")["bytes"], want.hex())
        self.assertEqual(len(want), 46)

    def test_begin_maximum_is_608_bytes(self):
        self.assertEqual(len(by_name(IPC["frames"], "begin_max_lengths")["bytes"]) // 2, 608)

    def test_commit(self):
        want = b"PPAM\x03\x04\x00\x00" + self.IID + b"\x00\x00"
        self.assertEqual(by_name(IPC["frames"], "commit")["bytes"], want.hex())

    def test_result_approved(self):
        want = b"PPAM\x03\x06\x00\x00" + self.IID + struct.pack(">H", 12) + b"\x00\x00\x00\x08Approved"
        self.assertEqual(by_name(IPC["frames"], "result_approved")["bytes"], want.hex())

    @staticmethod
    def _frames_after_greeting(stream_hex):
        """(type, first body byte) of each frame after the greeting, walked by hand."""
        data, pos, out = bytes.fromhex(stream_hex), 26, []
        while pos + 26 <= len(data):
            blen = int.from_bytes(data[pos + 24:pos + 26], "big")
            out.append((data[pos + 5], data[pos + 26:pos + 26 + min(blen, 1)]))
            pos += 26 + blen
        return out

    def test_sequence_outcomes_follow_the_fallback_rule(self):
        """Fallback only before BEGIN, from a first-frame status 2 or 3, or from status 6
        after NOTICE; COMMIT only after NOTICE then PREPARED; success only for NOTICE,
        PREPARED, APPROVED. Checked structurally, not by vector name."""
        begin_len = 46 * 2
        commit = (b"PPAM\x03\x04\x00\x00" + self.IID + b"\x00\x00").hex()
        notice, prepared, result = 0x02, 0x03, 0x06
        for s in IPC["shim_sequences"]:
            writes = len(s["shim_writes"])
            frames = self._frames_after_greeting(s["daemon_bytes"])
            with self.subTest(s["name"]):
                if s["expected_pam"] in ("PAM_AUTHINFO_UNAVAIL", "PAM_USER_UNKNOWN") and writes > 0:
                    first_frame_fallback = frames[:1] in ([(result, b"\x02")], [(result, b"\x03")])
                    use_password = frames[:2] == [(notice, frames[0][1]), (result, b"\x06")] if frames else False
                    self.assertTrue(first_frame_fallback or use_password)
                if writes > begin_len:
                    self.assertEqual(s["shim_writes"][begin_len:], commit)
                    self.assertEqual([t for t, _ in frames[:2]], [notice, prepared])
                if s["expected_pam"] == "PAM_SUCCESS":
                    self.assertEqual(frames, [frames[0], (prepared, b""), (result, b"\x00")])
                    self.assertEqual(frames[0][0], notice)
                    self.assertEqual(s["end"], "eof")
        successes = sorted(s["name"] for s in IPC["shim_sequences"] if s["expected_pam"] == "PAM_SUCCESS")
        self.assertEqual(successes, ["approved", "approved_bytewise"])

    def test_bytewise_delivery_matches_whole_delivery(self):
        seqs = IPC["shim_sequences"]
        whole = {(s["daemon_bytes"], s["end"]): s for s in seqs if s["delivery"] == "all"}
        bytewise = [s for s in seqs if s["delivery"] == "bytewise"]
        self.assertGreaterEqual(len(bytewise), 5)
        for s in bytewise:
            twin = whole.get((s["daemon_bytes"], s["end"]))
            if twin is not None:
                self.assertEqual((twin["expected_pam"], twin["shim_writes"]), (s["expected_pam"], s["shim_writes"]))

    def test_no_commit_after_bad_prepared(self):
        for name in ("prepared_other_ipc_id", "prepared_malformed", "prepared_bad_version", "prepared_without_notice"):
            s = by_name(IPC["shim_sequences"], name)
            self.assertEqual(s["expected_pam"], "PAM_AUTH_ERR")
            self.assertEqual(len(s["shim_writes"]) // 2, 46, name)  # BEGIN only

    def test_display_sanitization_removes_escape(self):
        case = by_name(IPC["display_sanitization"], "esc_removed")
        self.assertNotIn("1b", [case["expected"][i:i + 2] for i in range(0, len(case["expected"]), 2)])


class TestApprovalByHand(unittest.TestCase):
    def test_host_id_is_sha256(self):
        for case in APPROVAL["host_id"]:
            self.assertEqual(hashlib.sha256(bytes.fromhex(case["host_static_pub"])).hexdigest(), case["expected"])

    def test_approval_input_basic_field_by_field(self):
        case = by_name(APPROVAL["approval_input"], "basic")
        i = case["input"]
        want = (b"PocketPAM-approval-v2\x00" + b"\xaa"
                + b"\x01\x02"
                + b"\x02\x58\x20" + bytes.fromhex(i["host_id"])
                + b"\x03\x50" + bytes.fromhex(i["enrollment_id"])
                + b"\x04\x58\x20" + bytes.fromhex(i["channel_binding"])
                + b"\x05\x50" + bytes.fromhex(i["request_id"])
                + b"\x06\x58\x20" + bytes.fromhex(i["nonce"])
                + b"\x07\x65alice" + b"\x08\x64sudo"
                + b"\x09\x18\x1e" + b"\x0a\x1a" + struct.pack(">I", i["issued_at"]))
        self.assertEqual(case["expected"], want.hex())

    def test_boundary_encodings(self):
        self.assertIn("0917", by_name(APPROVAL["approval_input"], "deadline_23")["expected_cbor"])
        self.assertIn("091818", by_name(APPROVAL["approval_input"], "deadline_24")["expected_cbor"])
        self.assertTrue(by_name(APPROVAL["approval_input"], "issued_at_2_32")["expected_cbor"]
                        .endswith("0a1b0000000100000000"))
        self.assertIn("0777" + "61" * 23, by_name(APPROVAL["approval_input"], "account_23_bytes")["expected_cbor"])
        self.assertIn("077818" + "61" * 24, by_name(APPROVAL["approval_input"], "account_24_bytes")["expected_cbor"])

    def test_each_bound_field_changes_the_signed_bytes(self):
        cases = {c["name"]: c["expected"] for c in APPROVAL["approval_input"]}
        others = [n for n in cases if n.startswith("other_")]
        self.assertEqual(len(others), 7)
        signed = [cases["basic"]] + [cases[n] for n in others]
        self.assertEqual(len(set(signed)), len(signed))

    def test_issued_at_max_is_a_decimal_string(self):
        case = by_name(APPROVAL["approval_input"], "issued_at_max")
        self.assertEqual(case["input"]["issued_at"], str(2**64 - 1))
        self.assertTrue(case["expected_cbor"].endswith("0a1bffffffffffffffff"))

    def test_decision_pad_lengths(self):
        pads = {d["name"]: d["pad_len"] for d in APPROVAL["decision"]}
        self.assertEqual(pads["approve"], 51)
        self.assertEqual(pads["deny"], 118)
        self.assertEqual(pads["use_password"], 118)
        self.assertEqual(pads["cannot_approve_1"], 116)
        for d in APPROVAL["decision"]:
            self.assertEqual(len(d["expected"]) // 2, 144)

    def test_qr_basic_decodes(self):
        case = by_name(APPROVAL["qr"], "basic")
        text = case["expected"]
        self.assertTrue(text.startswith("PPAM2:"))
        raw = base64.urlsafe_b64decode(text[6:] + "=" * (-len(text[6:]) % 4))
        self.assertEqual(raw[0], 0xA7)  # map of 7 entries
        self.assertIn(bytes.fromhex(case["input"]["invitation_secret"]), raw)

    def test_ping_zero_by_hand(self):
        self.assertEqual(by_name(WIRE["messages_valid"], "ping_zero")["bytes"], "a200050100")


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestWithCryptography(unittest.TestCase):
    def test_sas_matches_library_hkdf(self):
        for case in APPROVAL["sas"]:
            okm = HKDF(algorithm=hashes.SHA256(), length=4, salt=None,
                       info=b"PocketPAM-enroll-sas-v2").derive(bytes.fromhex(case["channel_binding"]))
            self.assertEqual(f"{int.from_bytes(okm, 'big') % 1_000_000:06d}", case["expected"])

    def _pub(self, spki_hex):
        return serialization.load_der_public_key(bytes.fromhex(spki_hex))

    def _lib_verify(self, spki_hex, msg_hex, sig_hex) -> bool:
        sig = bytes.fromhex(sig_hex)
        if len(sig) != 64:
            return False
        rr, ss = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        if not (1 <= rr < N and 1 <= ss < N):
            return False
        try:
            self._pub(spki_hex).verify(encode_dss_signature(rr, ss), bytes.fromhex(msg_hex), ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    def test_signatures(self):
        keyed = APPROVAL["keyed"]
        for case in keyed["signatures"]:
            pub = case["approval_pub"] or keyed["approval_pub"]
            lib = self._lib_verify(pub, case["message"], case["sig"])
            with self.subTest(case["name"]):
                if case["name"] == "high_s_rejected":
                    # Mathematically valid ECDSA; rejected only by the protocol's low-S rule.
                    self.assertTrue(lib)
                    self.assertGreater(int(case["sig"][64:], 16), N // 2)
                    self.assertFalse(case["expected"])
                else:
                    self.assertEqual(lib, case["expected"])

    def test_valid_approval_pubs_parse_and_invalid_do_not(self):
        for case in APPROVAL["approval_pub"]:
            with self.subTest(case["name"]):
                if case["error"] is None:
                    self._pub(case["approval_pub"])
                elif case["error"] in ("not_on_curve", "coordinate_out_of_range", "bad_point_format"):
                    with self.assertRaises(ValueError):
                        self._pub(case["approval_pub"])

    def test_phone_normalizes_v1_high_s_input(self):
        case = by_name(APPROVAL["phone_der_to_raw"], "v1_input_reject_high_s")
        rr, ss = decode_dss_signature(bytes.fromhex(case["der"]))
        self.assertGreater(ss, N // 2)
        self.assertEqual(case["expected"], (rr.to_bytes(32, "big") + (N - ss).to_bytes(32, "big")).hex())

    def test_keystore_like_der_samples(self):
        keyed = APPROVAL["keyed"]
        for case in keyed["der_samples"]:
            rr, ss = decode_dss_signature(bytes.fromhex(case["der"]))
            low = min(ss, N - ss)
            self.assertEqual(case["expected"], (rr.to_bytes(32, "big") + low.to_bytes(32, "big")).hex())


class TestTransportByHand(unittest.TestCase):
    """§9.1 helper-socket frames, built with struct rather than the reference."""

    def by_name(self, section):
        return {c["name"]: c for c in TRANSPORT[section]}

    def test_valid_frames_by_hand(self):
        v = self.by_name("frames_valid")
        self.assertEqual(v["opened_tcp"]["bytes"], struct.pack(">BIH", 0x01, 1, 1).hex() + "01")
        self.assertEqual(v["ready"]["bytes"], struct.pack(">BIH", 0x83, 7, 0).hex())
        self.assertEqual(v["want_1"]["bytes"], struct.pack(">BIH", 0x84, 0, 1).hex() + "01")
        self.assertEqual(v["conn_max"]["bytes"], struct.pack(">BIH", 0x02, 0xFFFFFFFF, 1).hex() + "aa")
        data = bytes.fromhex(v["data_16400"]["bytes"])
        self.assertEqual(len(data), 7 + 16400)
        self.assertEqual(struct.unpack(">BIH", data[:7]), (0x02, 3, 16400))

    def test_every_direction_is_one_sided(self):
        for c in TRANSPORT["frames_valid"]:
            t = bytes.fromhex(c["bytes"])[0]
            self.assertEqual(c["from_helper"], t < 0x80, c["name"])

    def test_invalid_classes_and_bounds(self):
        allowed = {"incomplete", "bad_type", "bad_conn", "bad_length", "bad_value"}
        for c in TRANSPORT["frames_invalid"]:
            self.assertIn(c["error"], allowed, c["name"])
        inv = self.by_name("frames_invalid")
        # Length is judged from the header alone: an over-bound DATA has no body at all.
        self.assertEqual(inv["data_len_16401"]["bytes"], struct.pack(">BIH", 0x02, 1, 16401).hex())
        self.assertEqual(inv["data_len_16401"]["error"], "bad_length")
        self.assertEqual(inv["opened_kind_3"]["error"], "bad_value")
        valid = {c["name"]: c for c in TRANSPORT["frames_valid"]}
        self.assertEqual(valid["opened_ble"]["body"], "02")  # Bluetooth LE, revision 38
        # WANT is global: conn 0, and a non-zero conn is refused.
        self.assertEqual(inv["want_conn_nonzero"]["bytes"], struct.pack(">BIH", 0x84, 1, 1).hex() + "01")
        self.assertEqual(inv["want_conn_nonzero"]["error"], "bad_conn")


class TestWire(unittest.TestCase):
    def test_every_rejection_has_a_known_class(self):
        known = {"truncated", "trailing_bytes", "non_shortest", "indefinite_length", "tag", "float_or_simple",
                 "invalid_utf8", "bad_text", "bad_key_type", "duplicate_key", "unsorted_keys", "too_deep",
                 "reserved_additional_info"}
        for case in WIRE["cbor_rejections"]:
            self.assertIn(case["error"], known, case["name"])

    def test_valid_messages_decode_to_their_fields(self):
        for case in WIRE["messages_valid"]:
            name, fields = ref.decode_message(bytes.fromhex(case["bytes"]))
            self.assertEqual(name, case["message"])
            for key, value in case["fields"].items():
                got = fields[key]
                if isinstance(got, bytes):
                    got = got.hex()
                elif isinstance(got, list):
                    got = [x.hex() for x in got]
                elif isinstance(got, int) and isinstance(value, str):
                    got = str(got)  # 2^53 and above are decimal strings in the vectors
                self.assertEqual(got, value, f"{case['name']}.{key}")


if __name__ == "__main__":
    unittest.main()

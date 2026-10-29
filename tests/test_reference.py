#!/usr/bin/env python3
"""
Unit tests for PocketPAM Python Reference Implementation (legacy Protocol v1.1).
Runs round-trip tests, non-canonical rejections, cryptographic validations,
and independent library cross-checks. All key scalars below are synthetic
test-only fixtures, never real or production keys.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Add tools/reference to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools" / "reference"))
import pocketpam_reference as ref


class TestCanonicalCBOR(unittest.TestCase):
    def test_round_trip_all_payload_types(self):
        payloads = [
            # HELLO
            {
                1: 1,
                2: bytes.fromhex("dd" * 16),
                3: bytes.fromhex("03" + "22" * 32),
                4: bytes.fromhex("33" * 32),
            },
            # HELLO_ACK
            {
                1: 1,
                2: bytes.fromhex("03" + "55" * 32),
                3: bytes.fromhex("66" * 32),
                4: "workstation.local",
            },
            # AUTH_REQUEST with tty
            {
                1: 1,
                2: bytes.fromhex("aa" * 16),
                3: bytes.fromhex("bb" * 32),
                4: "workstation.local",
                5: "alice",
                6: "sudo",
                7: 1726000000,
                8: 1726000060,
                9: "pts/1",
                10: bytes.fromhex("ee" * 32),
                11: bytes.fromhex("ff" * 32),
            },
            # AUTH_REQUEST with null tty
            {
                1: 1,
                2: bytes.fromhex("aa" * 16),
                3: bytes.fromhex("bb" * 32),
                4: "workstation.local",
                5: "alice",
                6: "sudo",
                7: 1726000000,
                8: 1726000060,
                9: None,
                10: bytes.fromhex("ee" * 32),
                11: bytes.fromhex("ff" * 32),
            },
            # AUTH_RESPONSE approve
            {
                1: 1,
                2: bytes.fromhex("aa" * 16),
                3: "approve",
                4: bytes.fromhex("cc" * 64),
            },
            # AUTH_RESPONSE deny
            {
                1: 1,
                2: bytes.fromhex("aa" * 16),
                3: "deny",
                4: bytes.fromhex("dd" * 64),
            },
            # ERROR
            {
                1: 1,
                2: "BAD_FRAME",
            },
        ]

        for p in payloads:
            encoded = ref.cbor_encode(p)
            decoded = ref.cbor_decode(encoded)
            self.assertEqual(decoded, p, f"Round-trip failed for payload: {p}")

    def test_non_canonical_int_rejections(self):
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("1801"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("190018"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("1a00000100"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("1b0000000000010000"))

    def test_indefinite_length_rejection(self):
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("9f0102ff"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("bf0102ff"))

    def test_map_key_sorting_rejections(self):
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("a202020101"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("a201010102"))

    def test_trailing_and_truncated_rejections(self):
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("0102"))
        with self.assertRaises(ref.CBORError):
            ref.cbor_decode(bytes.fromhex("440102"))


class TestHandshakeKDF(unittest.TestCase):
    def test_kdf_handshake_symmetry(self):
        # Test-only synthetic fixed P-256 scalars (never use outside tests).
        host_static_priv = 0x1111111111111111111111111111111111111111111111111111111111111111
        host_static_pub = ref.compress_point(ref.point_mul(host_static_priv, ref.P256_G))
        host_eph_priv = 0x2222222222222222222222222222222222222222222222222222222222222222
        host_eph_pub = ref.compress_point(ref.point_mul(host_eph_priv, ref.P256_G))

        phone_static_priv = 0x3333333333333333333333333333333333333333333333333333333333333333
        phone_static_pub = ref.compress_point(ref.point_mul(phone_static_priv, ref.P256_G))
        phone_eph_priv = 0x4444444444444444444444444444444444444444444444444444444444444444
        phone_eph_pub = ref.compress_point(ref.point_mul(phone_eph_priv, ref.P256_G))

        nonce_h = bytes.fromhex("55" * 32)
        nonce_p = bytes.fromhex("66" * 32)
        phone_device_id = bytes.fromhex("dd" * 16)

        hello_cbor = ref.cbor_encode({1: 1, 2: phone_device_id, 3: phone_eph_pub, 4: nonce_p})
        hello_ack_cbor = ref.cbor_encode({1: 1, 2: host_eph_pub, 3: nonce_h, 4: "workstation.local"})

        h_0, h_1, h_2, h_3 = ref.compute_transcript_hashes(
            host_static_pub, phone_static_pub, hello_cbor, hello_ack_cbor
        )

        ikm_host = ref.derive_handshake_ikm_host(host_eph_priv, host_static_priv, phone_eph_pub, phone_static_pub)
        salt_h, k_h2p_h, k_p2h_h = ref.derive_handshake_keys(ikm_host, h_3)

        ikm_phone = ref.derive_handshake_ikm_phone(phone_eph_priv, phone_static_priv, host_eph_pub, host_static_pub)
        salt_p, k_h2p_p, k_p2h_p = ref.derive_handshake_keys(ikm_phone, h_3)

        self.assertEqual(ikm_host, ikm_phone)
        self.assertEqual(salt_h, salt_p)
        self.assertEqual(salt_h, h_3)
        self.assertEqual(k_h2p_h, k_h2p_p)
        self.assertEqual(k_p2h_h, k_p2h_p)
        self.assertNotEqual(k_h2p_h, k_p2h_h)


class TestSigningAndDER(unittest.TestCase):
    def setUp(self):
        # Test-only synthetic fixed P-256 scalar (never use outside tests).
        self.priv = 0x7777777777777777777777777777777777777777777777777777777777777777
        self.pub = ref.compress_point(ref.point_mul(self.priv, ref.P256_G))
        self.auth_req = {
            1: 1,
            2: bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
            3: bytes.fromhex("11" * 32),
            4: "workstation.local",
            5: "alice",
            6: "sudo",
            7: 1726000000,
            8: 1726000060,
            9: "pts/1",
            10: bytes.fromhex("ee" * 32),
            11: bytes.fromhex("ff" * 32),
        }
        self.auth_req_cbor = ref.cbor_encode(self.auth_req)

    def test_approval_signature_valid(self):
        sig_raw = ref.sign_approval(self.priv, self.auth_req_cbor)
        self.assertEqual(len(sig_raw), 64)
        self.assertTrue(ref.verify_approval(self.pub, self.auth_req_cbor, sig_raw))

    def test_approval_signature_tampered_fails(self):
        sig_raw = ref.sign_approval(self.priv, self.auth_req_cbor)
        tampered_req = dict(self.auth_req)
        tampered_req[5] = "attacker"
        tampered_cbor = ref.cbor_encode(tampered_req)
        self.assertFalse(ref.verify_approval(self.pub, tampered_cbor, sig_raw))

    def test_der_conversion_roundtrip(self):
        sig_raw = ref.sign_approval(self.priv, self.auth_req_cbor)
        sig_der = ref.raw_to_der_signature(sig_raw)
        recovered_raw = ref.der_to_raw_signature(sig_der)
        self.assertEqual(recovered_raw, sig_raw)

    def test_der_conversion_short_components(self):
        short_r = b"\x00" + bytes.fromhex("11" * 31) + b"\x70" + bytes.fromhex("22" * 31)
        der = ref.raw_to_der_signature(short_r)
        self.assertEqual(ref.der_to_raw_signature(der), short_r)

    def test_der_valid_sign_padding(self):
        raw_sign_padded = bytes.fromhex("9a" + "11" * 31 + "01" + "22" * 31)
        der = ref.raw_to_der_signature(raw_sign_padded)
        self.assertEqual(ref.der_to_raw_signature(der), raw_sign_padded)

    def test_der_conversion_overlong_rejected(self):
        der_overlong_r = bytes.fromhex("3046022101" + "11" * 32 + "0220" + "22" * 32)
        with self.assertRaises(ValueError):
            ref.der_to_raw_signature(der_overlong_r)

    def test_der_negative_r_rejected(self):
        der_negative_r = bytes.fromhex("3044022080" + "11" * 31 + "022020" + "22" * 31)
        with self.assertRaises(ValueError):
            ref.der_to_raw_signature(der_negative_r)

    def test_der_redundant_zero_rejected(self):
        der_redundant_zero = bytes.fromhex("304602210001" + "11" * 30 + "022020" + "22" * 31)
        with self.assertRaises(ValueError):
            ref.der_to_raw_signature(der_redundant_zero)

    def test_der_high_s_rejected(self):
        der_high_s = bytes.fromhex("3045022020" + "11" * 31 + "02210080" + "22" * 31)
        with self.assertRaises(ValueError):
            ref.der_to_raw_signature(der_high_s)


class TestAESGCMFraming(unittest.TestCase):
    def setUp(self):
        self.key = bytes.fromhex("88" * 32)
        self.payload = b"PocketPAM authenticated frame payload"

    def test_seal_and_open(self):
        sealed, tag = ref.seal_frame(
            key=self.key,
            direction=ref.DIRECTION_HOST_TO_PHONE,
            seq=0,
            frame_type=ref.TYPE_AUTH_REQUEST,
            flags=0,
            plaintext_payload=self.payload,
        )
        ft, fl, sq, pt = ref.open_frame(
            key=self.key,
            direction=ref.DIRECTION_HOST_TO_PHONE,
            sealed_frame=sealed,
            expected_seq=0,
        )
        self.assertEqual(ft, ref.TYPE_AUTH_REQUEST)
        self.assertEqual(fl, 0)
        self.assertEqual(sq, 0)
        self.assertEqual(pt, self.payload)

    def test_tampered_frame_rejected(self):
        sealed, _ = ref.seal_frame(
            key=self.key,
            direction=ref.DIRECTION_HOST_TO_PHONE,
            seq=0,
            frame_type=ref.TYPE_AUTH_REQUEST,
            flags=0,
            plaintext_payload=self.payload,
        )
        # Flip ciphertext
        corrupted_ct = bytearray(sealed)
        corrupted_ct[10] ^= 1
        with self.assertRaises(ValueError):
            ref.open_frame(self.key, ref.DIRECTION_HOST_TO_PHONE, bytes(corrupted_ct))

        # Flip header
        corrupted_hdr = bytearray(sealed)
        corrupted_hdr[3] ^= 1
        with self.assertRaises(ValueError):
            ref.open_frame(self.key, ref.DIRECTION_HOST_TO_PHONE, bytes(corrupted_hdr))

        # Flip tag
        corrupted_tag = bytearray(sealed)
        corrupted_tag[-1] ^= 1
        with self.assertRaises(ValueError):
            ref.open_frame(self.key, ref.DIRECTION_HOST_TO_PHONE, bytes(corrupted_tag))


class TestIPCFraming(unittest.TestCase):
    def test_ipc_request_roundtrip(self):
        req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
        encoded = ref.encode_ipc_request(req_id, "alice", "sudo")
        decoded = ref.decode_ipc_request(encoded)
        self.assertEqual(decoded["version"], ref.IPC_VERSION)
        self.assertEqual(decoded["op"], ref.IPC_OP_AUTHENTICATE)
        self.assertEqual(decoded["req_id"], req_id)
        self.assertEqual(decoded["user"], "alice")
        self.assertEqual(decoded["service"], "sudo")

    def test_ipc_response_roundtrip(self):
        req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
        encoded = ref.encode_ipc_response(ref.IPC_STATUS_APPROVED, req_id, "Approved")
        decoded = ref.decode_ipc_response(encoded)
        self.assertEqual(decoded["status"], ref.IPC_STATUS_APPROVED)
        self.assertEqual(decoded["req_id"], req_id)
        self.assertEqual(decoded["msg"], "Approved")

    def test_ipc_rejects_reserved_flags_and_empty_required_fields(self):
        req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
        with self.assertRaises(ValueError):
            ref.encode_ipc_request(req_id, "", "sudo")
        with self.assertRaises(ValueError):
            ref.encode_ipc_request(req_id, "alice", "")
        with self.assertRaises(ValueError):
            ref.encode_ipc_request(req_id, "alice", "sudo", flags=1)
        with self.assertRaises(ValueError):
            ref.encode_ipc_response(ref.IPC_STATUS_APPROVED, req_id, flags=1)

        request = bytearray(ref.encode_ipc_request(req_id, "alice", "sudo"))
        request[7] = 1
        with self.assertRaises(ValueError):
            ref.decode_ipc_request(bytes(request))

        response = bytearray(ref.encode_ipc_response(ref.IPC_STATUS_APPROVED, req_id))
        response[7] = 1
        with self.assertRaises(ValueError):
            ref.decode_ipc_response(bytes(response))


if __name__ == "__main__":
    unittest.main()

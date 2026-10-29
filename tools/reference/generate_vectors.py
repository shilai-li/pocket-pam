#!/usr/bin/env python3
"""
PocketPAM Deterministic Protocol Vector Generator (Revised v1.1).

Generates the golden test vectors into tests/vectors/*.json per docs/protocol.md §3:
1. tests/vectors/kdf.json
2. tests/vectors/cbor.json
3. tests/vectors/signing.json
4. tests/vectors/der.json
5. tests/vectors/frames.json
6. tests/vectors/rejections.json
7. tests/vectors/ipc.json

Deterministic: running twice produces identical byte-for-byte JSON output.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
import hashlib

# Ensure reference module can be imported
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pocketpam_reference as ref


def generate_kdf_vectors() -> list[dict]:
    # Fixed static and ephemeral keys for deterministic testing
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

    # HELLO & HELLO_ACK payloads
    hello = {
        1: 1,
        2: phone_device_id,
        3: phone_eph_pub,
        4: nonce_p,
    }
    hello_ack = {
        1: 1,
        2: host_eph_pub,
        3: nonce_h,
        4: "workstation.local",
    }
    hello_cbor = ref.cbor_encode(hello)
    hello_ack_cbor = ref.cbor_encode(hello_ack)

    # Transcript hashes h_0..h_3
    h_0, h_1, h_2, h_3 = ref.compute_transcript_hashes(
        host_static_pub, phone_static_pub, hello_cbor, hello_ack_cbor
    )

    # Derive on host
    ikm_host = ref.derive_handshake_ikm_host(host_eph_priv, host_static_priv, phone_eph_pub, phone_static_pub)
    salt_h, k_h2p_h, k_p2h_h = ref.derive_handshake_keys(ikm_host, h_3)

    # Derive on phone
    ikm_phone = ref.derive_handshake_ikm_phone(phone_eph_priv, phone_static_priv, host_eph_pub, host_static_pub)
    salt_p, k_h2p_p, k_p2h_p = ref.derive_handshake_keys(ikm_phone, h_3)

    assert ikm_host == ikm_phone
    assert salt_h == salt_p == h_3
    assert k_h2p_h == k_h2p_p
    assert k_p2h_h == k_p2h_p

    return [
        {
            "name": "kdf_transcript_hashes",
            "why": "Running transcript hashes h_0..h_3 binding protocol, static keys, and handshake frames (§2.3, SEC-04)",
            "input": {
                "host_static_pub": host_static_pub.hex(),
                "phone_static_pub": phone_static_pub.hex(),
                "hello_cbor": hello_cbor.hex(),
                "hello_ack_cbor": hello_ack_cbor.hex(),
            },
            "expected": {
                "h_0": h_0.hex(),
                "h_1": h_1.hex(),
                "h_2": h_2.hex(),
                "h_3": h_3.hex(),
            },
        },
        {
            "name": "kdf_host_derivation",
            "test_only": True,
            "why": "Test-only legacy v1 vector (synthetic fixed scalars; never use outside tests): derivation of IKM, salt, and session keys k_h2p and k_p2h by host from role-ordered 3DH and transcript hash (§2.3, SEC-01)",
            "input": {
                "role": "host",
                "host_static_priv": host_static_priv.to_bytes(32, "big").hex(),
                "host_static_pub": host_static_pub.hex(),
                "host_eph_priv": host_eph_priv.to_bytes(32, "big").hex(),
                "host_eph_pub": host_eph_pub.hex(),
                "phone_static_pub": phone_static_pub.hex(),
                "phone_eph_pub": phone_eph_pub.hex(),
                "transcript_hash": h_3.hex(),
            },
            "expected": {
                "ikm": ikm_host.hex(),
                "salt": salt_h.hex(),
                "k_h2p": k_h2p_h.hex(),
                "k_p2h": k_p2h_h.hex(),
            },
        },
        {
            "name": "kdf_phone_derivation",
            "test_only": True,
            "why": "Test-only legacy v1 vector (synthetic fixed scalars; never use outside tests): derivation of IKM, salt, and session keys k_h2p and k_p2h by phone matching host derivation (§2.3, SEC-01)",
            "input": {
                "role": "phone",
                "phone_static_priv": phone_static_priv.to_bytes(32, "big").hex(),
                "phone_static_pub": phone_static_pub.hex(),
                "phone_eph_priv": phone_eph_priv.to_bytes(32, "big").hex(),
                "phone_eph_pub": phone_eph_pub.hex(),
                "host_static_pub": host_static_pub.hex(),
                "host_eph_pub": host_eph_pub.hex(),
                "transcript_hash": h_3.hex(),
            },
            "expected": {
                "ikm": ikm_phone.hex(),
                "salt": salt_p.hex(),
                "k_h2p": k_h2p_p.hex(),
                "k_p2h": k_p2h_p.hex(),
            },
        },
        {
            "name": "kdf_hkdf_expand_host_to_phone",
            "why": "HKDF-SHA256 Expand with info='pocketpam-v1 host->phone' produces k_h2p",
            "input": {
                "ikm": ikm_host.hex(),
                "salt": salt_h.hex(),
                "info": "pocketpam-v1 host->phone",
                "length": 32,
            },
            "expected": k_h2p_h.hex(),
        },
        {
            "name": "kdf_hkdf_expand_phone_to_host",
            "why": "HKDF-SHA256 Expand with info='pocketpam-v1 phone->host' produces k_p2h",
            "input": {
                "ikm": ikm_host.hex(),
                "salt": salt_h.hex(),
                "info": "pocketpam-v1 phone->host",
                "length": 32,
            },
            "expected": k_p2h_h.hex(),
        },
    ]


def generate_cbor_vectors() -> list[dict]:
    # Fixed values for payloads
    phone_device_id = bytes.fromhex("dd" * 16)
    phone_eph_pub = bytes.fromhex("03" + "44" * 32)
    host_static_pub = bytes.fromhex("02" + "11" * 32)
    host_eph_pub = bytes.fromhex("03" + "22" * 32)
    nonce_p = bytes.fromhex("66" * 32)
    nonce_h = bytes.fromhex("55" * 32)
    req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    req_nonce = bytes.fromhex("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30")
    host_pub_sha256 = hashlib.sha256(host_static_pub).digest()
    channel_binding = bytes.fromhex("ee" * 32)
    sig_raw = bytes.fromhex("aa" * 64)

    # 1. HELLO (§2.3)
    hello = {
        1: 1,
        2: phone_device_id,
        3: phone_eph_pub,
        4: nonce_p,
    }
    hello_cbor = ref.cbor_encode(hello)

    # 2. HELLO_ACK (§2.3)
    hello_ack = {
        1: 1,
        2: host_eph_pub,
        3: nonce_h,
        4: "workstation.local",
    }
    hello_ack_cbor = ref.cbor_encode(hello_ack)

    # 3. AUTH_REQUEST with tty (§2.5, keys 1..11)
    auth_req_tty = {
        1: 1,
        2: req_id,
        3: req_nonce,
        4: "workstation.local",
        5: "alice",
        6: "sudo",
        7: 1726000000,
        8: 1726000060,
        9: "pts/1",
        10: host_pub_sha256,
        11: channel_binding,
    }
    auth_req_tty_cbor = ref.cbor_encode(auth_req_tty)

    # 4. AUTH_REQUEST null tty
    auth_req_null_tty = dict(auth_req_tty)
    auth_req_null_tty[9] = None
    auth_req_null_tty_cbor = ref.cbor_encode(auth_req_null_tty)

    # 5. AUTH_RESPONSE approve (§2.6)
    auth_resp_app = {
        1: 1,
        2: req_id,
        3: "approve",
        4: sig_raw,
    }
    auth_resp_app_cbor = ref.cbor_encode(auth_resp_app)

    # 6. AUTH_RESPONSE deny (§2.6, signed denial)
    auth_resp_deny = {
        1: 1,
        2: req_id,
        3: "deny",
        4: sig_raw,
    }
    auth_resp_deny_cbor = ref.cbor_encode(auth_resp_deny)

    # 7. ERROR (§2.7)
    err_payload = {
        1: 1,  # BAD_FRAME
        2: "BAD_FRAME",
    }
    err_cbor = ref.cbor_encode(err_payload)

    return [
        {
            "name": "cbor_payload_hello",
            "why": "Canonical CBOR encoding of HELLO payload with pinned integer keys 1..4 (§2.3)",
            "input": {
                "payload_type": "HELLO",
                "values": {
                    "1": 1,
                    "2": phone_device_id.hex(),
                    "3": phone_eph_pub.hex(),
                    "4": nonce_p.hex(),
                },
            },
            "expected": hello_cbor.hex(),
        },
        {
            "name": "cbor_payload_hello_ack",
            "why": "Canonical CBOR encoding of HELLO_ACK payload with pinned integer keys 1..4 (§2.3)",
            "input": {
                "payload_type": "HELLO_ACK",
                "values": {
                    "1": 1,
                    "2": host_eph_pub.hex(),
                    "3": nonce_h.hex(),
                    "4": "workstation.local",
                },
            },
            "expected": hello_ack_cbor.hex(),
        },
        {
            "name": "cbor_payload_auth_request_with_tty",
            "why": "Canonical CBOR encoding of AUTH_REQUEST payload with non-null tty and pinned keys 1..11 (§2.5, SEC-05)",
            "input": {
                "payload_type": "AUTH_REQUEST",
                "values": {
                    "1": 1,
                    "2": req_id.hex(),
                    "3": req_nonce.hex(),
                    "4": "workstation.local",
                    "5": "alice",
                    "6": "sudo",
                    "7": 1726000000,
                    "8": 1726000060,
                    "9": "pts/1",
                    "10": host_pub_sha256.hex(),
                    "11": channel_binding.hex(),
                },
            },
            "expected": auth_req_tty_cbor.hex(),
        },
        {
            "name": "cbor_payload_auth_request_null_tty",
            "why": "Canonical CBOR encoding of AUTH_REQUEST payload with null tty (§2.5)",
            "input": {
                "payload_type": "AUTH_REQUEST",
                "values": {
                    "1": 1,
                    "2": req_id.hex(),
                    "3": req_nonce.hex(),
                    "4": "workstation.local",
                    "5": "alice",
                    "6": "sudo",
                    "7": 1726000000,
                    "8": 1726000060,
                    "9": None,
                    "10": host_pub_sha256.hex(),
                    "11": channel_binding.hex(),
                },
            },
            "expected": auth_req_null_tty_cbor.hex(),
        },
        {
            "name": "cbor_payload_auth_response_approve",
            "why": "Canonical CBOR encoding of AUTH_RESPONSE approve with 64-byte raw signature (§2.6)",
            "input": {
                "payload_type": "AUTH_RESPONSE",
                "values": {
                    "1": 1,
                    "2": req_id.hex(),
                    "3": "approve",
                    "4": sig_raw.hex(),
                },
            },
            "expected": auth_resp_app_cbor.hex(),
        },
        {
            "name": "cbor_payload_auth_response_deny",
            "why": "Canonical CBOR encoding of AUTH_RESPONSE deny with 64-byte raw static signature (§2.6, SEC-07)",
            "input": {
                "payload_type": "AUTH_RESPONSE",
                "values": {
                    "1": 1,
                    "2": req_id.hex(),
                    "3": "deny",
                    "4": sig_raw.hex(),
                },
            },
            "expected": auth_resp_deny_cbor.hex(),
        },
        {
            "name": "cbor_payload_error",
            "why": "Canonical CBOR encoding of ERROR payload with code and detail string (§2.7)",
            "input": {
                "payload_type": "ERROR",
                "values": {
                    "1": 1,
                    "2": "BAD_FRAME",
                },
            },
            "expected": err_cbor.hex(),
        },
        # Rejection vectors
        {
            "name": "cbor_reject_non_minimal_int_uint8",
            "why": "Rejection of integer 1 encoded in 2 bytes (0x1801) instead of 1 byte (0x01)",
            "input": "1801",
            "expected": "REJECT_NON_MINIMAL_INT",
        },
        {
            "name": "cbor_reject_non_minimal_int_uint16",
            "why": "Rejection of integer 24 encoded in 3 bytes (0x190018) instead of 2 bytes (0x1818)",
            "input": "190018",
            "expected": "REJECT_NON_MINIMAL_INT",
        },
        {
            "name": "cbor_reject_non_minimal_int_uint32",
            "why": "Rejection of integer 256 encoded in 5 bytes (0x1a00000100) instead of 3 bytes (0x190100)",
            "input": "1a00000100",
            "expected": "REJECT_NON_MINIMAL_INT",
        },
        {
            "name": "cbor_reject_non_minimal_int_uint64",
            "why": "Rejection of integer 65536 encoded in 9 bytes (0x1b0000000000010000) instead of 5 bytes",
            "input": "1b0000000000010000",
            "expected": "REJECT_NON_MINIMAL_INT",
        },
        {
            "name": "cbor_reject_indefinite_array",
            "why": "Rejection of indefinite-length array (0x9f ... 0xff)",
            "input": "9f0102ff",
            "expected": "REJECT_INDEFINITE_LENGTH",
        },
        {
            "name": "cbor_reject_indefinite_map",
            "why": "Rejection of indefinite-length map (0xbf ... 0xff)",
            "input": "bf0102ff",
            "expected": "REJECT_INDEFINITE_LENGTH",
        },
        {
            "name": "cbor_reject_unsorted_map_keys",
            "why": "Rejection of map keys not sorted in canonical length-first lexicographical order",
            "input": "a202020101",
            "expected": "REJECT_UNSORTED_KEYS",
        },
        {
            "name": "cbor_reject_duplicate_map_keys",
            "why": "Rejection of duplicate keys in a CBOR map",
            "input": "a201010102",
            "expected": "REJECT_DUPLICATE_KEYS",
        },
        {
            "name": "cbor_reject_trailing_bytes",
            "why": "Rejection of trailing unread bytes following a valid CBOR data item",
            "input": "0102",
            "expected": "REJECT_TRAILING_BYTES",
        },
        {
            "name": "cbor_reject_truncated_data",
            "why": "Rejection of truncated CBOR byte string data",
            "input": "440102",
            "expected": "REJECT_TRUNCATED",
        },
    ]


def generate_signing_vectors() -> list[dict]:
    # Fixed approval key pair
    approval_priv = 0x7777777777777777777777777777777777777777777777777777777777777777
    approval_pub = ref.compress_point(ref.point_mul(approval_priv, ref.P256_G))

    # Phone static key pair (for signed denial)
    phone_static_priv = 0x3333333333333333333333333333333333333333333333333333333333333333
    phone_static_pub = ref.compress_point(ref.point_mul(phone_static_priv, ref.P256_G))

    # AUTH_REQUEST payload
    auth_req = {
        1: 1,
        2: bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
        3: bytes.fromhex("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"),
        4: "workstation.local",
        5: "alice",
        6: "sudo",
        7: 1726000000,
        8: 1726000060,
        9: "pts/1",
        10: bytes.fromhex("ee" * 32),
        11: bytes.fromhex("ff" * 32),
    }
    auth_req_cbor = ref.cbor_encode(auth_req)
    signing_input = ref.build_signing_input(auth_req_cbor)

    # Sign approval deterministically
    sig_raw_app = ref.sign_approval(approval_priv, auth_req_cbor)
    sig_der_app = ref.raw_to_der_signature(sig_raw_app)

    # Sign denial deterministically
    sig_raw_deny = ref.sign_approval(phone_static_priv, auth_req_cbor)
    sig_der_deny = ref.raw_to_der_signature(sig_raw_deny)

    assert ref.verify_approval(approval_pub, auth_req_cbor, sig_raw_app)
    assert ref.verify_approval(phone_static_pub, auth_req_cbor, sig_raw_deny)

    # Altered request (account changed from "alice" to "bob")
    tampered_req = dict(auth_req)
    tampered_req[5] = "bob"
    tampered_cbor = ref.cbor_encode(tampered_req)

    # Corrupted signature
    corrupted_sig = bytearray(sig_raw_app)
    corrupted_sig[10] ^= 1

    # High-s signature (malleated)
    r_val = int.from_bytes(sig_raw_app[:32], "big")
    s_val = int.from_bytes(sig_raw_app[32:], "big")
    high_s_val = ref.P256_N - s_val
    high_s_raw = r_val.to_bytes(32, "big") + high_s_val.to_bytes(32, "big")

    return [
        {
            "name": "auth_request_signing_input",
            "why": "Constructs signing_input = b'PocketPAM-approval-v1\\x00' || canonical_cbor(AUTH_REQUEST payload) (§2.6)",
            "input": {
                "prefix": ref.SIGNING_INPUT_PREFIX.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
            },
            "expected": signing_input.hex(),
        },
        {
            "name": "approval_signature_known_good_raw",
            "why": "Known-good ECDSA P-256 SHA-256 approval signature over signing_input in raw 64-byte format",
            "input": {
                "approval_pub": approval_pub.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
                "signature_raw": sig_raw_app.hex(),
            },
            "expected": "VALID",
        },
        {
            "name": "approval_signature_known_good_der",
            "why": "Known-good approval signature converted to/from Android Keystore DER representation",
            "input": {
                "approval_pub": approval_pub.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
                "signature_der": sig_der_app.hex(),
            },
            "expected": "VALID",
        },
        {
            "name": "denial_signature_known_good_raw",
            "why": "Known-good ECDSA P-256 SHA-256 denial signature signed by phone static key (§2.6, SEC-07)",
            "input": {
                "phone_static_pub": phone_static_pub.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
                "signature_raw": sig_raw_deny.hex(),
            },
            "expected": "VALID",
        },
        {
            "name": "approval_signature_reject_tampered_payload",
            "why": "Rejection of approval signature when request payload (account altered to 'bob') does not match signature",
            "input": {
                "approval_pub": approval_pub.hex(),
                "auth_request_payload_cbor": tampered_cbor.hex(),
                "signature_raw": sig_raw_app.hex(),
            },
            "expected": "REJECT_INVALID_SIGNATURE",
        },
        {
            "name": "approval_signature_reject_corrupted_sig",
            "why": "Rejection of approval signature when signature bytes are corrupted",
            "input": {
                "approval_pub": approval_pub.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
                "signature_raw": bytes(corrupted_sig).hex(),
            },
            "expected": "REJECT_INVALID_SIGNATURE",
        },
        {
            "name": "approval_signature_reject_high_s",
            "why": "Strict rejection of malleable non-canonical high-s signature (s > N/2, SEC-11)",
            "input": {
                "approval_pub": approval_pub.hex(),
                "auth_request_payload_cbor": auth_req_cbor.hex(),
                "signature_raw": high_s_raw.hex(),
            },
            "expected": "REJECT_INVALID_SIGNATURE",
        },
    ]


def generate_der_vectors() -> list[dict]:
    # 1. Normal: 32 bytes r and s with DER sign byte on r (MSB >= 0x80) and canonical low-s (MSB < 0x80)
    raw_norm = bytes.fromhex("80" + "11" * 31 + "70" + "22" * 31)
    der_norm = ref.raw_to_der_signature(raw_norm)

    # 2. Valid positive sign-padding (SEC-03, coordinator check): 33-byte component starting with 0x00 and MSB >= 0x80
    raw_sign_padded = bytes.fromhex("9a" + "11" * 31 + "01" + "22" * 31)
    der_sign_padded = ref.raw_to_der_signature(raw_sign_padded)

    # 3. Short r: 31 bytes
    raw_short_r = bytes.fromhex("00" + "11" * 31 + "70" + "22" * 31)
    der_short_r = ref.raw_to_der_signature(raw_short_r)

    # 4. Short s: 31 bytes
    raw_short_s = bytes.fromhex("80" + "11" * 31 + "00" + "22" * 31)
    der_short_s = ref.raw_to_der_signature(raw_short_s)

    # 5. Short both
    raw_short_both = bytes.fromhex("00" + "11" * 31 + "0000" + "22" * 30)
    der_short_both = ref.raw_to_der_signature(raw_short_both)

    # 6. Invalid negative r (bit 7 set without 0x00 padding)
    der_negative_r = bytes.fromhex("3044022080" + "11" * 31 + "022020" + "22" * 31)

    # 7. Invalid redundant leading zero (0x00 with bit 7 == 0)
    der_redundant_zero = bytes.fromhex("304602210001" + "11" * 30 + "022020" + "22" * 31)

    # 8. Invalid high-s (s > N/2 in DER)
    der_high_s = bytes.fromhex("3045022020" + "11" * 31 + "02210080" + "22" * 31)

    # 9. Overlong r (> 32 bytes magnitude)
    der_overlong_r = bytes.fromhex("3046022101" + "11" * 32 + "0220" + "22" * 32)

    # 10. Overlong s (> 32 bytes magnitude)
    der_overlong_s = bytes.fromhex("30460220" + "11" * 32 + "022101" + "22" * 32)

    # 11. Truncated DER
    der_truncated = bytes.fromhex("30200210" + "11" * 16)

    # 12. Trailing garbage
    der_trailing = der_norm + bytes.fromhex("deadbeef")

    return [
        {
            "name": "der_to_raw_normal",
            "why": "Standard 32-byte r and 32-byte s with DER leading 0x00 sign byte on r due to MSB >= 0x80",
            "input": der_norm.hex(),
            "expected": raw_norm.hex(),
        },
        {
            "name": "der_to_raw_valid_sign_padding",
            "why": "Valid 33-byte ASN.1 DER component with leading 0x00 and bit 7 set stripped to 32 bytes (SEC-03)",
            "input": der_sign_padded.hex(),
            "expected": raw_sign_padded.hex(),
        },
        {
            "name": "der_to_raw_short_r",
            "why": "Short r left-padded with zero to 32 bytes in raw signature",
            "input": der_short_r.hex(),
            "expected": raw_short_r.hex(),
        },
        {
            "name": "der_to_raw_short_s",
            "why": "Short s left-padded with zero to 32 bytes in raw signature",
            "input": der_short_s.hex(),
            "expected": raw_short_s.hex(),
        },
        {
            "name": "der_to_raw_short_both_r_and_s",
            "why": "Both r and s left-padded to 32 bytes each",
            "input": der_short_both.hex(),
            "expected": raw_short_both.hex(),
        },
        {
            "name": "der_to_raw_reject_negative_r",
            "why": "Rejection of negative integer in ASN.1 DER (MSB bit 7 set without 0x00 sign byte)",
            "input": der_negative_r.hex(),
            "expected": "REJECT_INVALID_DER",
        },
        {
            "name": "der_to_raw_reject_redundant_zero_r",
            "why": "Rejection of non-minimal DER integer with redundant leading 0x00",
            "input": der_redundant_zero.hex(),
            "expected": "REJECT_INVALID_DER",
        },
        {
            "name": "der_to_raw_reject_high_s",
            "why": "Rejection of signature with non-canonical high-s component (s > N/2, SEC-11)",
            "input": der_high_s.hex(),
            "expected": "REJECT_INVALID_DER",
        },
        {
            "name": "der_to_raw_reject_overlong_r",
            "why": "Rejection of DER signature with r component longer than 32 bytes (magnitude >= 2^256)",
            "input": der_overlong_r.hex(),
            "expected": "REJECT_OVERLONG_COMPONENT",
        },
        {
            "name": "der_to_raw_reject_overlong_s",
            "why": "Rejection of DER signature with s component longer than 32 bytes (magnitude >= 2^256)",
            "input": der_overlong_s.hex(),
            "expected": "REJECT_OVERLONG_COMPONENT",
        },
        {
            "name": "der_to_raw_reject_truncated",
            "why": "Rejection of truncated DER signature sequence",
            "input": der_truncated.hex(),
            "expected": "REJECT_INVALID_DER",
        },
        {
            "name": "der_to_raw_reject_trailing_bytes",
            "why": "Rejection of DER signature with trailing bytes following sequence",
            "input": der_trailing.hex(),
            "expected": "REJECT_INVALID_DER",
        },
    ]


def generate_frame_vectors() -> list[dict]:
    # Fixed derived keys
    k_h2p = bytes.fromhex("88" * 32)
    k_p2h = bytes.fromhex("99" * 32)

    # Frame 1: host -> phone (type 0x03 AUTH_REQUEST, seq 0)
    auth_req_payload = ref.cbor_encode({
        1: 1,
        2: bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
        3: bytes.fromhex("11" * 32),
        4: "workstation.local",
        5: "alice",
        6: "sudo",
        7: 1726000000,
        8: 1726000060,
        9: "pts/1",
        10: bytes.fromhex("aa" * 32),
        11: bytes.fromhex("bb" * 32),
    })
    sealed_h2p_0, tag_h2p_0 = ref.seal_frame(
        key=k_h2p,
        direction=ref.DIRECTION_HOST_TO_PHONE,
        seq=0,
        frame_type=ref.TYPE_AUTH_REQUEST,
        flags=0,
        plaintext_payload=auth_req_payload,
    )
    header_h2p_0 = sealed_h2p_0[:6]
    ct_h2p_0 = sealed_h2p_0[6:-16]
    nonce_h2p_0 = ref.build_frame_nonce(ref.DIRECTION_HOST_TO_PHONE, 0)

    # Frame 2: phone -> host (type 0x04 AUTH_RESPONSE, seq 0)
    auth_resp_payload = ref.cbor_encode({
        1: 1,
        2: bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
        3: "approve",
        4: bytes.fromhex("aa" * 64),
    })
    sealed_p2h_0, tag_p2h_0 = ref.seal_frame(
        key=k_p2h,
        direction=ref.DIRECTION_PHONE_TO_HOST,
        seq=0,
        frame_type=ref.TYPE_AUTH_RESPONSE,
        flags=0,
        plaintext_payload=auth_resp_payload,
    )
    header_p2h_0 = sealed_p2h_0[:6]
    ct_p2h_0 = sealed_p2h_0[6:-16]
    nonce_p2h_0 = ref.build_frame_nonce(ref.DIRECTION_PHONE_TO_HOST, 0)

    # Frame 3: host -> phone (type 0x05 ERROR, seq 1)
    err_payload = ref.cbor_encode({
        1: 6,  # REQUEST_UNKNOWN
        2: "Unknown request ID",
    })
    sealed_h2p_1, tag_h2p_1 = ref.seal_frame(
        key=k_h2p,
        direction=ref.DIRECTION_HOST_TO_PHONE,
        seq=1,
        frame_type=ref.TYPE_ERROR,
        flags=0,
        plaintext_payload=err_payload,
    )
    header_h2p_1 = sealed_h2p_1[:6]
    ct_h2p_1 = sealed_h2p_1[6:-16]
    nonce_h2p_1 = ref.build_frame_nonce(ref.DIRECTION_HOST_TO_PHONE, 1)

    # Corruptions for rejection tests
    corrupted_ct_frame = bytearray(sealed_h2p_0)
    corrupted_ct_frame[10] ^= 1

    corrupted_tag_frame = bytearray(sealed_h2p_0)
    corrupted_tag_frame[-1] ^= 1

    # Flipped bit in header (seq byte)
    corrupted_hdr_frame = bytearray(sealed_h2p_0)
    corrupted_hdr_frame[3] ^= 1

    return [
        {
            "name": "aes_gcm_frame_host_to_phone_seq0",
            "why": "Sealed AUTH_REQUEST frame host->phone (dir=0, seq=0) with 6-byte header AAD (§2.1, SEC-06)",
            "input": {
                "key": k_h2p.hex(),
                "direction": ref.DIRECTION_HOST_TO_PHONE,
                "seq": 0,
                "type": ref.TYPE_AUTH_REQUEST,
                "flags": 0,
                "plaintext_payload": auth_req_payload.hex(),
            },
            "expected": {
                "nonce": nonce_h2p_0.hex(),
                "header": header_h2p_0.hex(),
                "ciphertext": ct_h2p_0.hex(),
                "tag": tag_h2p_0.hex(),
                "sealed_frame": sealed_h2p_0.hex(),
            },
        },
        {
            "name": "aes_gcm_frame_phone_to_host_seq0",
            "why": "Sealed AUTH_RESPONSE frame phone->host (dir=1, seq=0) with 6-byte header AAD (§2.1, SEC-06)",
            "input": {
                "key": k_p2h.hex(),
                "direction": ref.DIRECTION_PHONE_TO_HOST,
                "seq": 0,
                "type": ref.TYPE_AUTH_RESPONSE,
                "flags": 0,
                "plaintext_payload": auth_resp_payload.hex(),
            },
            "expected": {
                "nonce": nonce_p2h_0.hex(),
                "header": header_p2h_0.hex(),
                "ciphertext": ct_p2h_0.hex(),
                "tag": tag_p2h_0.hex(),
                "sealed_frame": sealed_p2h_0.hex(),
            },
        },
        {
            "name": "aes_gcm_frame_host_to_phone_seq1",
            "why": "Per-frame sequence increment: host->phone ERROR frame with seq=1 (§2.1)",
            "input": {
                "key": k_h2p.hex(),
                "direction": ref.DIRECTION_HOST_TO_PHONE,
                "seq": 1,
                "type": ref.TYPE_ERROR,
                "flags": 0,
                "plaintext_payload": err_payload.hex(),
            },
            "expected": {
                "nonce": nonce_h2p_1.hex(),
                "header": header_h2p_1.hex(),
                "ciphertext": ct_h2p_1.hex(),
                "tag": tag_h2p_1.hex(),
                "sealed_frame": sealed_h2p_1.hex(),
            },
        },
        {
            "name": "aes_gcm_reject_corrupted_ciphertext",
            "why": "Tampered ciphertext bit causes GCM authentication failure and frame rejection",
            "input": {
                "key": k_h2p.hex(),
                "direction": ref.DIRECTION_HOST_TO_PHONE,
                "seq": 0,
                "sealed_frame": bytes(corrupted_ct_frame).hex(),
            },
            "expected": "REJECT_AUTH_FAILED",
        },
        {
            "name": "aes_gcm_reject_corrupted_tag",
            "why": "Tampered authentication tag causes GCM authentication failure and frame rejection",
            "input": {
                "key": k_h2p.hex(),
                "direction": ref.DIRECTION_HOST_TO_PHONE,
                "seq": 0,
                "sealed_frame": bytes(corrupted_tag_frame).hex(),
            },
            "expected": "REJECT_AUTH_FAILED",
        },
        {
            "name": "aes_gcm_reject_corrupted_header_aad",
            "why": "Tampered header byte (modified seq) causes GCM authentication failure because header is AAD",
            "input": {
                "key": k_h2p.hex(),
                "direction": ref.DIRECTION_HOST_TO_PHONE,
                "seq": 0,
                "sealed_frame": bytes(corrupted_hdr_frame).hex(),
            },
            "expected": "REJECT_AUTH_FAILED",
        },
    ]


def generate_rejection_vectors() -> list[dict]:
    req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    wrong_req_id = bytes.fromhex("ffffffffffffffffffffffffffffffff")

    return [
        {
            "name": "reject_req_id_mismatch",
            "why": "Daemon rejects AUTH_RESPONSE whose req_id does not equal the pending request req_id (§1.2, §2.6)",
            "input": {
                "pending_req_id": req_id.hex(),
                "response_req_id": wrong_req_id.hex(),
            },
            "expected": "REJECT_REQ_ID_MISMATCH",
        },
        {
            "name": "reject_expired_request",
            "why": "Daemon rejects AUTH_RESPONSE received after request expires_at timestamp has passed (§2.5, §2.6)",
            "input": {
                "issued_at": 1726000000,
                "expires_at": 1726000060,
                "evaluated_at": 1726000061,
            },
            "expected": "REJECT_EXPIRED",
        },
        {
            "name": "reject_duplicate_response_consumed_once",
            "why": "Daemon consumes pending request exactly once; subsequent responses for same req_id are rejected (§2.6)",
            "input": {
                "req_id": req_id.hex(),
                "first_response_status": "APPROVED",
                "second_response_status": "APPROVED",
            },
            "expected": "REJECT_DUPLICATE_RESPONSE",
        },
        {
            "name": "reject_invalid_expiry_window_over_60s",
            "why": "Daemon rejects AUTH_REQUEST if expires_at > issued_at + 60s (§2.5)",
            "input": {
                "issued_at": 1726000000,
                "expires_at": 1726000061,
            },
            "expected": "REJECT_INVALID_EXPIRY_BOUND",
        },
    ]


def generate_ipc_vectors() -> list[dict]:
    req_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")

    # Valid request
    valid_req = ref.encode_ipc_request(req_id, "alice", "sudo")

    # Valid responses
    resp_approved = ref.encode_ipc_response(ref.IPC_STATUS_APPROVED, req_id, "Approved via phone")
    resp_denied = ref.encode_ipc_response(ref.IPC_STATUS_DENIED, req_id, "Denied by user")
    resp_unavailable = ref.encode_ipc_response(ref.IPC_STATUS_UNAVAILABLE, req_id, "Device unreachable")
    resp_no_enrollment = ref.encode_ipc_response(ref.IPC_STATUS_NO_ENROLLMENT, req_id, "No enrolled device")
    resp_internal = ref.encode_ipc_response(ref.IPC_STATUS_INTERNAL, req_id, "Internal error")

    return [
        {
            "name": "ipc_request_valid",
            "why": "Exact byte serialization of IPC request (magic, version, op=0x01, req_id, user='alice', service='sudo') (§1.1)",
            "input": {
                "req_id": req_id.hex(),
                "user": "alice",
                "service": "sudo",
            },
            "expected": valid_req.hex(),
        },
        {
            "name": "ipc_response_approved",
            "why": "Exact byte serialization of IPC response status=0x00 APPROVED with display hint (§1.2)",
            "input": {
                "status": 0,
                "req_id": req_id.hex(),
                "msg": "Approved via phone",
            },
            "expected": resp_approved.hex(),
        },
        {
            "name": "ipc_response_denied",
            "why": "Exact byte serialization of IPC response status=0x01 DENIED (§1.2)",
            "input": {
                "status": 1,
                "req_id": req_id.hex(),
                "msg": "Denied by user",
            },
            "expected": resp_denied.hex(),
        },
        {
            "name": "ipc_response_unavailable",
            "why": "Exact byte serialization of IPC response status=0x02 UNAVAILABLE (§1.2)",
            "input": {
                "status": 2,
                "req_id": req_id.hex(),
                "msg": "Device unreachable",
            },
            "expected": resp_unavailable.hex(),
        },
        {
            "name": "ipc_response_no_enrollment",
            "why": "Exact byte serialization of IPC response status=0x03 NO_ENROLLMENT (§1.2)",
            "input": {
                "status": 3,
                "req_id": req_id.hex(),
                "msg": "No enrolled device",
            },
            "expected": resp_no_enrollment.hex(),
        },
        {
            "name": "ipc_response_internal",
            "why": "Exact byte serialization of IPC response status=0x04 INTERNAL (§1.2)",
            "input": {
                "status": 4,
                "req_id": req_id.hex(),
                "msg": "Internal error",
            },
            "expected": resp_internal.hex(),
        },
    ]


def main() -> None:
    vectors_dir = Path(__file__).resolve().parent.parent.parent / "tests" / "vectors"
    vectors_dir.mkdir(parents=True, exist_ok=True)

    suite_generators = {
        "kdf.json": generate_kdf_vectors,
        "cbor.json": generate_cbor_vectors,
        "signing.json": generate_signing_vectors,
        "der.json": generate_der_vectors,
        "frames.json": generate_frame_vectors,
        "rejections.json": generate_rejection_vectors,
        "ipc.json": generate_ipc_vectors,
    }

    total_count = 0
    for filename, gen_fn in suite_generators.items():
        vectors = gen_fn()
        out_path = vectors_dir / filename
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")
        print(f"Generated {len(vectors):2d} vectors -> {out_path.relative_to(vectors_dir.parent.parent)}")
        total_count += len(vectors)

    print(f"\nSuccessfully generated {total_count} total golden vectors across {len(suite_generators)} files.")


if __name__ == "__main__":
    main()

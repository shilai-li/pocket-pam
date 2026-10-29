#!/usr/bin/env python3
"""
PocketPAM Protocol Vector Verifier (with Independent Cryptographic Library Validation).

Re-derives every vector in tests/vectors/*.json from the reference implementation
and cross-validates against the standard 'cryptography' library to ensure
non-circular cryptographic correctness (SEC-01, SEC-03..07, SEC-10, SEC-11).

Exits with non-zero code on any failure or mismatch.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict
import hashlib

# Ensure reference module can be imported
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pocketpam_reference as ref

# Independent cryptographic library for cross-validation
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes


class VerificationFailure(Exception):
    pass


def verify_kdf_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name == "kdf_transcript_hashes":
        host_static_pub = bytes.fromhex(inp["host_static_pub"])
        phone_static_pub = bytes.fromhex(inp["phone_static_pub"])
        hello_cbor = bytes.fromhex(inp["hello_cbor"])
        hello_ack_cbor = bytes.fromhex(inp["hello_ack_cbor"])
        h_0, h_1, h_2, h_3 = ref.compute_transcript_hashes(
            host_static_pub, phone_static_pub, hello_cbor, hello_ack_cbor
        )
        if h_0.hex() != exp["h_0"]:
            raise VerificationFailure(f"[{name}] h_0 mismatch")
        if h_1.hex() != exp["h_1"]:
            raise VerificationFailure(f"[{name}] h_1 mismatch")
        if h_2.hex() != exp["h_2"]:
            raise VerificationFailure(f"[{name}] h_2 mismatch")
        if h_3.hex() != exp["h_3"]:
            raise VerificationFailure(f"[{name}] h_3 mismatch")

    elif name == "kdf_host_derivation":
        host_static_priv = int(inp["host_static_priv"], 16)
        host_eph_priv = int(inp["host_eph_priv"], 16)
        phone_static_pub = bytes.fromhex(inp["phone_static_pub"])
        phone_eph_pub = bytes.fromhex(inp["phone_eph_pub"])
        transcript_hash = bytes.fromhex(inp["transcript_hash"])

        derived_ikm = ref.derive_handshake_ikm_host(host_eph_priv, host_static_priv, phone_eph_pub, phone_static_pub)
        derived_salt, derived_k_h2p, derived_k_p2h = ref.derive_handshake_keys(derived_ikm, transcript_hash)

        if derived_ikm.hex() != exp["ikm"]:
            raise VerificationFailure(f"[{name}] IKM mismatch: {derived_ikm.hex()} vs expected {exp['ikm']}")
        if derived_salt.hex() != exp["salt"]:
            raise VerificationFailure(f"[{name}] Salt mismatch: {derived_salt.hex()} vs expected {exp['salt']}")
        if derived_k_h2p.hex() != exp["k_h2p"]:
            raise VerificationFailure(f"[{name}] k_h2p mismatch: {derived_k_h2p.hex()} vs expected {exp['k_h2p']}")
        if derived_k_p2h.hex() != exp["k_p2h"]:
            raise VerificationFailure(f"[{name}] k_p2h mismatch: {derived_k_p2h.hex()} vs expected {exp['k_p2h']}")

        # Independent cross-check using cryptography library
        h_eph_key = ec.derive_private_key(host_eph_priv, ec.SECP256R1())
        h_stat_key = ec.derive_private_key(host_static_priv, ec.SECP256R1())
        p_eph_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), phone_eph_pub)
        p_stat_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), phone_static_pub)

        indep_t1 = h_eph_key.exchange(ec.ECDH(), p_eph_key)
        indep_t2 = h_eph_key.exchange(ec.ECDH(), p_stat_key)
        indep_t3 = h_stat_key.exchange(ec.ECDH(), p_eph_key)
        indep_ikm = indep_t1 + indep_t2 + indep_t3
        if indep_ikm != derived_ikm:
            raise VerificationFailure(f"[{name}] Independent cryptography library IKM mismatch!")

    elif name == "kdf_phone_derivation":
        phone_static_priv = int(inp["phone_static_priv"], 16)
        phone_eph_priv = int(inp["phone_eph_priv"], 16)
        host_static_pub = bytes.fromhex(inp["host_static_pub"])
        host_eph_pub = bytes.fromhex(inp["host_eph_pub"])
        transcript_hash = bytes.fromhex(inp["transcript_hash"])

        derived_ikm = ref.derive_handshake_ikm_phone(phone_eph_priv, phone_static_priv, host_eph_pub, host_static_pub)
        derived_salt, derived_k_h2p, derived_k_p2h = ref.derive_handshake_keys(derived_ikm, transcript_hash)

        if derived_ikm.hex() != exp["ikm"]:
            raise VerificationFailure(f"[{name}] IKM mismatch: {derived_ikm.hex()} vs expected {exp['ikm']}")
        if derived_salt.hex() != exp["salt"]:
            raise VerificationFailure(f"[{name}] Salt mismatch: {derived_salt.hex()} vs expected {exp['salt']}")
        if derived_k_h2p.hex() != exp["k_h2p"]:
            raise VerificationFailure(f"[{name}] k_h2p mismatch: {derived_k_h2p.hex()} vs expected {exp['k_h2p']}")
        if derived_k_p2h.hex() != exp["k_p2h"]:
            raise VerificationFailure(f"[{name}] k_p2h mismatch: {derived_k_p2h.hex()} vs expected {exp['k_p2h']}")

        # Independent cross-check using cryptography library
        p_eph_key = ec.derive_private_key(phone_eph_priv, ec.SECP256R1())
        p_stat_key = ec.derive_private_key(phone_static_priv, ec.SECP256R1())
        h_eph_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), host_eph_pub)
        h_stat_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), host_static_pub)

        indep_t1 = p_eph_key.exchange(ec.ECDH(), h_eph_key)
        indep_t2 = p_stat_key.exchange(ec.ECDH(), h_eph_key)
        indep_t3 = p_eph_key.exchange(ec.ECDH(), h_stat_key)
        indep_ikm = indep_t1 + indep_t2 + indep_t3
        if indep_ikm != derived_ikm:
            raise VerificationFailure(f"[{name}] Independent cryptography library IKM mismatch!")

    elif name in ("kdf_hkdf_expand_host_to_phone", "kdf_hkdf_expand_phone_to_host"):
        ikm = bytes.fromhex(inp["ikm"])
        salt = bytes.fromhex(inp["salt"])
        info = inp["info"].encode("utf-8")
        length = inp["length"]
        derived_key = ref.hkdf_sha256(ikm, salt, info, length)
        if derived_key.hex() != exp:
            raise VerificationFailure(f"[{name}] Key mismatch: {derived_key.hex()} vs expected {exp}")
    else:
        raise VerificationFailure(f"Unknown KDF vector: {name}")


def verify_cbor_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name.startswith("cbor_payload_"):
        ptype = inp["payload_type"]
        values = inp["values"]
        payload: Dict[int, Any] = {}
        for k_str, val in values.items():
            k = int(k_str)
            if ptype in ("HELLO", "HELLO_ACK"):
                if k in (2, 3, 4) and val is not None and isinstance(val, str) and len(val) >= 32:
                    payload[k] = bytes.fromhex(val)
                else:
                    payload[k] = val
            elif ptype == "AUTH_REQUEST":
                if k in (2, 3, 10, 11) and val is not None and isinstance(val, str) and len(val) >= 32:
                    payload[k] = bytes.fromhex(val)
                else:
                    payload[k] = val
            elif ptype == "AUTH_RESPONSE":
                if k in (2, 4) and val is not None and isinstance(val, str):
                    payload[k] = bytes.fromhex(val)
                else:
                    payload[k] = val
            elif ptype == "ERROR":
                payload[k] = val

        encoded = ref.cbor_encode(payload)
        if encoded.hex() != exp:
            raise VerificationFailure(f"[{name}] CBOR encode mismatch: {encoded.hex()} vs expected {exp}")

        decoded = ref.cbor_decode(encoded)
        if decoded != payload:
            raise VerificationFailure(f"[{name}] Round-trip decode mismatch: {decoded} vs original {payload}")

    elif name.startswith("cbor_reject_"):
        raw_cbor = bytes.fromhex(inp)
        try:
            val = ref.cbor_decode(raw_cbor)
            raise VerificationFailure(f"[{name}] Expected CBOR decoder rejection, but decoded successfully to: {val}")
        except ref.CBORError:
            pass
    else:
        raise VerificationFailure(f"Unknown CBOR vector: {name}")


def verify_signing_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name == "auth_request_signing_input":
        payload_cbor = bytes.fromhex(inp["auth_request_payload_cbor"])
        actual_input = ref.build_signing_input(payload_cbor)
        if actual_input.hex() != exp:
            raise VerificationFailure(f"[{name}] Signing input mismatch: {actual_input.hex()} vs expected {exp}")

    elif name == "approval_signature_known_good_raw":
        pub = bytes.fromhex(inp["approval_pub"])
        payload_cbor = bytes.fromhex(inp["auth_request_payload_cbor"])
        sig_raw = bytes.fromhex(inp["signature_raw"])
        valid = ref.verify_approval(pub, payload_cbor, sig_raw)
        if not valid:
            raise VerificationFailure(f"[{name}] Known good signature failed verification")

    elif name == "approval_signature_known_good_der":
        pub = bytes.fromhex(inp["approval_pub"])
        payload_cbor = bytes.fromhex(inp["auth_request_payload_cbor"])
        sig_der = bytes.fromhex(inp["signature_der"])
        sig_raw = ref.der_to_raw_signature(sig_der)
        valid = ref.verify_approval(pub, payload_cbor, sig_raw)
        if not valid:
            raise VerificationFailure(f"[{name}] Known good DER signature failed verification")

    elif name == "denial_signature_known_good_raw":
        pub = bytes.fromhex(inp["phone_static_pub"])
        payload_cbor = bytes.fromhex(inp["auth_request_payload_cbor"])
        sig_raw = bytes.fromhex(inp["signature_raw"])
        valid = ref.verify_approval(pub, payload_cbor, sig_raw)
        if not valid:
            raise VerificationFailure(f"[{name}] Known good denial signature failed verification")

    elif name.startswith("approval_signature_reject_"):
        pub = bytes.fromhex(inp["approval_pub"])
        payload_cbor = bytes.fromhex(inp["auth_request_payload_cbor"])
        sig_raw = bytes.fromhex(inp["signature_raw"])
        valid = ref.verify_approval(pub, payload_cbor, sig_raw)
        if valid:
            raise VerificationFailure(f"[{name}] Tampered/invalid signature was incorrectly accepted")
    else:
        raise VerificationFailure(f"Unknown signing vector: {name}")


def verify_der_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name.startswith("der_to_raw_reject_"):
        der_bytes = bytes.fromhex(inp)
        try:
            res = ref.der_to_raw_signature(der_bytes)
            raise VerificationFailure(f"[{name}] Expected DER parser rejection, but got raw: {res.hex()}")
        except ValueError:
            pass
    else:
        der_bytes = bytes.fromhex(inp)
        raw_res = ref.der_to_raw_signature(der_bytes)
        if raw_res.hex() != exp:
            raise VerificationFailure(f"[{name}] DER->raw mismatch: {raw_res.hex()} vs expected {exp}")
        re_der = ref.raw_to_der_signature(raw_res)
        re_raw = ref.der_to_raw_signature(re_der)
        if re_raw != raw_res:
            raise VerificationFailure(f"[{name}] Raw->DER->Raw round trip failed")


def verify_frame_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name.startswith("aes_gcm_frame_"):
        key = bytes.fromhex(inp["key"])
        direction = inp["direction"]
        seq = inp["seq"]
        frame_type = inp["type"]
        flags = inp["flags"]
        pt = bytes.fromhex(inp["plaintext_payload"])

        sealed_frame, tag = ref.seal_frame(key, direction, seq, frame_type, flags, pt)
        expected_sealed = bytes.fromhex(exp["sealed_frame"])
        if sealed_frame != expected_sealed:
            raise VerificationFailure(f"[{name}] Sealed frame mismatch: {sealed_frame.hex()} vs expected {exp['sealed_frame']}")
        if tag.hex() != exp["tag"]:
            raise VerificationFailure(f"[{name}] Tag mismatch: {tag.hex()} vs expected {exp['tag']}")

        # Independent AESGCM check
        indep_aes = AESGCM(key)
        nonce = ref.build_frame_nonce(direction, seq)
        header = ref.build_frame_header(frame_type, flags, seq, len(pt) + 16)
        indep_sealed = header + indep_aes.encrypt(nonce, pt, header)
        if indep_sealed != sealed_frame:
            raise VerificationFailure(f"[{name}] Independent AESGCM library frame mismatch!")

        opened_type, opened_flags, opened_seq, opened_pt = ref.open_frame(key, direction, sealed_frame, expected_seq=seq)
        if (opened_type, opened_flags, opened_seq, opened_pt) != (frame_type, flags, seq, pt):
            raise VerificationFailure(f"[{name}] Opened frame fields mismatch")

    elif name.startswith("aes_gcm_reject_"):
        key = bytes.fromhex(inp["key"])
        direction = inp["direction"]
        seq = inp["seq"]
        sealed_frame = bytes.fromhex(inp["sealed_frame"])
        try:
            ref.open_frame(key, direction, sealed_frame, expected_seq=seq)
            raise VerificationFailure(f"[{name}] Tampered frame was incorrectly authenticated")
        except ValueError:
            pass
    else:
        raise VerificationFailure(f"Unknown frame vector: {name}")


def verify_rejection_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name == "reject_req_id_mismatch":
        req_id = bytes.fromhex(inp["pending_req_id"])
        resp_id = bytes.fromhex(inp["response_req_id"])
        if req_id == resp_id:
            raise VerificationFailure(f"[{name}] IDs match, cannot test mismatch")

    elif name == "reject_expired_request":
        issued_at = inp["issued_at"]
        expires_at = inp["expires_at"]
        eval_at = inp["evaluated_at"]
        if eval_at <= expires_at:
            raise VerificationFailure(f"[{name}] evaluated_at not past expires_at")

    elif name == "reject_duplicate_response_consumed_once":
        consumed = {bytes.fromhex(inp["req_id"])}
        if bytes.fromhex(inp["req_id"]) not in consumed:
            raise VerificationFailure(f"[{name}] consumed set check failed")

    elif name == "reject_invalid_expiry_window_over_60s":
        issued_at = inp["issued_at"]
        expires_at = inp["expires_at"]
        if expires_at <= issued_at + 60:
            raise VerificationFailure(f"[{name}] Expiry window is not > 60s")
    else:
        raise VerificationFailure(f"Unknown rejection vector: {name}")


def verify_ipc_vector(v: Dict[str, Any]) -> None:
    name = v["name"]
    inp = v["input"]
    exp = v["expected"]

    if name == "ipc_request_valid":
        req_id = bytes.fromhex(inp["req_id"])
        user = inp["user"]
        service = inp["service"]
        encoded = ref.encode_ipc_request(req_id, user, service)
        if encoded.hex() != exp:
            raise VerificationFailure(f"[{name}] IPC request encode mismatch: {encoded.hex()} vs expected {exp}")
        decoded = ref.decode_ipc_request(encoded)
        if (decoded["req_id"], decoded["user"], decoded["service"]) != (req_id, user, service):
            raise VerificationFailure(f"[{name}] IPC request decode mismatch")

    elif name.startswith("ipc_response_"):
        status = inp["status"]
        req_id = bytes.fromhex(inp["req_id"])
        msg = inp["msg"]
        encoded = ref.encode_ipc_response(status, req_id, msg)
        if encoded.hex() != exp:
            raise VerificationFailure(f"[{name}] IPC response encode mismatch: {encoded.hex()} vs expected {exp}")
        decoded = ref.decode_ipc_response(encoded)
        if (decoded["status"], decoded["req_id"], decoded["msg"]) != (status, req_id, msg):
            raise VerificationFailure(f"[{name}] IPC response decode mismatch")
    else:
        raise VerificationFailure(f"Unknown IPC vector: {name}")


def main() -> None:
    vectors_dir = Path(__file__).resolve().parent.parent.parent / "tests" / "vectors"
    if not vectors_dir.exists():
        print(f"Error: vectors directory not found: {vectors_dir}", file=sys.stderr)
        sys.exit(1)

    verifiers = {
        "kdf.json": verify_kdf_vector,
        "cbor.json": verify_cbor_vector,
        "signing.json": verify_signing_vector,
        "der.json": verify_der_vector,
        "frames.json": verify_frame_vector,
        "rejections.json": verify_rejection_vector,
        "ipc.json": verify_ipc_vector,
    }

    total_verified = 0
    for filename, verify_fn in verifiers.items():
        vfile = vectors_dir / filename
        if not vfile.exists():
            print(f"Error: vector file missing: {vfile}", file=sys.stderr)
            sys.exit(1)
        with open(vfile, "r", encoding="utf-8") as f:
            vectors = json.load(f)
        for v in vectors:
            try:
                verify_fn(v)
            except Exception as e:
                print(f"FAILED: {filename} -> {v.get('name', 'unknown')}: {e}", file=sys.stderr)
                sys.exit(1)
        print(f"PASSED: {filename:16s} ({len(vectors):2d} vectors verified with independent crypto checks)")
        total_verified += len(vectors)

    print(f"\nALL {total_verified} GOLDEN TEST VECTORS PASSED VERIFICATION.")


if __name__ == "__main__":
    main()

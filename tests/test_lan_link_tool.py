#!/usr/bin/env python3
"""Unit tests for the synthetic LAN link test tool (tools/lan_link_test)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools" / "lan_link_test"))
import synthetic_phone_link as tool

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

REQ_ID = "0123456789abcdef0123456789abcdef"


def phone_payload(req_id=REQ_ID, host="dev-laptop", account="alice", service="sudo",
                  label=tool.DOMAIN_LABEL, extra=()):
    """Mirrors SyntheticRequest.signingPayload() in the Android prototype."""
    lines = [label, f"request_id={req_id}", f"host={host}", f"account={account}",
             f"service={service}", "deadline_ms=123456", *extra]
    return "\n".join(lines).encode()


class TestSanitize(unittest.TestCase):
    def test_keeps_allowed_characters(self):
        self.assertEqual(tool.sanitize_field("dev-laptop.local_1"), "dev-laptop.local_1")

    def test_strips_disallowed_and_truncates(self):
        self.assertEqual(tool.sanitize_field("a b\nc=d"), "abcd")
        self.assertEqual(len(tool.sanitize_field("x" * 100)), 64)

    def test_empty_becomes_unknown(self):
        self.assertEqual(tool.sanitize_field("  \n"), "unknown")


class TestBuildRequest(unittest.TestCase):
    def test_request_message_fields(self):
        msg = tool.build_request(REQ_ID, "dev-laptop", "alice", "sudo", 60)
        self.assertEqual(msg, {"t": "request", "id": REQ_ID, "host": "dev-laptop",
                               "account": "alice", "service": "sudo", "deadline_s": 60})

    def test_new_request_id_is_32_lowercase_hex(self):
        rid = tool.new_request_id()
        self.assertRegex(rid, r"^[0-9a-f]{32}$")
        self.assertNotEqual(rid, tool.new_request_id())


class TestCheckPayload(unittest.TestCase):
    def setUp(self):
        self.req = tool.build_request(REQ_ID, "dev-laptop", "alice", "sudo", 60)

    def test_matching_payload_is_accepted(self):
        self.assertIsNone(tool.check_payload(phone_payload(), self.req))

    def test_wrong_label_is_rejected(self):
        self.assertIsNotNone(tool.check_payload(phone_payload(label="OTHER"), self.req))

    def test_mismatched_fields_are_rejected(self):
        self.assertIsNotNone(tool.check_payload(phone_payload(req_id="f" * 32), self.req))
        self.assertIsNotNone(tool.check_payload(phone_payload(host="other"), self.req))
        self.assertIsNotNone(tool.check_payload(phone_payload(account="root"), self.req))
        self.assertIsNotNone(tool.check_payload(phone_payload(service="login"), self.req))

    def test_duplicate_or_unknown_lines_are_rejected(self):
        self.assertIsNotNone(tool.check_payload(phone_payload(extra=["host=dev-laptop"]), self.req))
        self.assertIsNotNone(tool.check_payload(phone_payload(extra=["surprise=1"]), self.req))

    def test_non_utf8_is_rejected(self):
        self.assertIsNotNone(tool.check_payload(b"\xff\xfe", self.req))


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestVerifySignature(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub_der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.payload = phone_payload()
        # Android's SHA256withECDSA produces a DER-encoded signature, as here.
        self.sig = self.key.sign(self.payload, ec.ECDSA(hashes.SHA256()))

    def test_valid_signature(self):
        self.assertIs(tool.verify_signature(self.pub_der, self.payload, self.sig), True)

    def test_tampered_payload_fails(self):
        self.assertIs(tool.verify_signature(self.pub_der, self.payload + b"x", self.sig), False)

    def test_malformed_key_or_signature_fails(self):
        self.assertIs(tool.verify_signature(b"not a key", self.payload, self.sig), False)
        self.assertIs(tool.verify_signature(self.pub_der, self.payload, b"\x30\x00"), False)


if __name__ == "__main__":
    unittest.main()

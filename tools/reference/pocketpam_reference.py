"""
PocketPAM Protocol Reference Implementation (v1)

Reference implementation of the PocketPAM protocol specification (docs/protocol.md).
Provides canonical implementations of:
1. NIST P-256 (secp256r1) curve arithmetic, point compression/decompression,
   ECDH key agreement, and deterministic ECDSA (RFC 6979).
2. RFC 8949 §4.2.1 Canonical CBOR encoder and strict validating decoder.
3. Handshake key derivation (ECDH + HKDF-SHA256, RFC 5869).
4. ASN.1 DER <-> raw 64-byte signature conversion with strict bounds checking.
5. AES-256-GCM authenticated transport encryption (NIST SP 800-38D) and wire framing.
6. IPC request and response serialization and validation.
7. Request lifecycle validation (request ID correlation, expiry, replay protection).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any, Dict, List, Optional, Tuple, Union


# ==============================================================================
# 1. NIST P-256 (secp256r1) Curve Arithmetic & Crypto
# ==============================================================================

# Curve parameters
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_G = (P256_GX, P256_GY)

Point = Optional[Tuple[int, int]]


def point_add(pt1: Point, pt2: Point) -> Point:
    """Add two points on the P-256 curve (None represents the point at infinity)."""
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    x1, y1 = pt1
    x2, y2 = pt2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, P256_P - 2, P256_P) % P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, P256_P - 2, P256_P) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    y3 = (slope * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def point_mul(k: int, pt: Point) -> Point:
    """Scalar multiplication k * pt on the P-256 curve."""
    if pt is None or k % P256_N == 0:
        return None
    k = k % P256_N
    result: Point = None
    curr: Point = pt
    while k > 0:
        if k & 1:
            result = point_add(result, curr)
        curr = point_add(curr, curr)
        k >>= 1
    return result


def decompress_point(pub_bytes: bytes) -> Tuple[int, int]:
    """Decompress a 33-byte SEC1 compressed P-256 public key (0x02 or 0x03 + 32-byte X)."""
    if len(pub_bytes) != 33:
        raise ValueError(f"Invalid compressed public key length: {len(pub_bytes)} bytes (expected 33)")
    prefix = pub_bytes[0]
    if prefix not in (0x02, 0x03):
        raise ValueError(f"Invalid SEC1 compressed prefix: 0x{prefix:02x} (expected 0x02 or 0x03)")
    x = int.from_bytes(pub_bytes[1:], "big")
    if x >= P256_P:
        raise ValueError("Public key X coordinate >= curve modulus")
    # y^2 = x^3 - 3x + b mod p
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    # Since P256_P = 3 mod 4, y = rhs^((p+1)/4) mod p
    y = pow(rhs, (P256_P + 1) // 4, P256_P)
    if pow(y, 2, P256_P) != rhs:
        raise ValueError("Point is not on curve P-256")
    expected_parity = prefix & 1
    if (y & 1) != expected_parity:
        y = P256_P - y
    return (x, y)


def compress_point(pt: Tuple[int, int]) -> bytes:
    """Encode a P-256 point in 33-byte SEC1 compressed format."""
    x, y = pt
    prefix = 0x03 if (y & 1) else 0x02
    return bytes([prefix]) + x.to_bytes(32, "big")


def validate_public_key(pub_bytes: bytes) -> Tuple[int, int]:
    """Strict SEC1 point and curve validation (docs/protocol.md §2.3, SEC-10)."""
    if len(pub_bytes) != 33:
        raise ValueError(f"Invalid compressed public key length: {len(pub_bytes)} bytes (expected 33)")
    if pub_bytes == b"\x00" * 33:
        raise ValueError("Point at infinity is rejected")
    x, y = decompress_point(pub_bytes)
    # Verify order: N * (x, y) == None
    if point_mul(P256_N, (x, y)) is not None:
        raise ValueError("Point does not have curve order N")
    return (x, y)


def ecdh(priv_key: Union[int, bytes], peer_pub: Union[Tuple[int, int], bytes]) -> bytes:
    """
    Compute ECDH shared secret (32-byte big-endian X-coordinate)
    between private key and peer public key.
    """
    if isinstance(priv_key, bytes):
        d = int.from_bytes(priv_key, "big")
    else:
        d = priv_key
    if not (1 <= d < P256_N):
        raise ValueError("Private key out of valid range [1, N-1]")
    if isinstance(peer_pub, bytes):
        pt = decompress_point(peer_pub)
    else:
        pt = peer_pub
    shared_pt = point_mul(d, pt)
    if shared_pt is None:
        raise ValueError("ECDH resulting point is at infinity")
    return shared_pt[0].to_bytes(32, "big")


def rfc6979_k(priv_int: int, h1: bytes) -> int:
    """Generate deterministic nonce k per RFC 6979 for HMAC-SHA256."""
    x = priv_int.to_bytes(32, "big")
    h1 = h1[:32]
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) < 32:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        k_candidate = int.from_bytes(t[:32], "big")
        if 1 <= k_candidate < P256_N:
            return k_candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv_key: Union[int, bytes], msg: bytes, k: Optional[int] = None) -> Tuple[int, int]:
    """
    ECDSA sign msg with P-256 and SHA-256.
    Returns (r, s) with standard low-s normalization (s <= N/2).
    """
    if isinstance(priv_key, bytes):
        d = int.from_bytes(priv_key, "big")
    else:
        d = priv_key
    if not (1 <= d < P256_N):
        raise ValueError("Private key out of valid range [1, N-1]")
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    if k is None:
        k = rfc6979_k(d, hashlib.sha256(msg).digest())
    r_pt = point_mul(k, P256_G)
    if r_pt is None:
        raise ValueError("k * G is infinity")
    r = r_pt[0] % P256_N
    if r == 0:
        raise ValueError("r is 0")
    k_inv = pow(k, P256_N - 2, P256_N)
    s = (k_inv * (z + r * d)) % P256_N
    if s == 0:
        raise ValueError("s is 0")
    # Low-s rule
    if s > P256_N // 2:
        s = P256_N - s
    return (r, s)


def ecdsa_verify(pub_key: Union[Tuple[int, int], bytes], msg: bytes, r: int, s: int) -> bool:
    """Verify an ECDSA signature (r, s) over msg with SHA-256."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    if s > P256_N // 2:
        return False
    if isinstance(pub_key, bytes):
        try:
            pt = decompress_point(pub_key)
        except Exception:
            return False
    else:
        pt = pub_key
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, P256_N - 2, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    p1 = point_mul(u1, P256_G)
    p2 = point_mul(u2, pt)
    r_pt = point_add(p1, p2)
    if r_pt is None:
        return False
    return (r_pt[0] % P256_N) == r


# ==============================================================================
# 2. Canonical CBOR (RFC 8949 §4.2.1)
# ==============================================================================

class CBORError(ValueError):
    """Raised when CBOR is malformed or violates RFC 8949 canonical constraints."""
    pass


def cbor_encode(val: Any) -> bytes:
    """
    Encode val as Canonical CBOR per RFC 8949 §4.2.1.
    - Minimal integer encoding.
    - Definite length strings and collections.
    - Map keys sorted length-first, then lexicographically.
    """
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    elif val is None:
        return b"\xf6"
    elif isinstance(val, int):
        if val >= 0:
            if val < 24:
                return bytes([val])
            elif val < 256:
                return bytes([0x18, val])
            elif val < 65536:
                return bytes([0x19]) + val.to_bytes(2, "big")
            elif val < 4294967296:
                return bytes([0x1a]) + val.to_bytes(4, "big")
            elif val < 18446744073709551616:
                return bytes([0x1b]) + val.to_bytes(8, "big")
            else:
                raise CBORError(f"Integer overflow (> 64-bit uint): {val}")
        else:
            n = -1 - val
            if n < 24:
                return bytes([0x20 | n])
            elif n < 256:
                return bytes([0x38, n])
            elif n < 65536:
                return bytes([0x39]) + n.to_bytes(2, "big")
            elif n < 4294967296:
                return bytes([0x3a]) + n.to_bytes(4, "big")
            elif n < 18446744073709551616:
                return bytes([0x3b]) + n.to_bytes(8, "big")
            else:
                raise CBORError(f"Integer underflow (< 64-bit negative): {val}")
    elif isinstance(val, (bytes, bytearray)):
        length = len(val)
        if length < 24:
            hdr = bytes([0x40 | length])
        elif length < 256:
            hdr = bytes([0x58, length])
        elif length < 65536:
            hdr = bytes([0x59]) + length.to_bytes(2, "big")
        elif length < 4294967296:
            hdr = bytes([0x5a]) + length.to_bytes(4, "big")
        else:
            hdr = bytes([0x5b]) + length.to_bytes(8, "big")
        return hdr + bytes(val)
    elif isinstance(val, str):
        bval = val.encode("utf-8")
        length = len(bval)
        if length < 24:
            hdr = bytes([0x60 | length])
        elif length < 256:
            hdr = bytes([0x78, length])
        elif length < 65536:
            hdr = bytes([0x79]) + length.to_bytes(2, "big")
        elif length < 4294967296:
            hdr = bytes([0x7a]) + length.to_bytes(4, "big")
        else:
            hdr = bytes([0x7b]) + length.to_bytes(8, "big")
        return hdr + bval
    elif isinstance(val, list):
        length = len(val)
        if length < 24:
            hdr = bytes([0x80 | length])
        elif length < 256:
            hdr = bytes([0x98, length])
        elif length < 65536:
            hdr = bytes([0x99]) + length.to_bytes(2, "big")
        elif length < 4294967296:
            hdr = bytes([0x9a]) + length.to_bytes(4, "big")
        else:
            hdr = bytes([0x9b]) + length.to_bytes(8, "big")
        return hdr + b"".join(cbor_encode(item) for item in val)
    elif isinstance(val, dict):
        length = len(val)
        if length < 24:
            hdr = bytes([0xa0 | length])
        elif length < 256:
            hdr = bytes([0xb8, length])
        elif length < 65536:
            hdr = bytes([0xb9]) + length.to_bytes(2, "big")
        elif length < 4294967296:
            hdr = bytes([0xba]) + length.to_bytes(4, "big")
        else:
            hdr = bytes([0xbb]) + length.to_bytes(8, "big")
        # RFC 8949 Section 4.2.1 key sorting: length-first, then byte lexicographical
        encoded_pairs = [(cbor_encode(k), cbor_encode(v)) for k, v in val.items()]
        encoded_pairs.sort(key=lambda item: (len(item[0]), item[0]))
        return hdr + b"".join(k + v for k, v in encoded_pairs)
    else:
        raise CBORError(f"Unsupported type for canonical CBOR: {type(val)}")


def cbor_decode_item(data: bytes, pos: int = 0) -> Tuple[Any, bytes, int]:
    """Decode a single CBOR item from data starting at pos. Returns (value, raw_bytes, next_pos)."""
    if pos >= len(data):
        raise CBORError("Unexpected end of input")
    start_pos = pos
    b = data[pos]
    pos += 1
    major = b >> 5
    ai = b & 0x1F

    if ai < 24:
        val = ai
    elif ai == 24:
        if pos >= len(data):
            raise CBORError("Unexpected end of input reading uint8")
        val = data[pos]
        pos += 1
        if val < 24:
            raise CBORError(f"Non-canonical integer encoding: {val} encoded in 2 bytes")
    elif ai == 25:
        if pos + 2 > len(data):
            raise CBORError("Unexpected end of input reading uint16")
        val = int.from_bytes(data[pos:pos+2], "big")
        pos += 2
        if val < 256:
            raise CBORError(f"Non-canonical integer encoding: {val} encoded in 3 bytes")
    elif ai == 26:
        if pos + 4 > len(data):
            raise CBORError("Unexpected end of input reading uint32")
        val = int.from_bytes(data[pos:pos+4], "big")
        pos += 4
        if val < 65536:
            raise CBORError(f"Non-canonical integer encoding: {val} encoded in 5 bytes")
    elif ai == 27:
        if pos + 8 > len(data):
            raise CBORError("Unexpected end of input reading uint64")
        val = int.from_bytes(data[pos:pos+8], "big")
        pos += 8
        if val < 4294967296:
            raise CBORError(f"Non-canonical integer encoding: {val} encoded in 9 bytes")
    elif ai == 31:
        raise CBORError("Indefinite-length encoding is forbidden in canonical CBOR")
    else:
        raise CBORError(f"Reserved or invalid additional information: {ai}")

    if major == 0:
        return val, data[start_pos:pos], pos
    elif major == 1:
        return -1 - val, data[start_pos:pos], pos
    elif major == 2:
        if pos + val > len(data):
            raise CBORError("Truncated byte string")
        bs = data[pos:pos+val]
        pos += val
        return bs, data[start_pos:pos], pos
    elif major == 3:
        if pos + val > len(data):
            raise CBORError("Truncated text string")
        raw_ts = data[pos:pos+val]
        pos += val
        try:
            ts = raw_ts.decode("utf-8")
        except UnicodeDecodeError as e:
            raise CBORError("Invalid UTF-8 in text string") from e
        return ts, data[start_pos:pos], pos
    elif major == 4:
        items = []
        for _ in range(val):
            item, _, pos = cbor_decode_item(data, pos)
            items.append(item)
        return items, data[start_pos:pos], pos
    elif major == 5:
        m: Dict[Any, Any] = {}
        prev_raw_key: Optional[bytes] = None
        for _ in range(val):
            k, raw_k, pos = cbor_decode_item(data, pos)
            # RFC 8949 Section 4.2.1 key order verification
            if prev_raw_key is not None:
                if len(raw_k) < len(prev_raw_key):
                    raise CBORError("Non-canonical map key order (length shorter than previous key)")
                elif len(raw_k) == len(prev_raw_key):
                    if raw_k == prev_raw_key:
                        raise CBORError(f"Duplicate map key: {k}")
                    elif raw_k < prev_raw_key:
                        raise CBORError("Non-canonical map key order (lexicographically smaller key follows)")
            prev_raw_key = raw_k
            v, _, pos = cbor_decode_item(data, pos)
            m[k] = v
        return m, data[start_pos:pos], pos
    elif major == 7:
        if ai == 20:
            return False, data[start_pos:pos], pos
        elif ai == 21:
            return True, data[start_pos:pos], pos
        elif ai == 22:
            return None, data[start_pos:pos], pos
        else:
            raise CBORError(f"Unsupported major 7 value: {ai}")
    else:
        raise CBORError(f"Unsupported major type: {major}")


def cbor_decode(data: bytes) -> Any:
    """Decode data as Canonical CBOR. Rejects non-canonical encodings and trailing bytes."""
    val, _, pos = cbor_decode_item(data, 0)
    if pos != len(data):
        raise CBORError(f"Trailing bytes after CBOR item: {len(data) - pos} unread bytes")
    return val


# ==============================================================================
# 3. Handshake Key Derivation (KDF & HKDF-SHA256)
# ==============================================================================

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 Extract and Expand."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def derive_handshake_ikm_host(
    host_eph_priv: Union[int, bytes],
    host_static_priv: Union[int, bytes],
    phone_eph_pub: Union[Tuple[int, int], bytes],
    phone_static_pub: Union[Tuple[int, int], bytes],
) -> bytes:
    """
    Derive 96-byte handshake IKM on the host (docs/protocol.md §2.3, SEC-01).
    ikm = ECDH(e_phone, E_host) || ECDH(s_phone, E_host) || ECDH(e_phone, S_host)
    Host computes:
      t1 = ECDH(host_eph_priv, phone_eph_pub)
      t2 = ECDH(host_eph_priv, phone_static_pub)
      t3 = ECDH(host_static_priv, phone_eph_pub)
    """
    t1 = ecdh(host_eph_priv, phone_eph_pub)
    t2 = ecdh(host_eph_priv, phone_static_pub)
    t3 = ecdh(host_static_priv, phone_eph_pub)
    return t1 + t2 + t3


def derive_handshake_ikm_phone(
    phone_eph_priv: Union[int, bytes],
    phone_static_priv: Union[int, bytes],
    host_eph_pub: Union[Tuple[int, int], bytes],
    host_static_pub: Union[Tuple[int, int], bytes],
) -> bytes:
    """
    Derive 96-byte handshake IKM on the phone matching host derivation (SEC-01).
    ikm = ECDH(e_phone, E_host) || ECDH(s_phone, E_host) || ECDH(e_phone, S_host)
    Phone computes:
      t1 = ECDH(phone_eph_priv, host_eph_pub)
      t2 = ECDH(phone_static_priv, host_eph_pub)
      t3 = ECDH(phone_eph_priv, host_static_pub)
    """
    t1 = ecdh(phone_eph_priv, host_eph_pub)
    t2 = ecdh(phone_static_priv, host_eph_pub)
    t3 = ecdh(phone_eph_priv, host_static_pub)
    return t1 + t2 + t3


def compute_transcript_hashes(
    host_static_pub: bytes,
    phone_static_pub: bytes,
    hello_cbor: bytes,
    hello_ack_cbor: bytes,
) -> Tuple[bytes, bytes, bytes, bytes]:
    """Compute running transcript hashes h_0..h_3 per docs/protocol.md §2.3 (SEC-04)."""
    h_0 = hashlib.sha256(b"PocketPAM-v1-Noise3DH-P256-AESGCM-SHA256").digest()
    h_1 = hashlib.sha256(h_0 + host_static_pub + phone_static_pub).digest()
    h_2 = hashlib.sha256(h_1 + hello_cbor).digest()
    h_3 = hashlib.sha256(h_2 + hello_ack_cbor).digest()
    return h_0, h_1, h_2, h_3


def derive_handshake_keys(
    ikm: bytes,
    salt: bytes,
) -> Tuple[bytes, bytes, bytes]:
    """
    Derive k_h2p and k_p2h from IKM and salt (transcript hash h_3).
    Returns (salt, k_h2p, k_p2h).
    """
    if len(salt) != 32:
        raise ValueError(f"Invalid salt length: {len(salt)} (expected 32)")
    k_h2p = hkdf_sha256(ikm, salt, b"pocketpam-v1 host->phone", 32)
    k_p2h = hkdf_sha256(ikm, salt, b"pocketpam-v1 phone->host", 32)
    return salt, k_h2p, k_p2h


# ==============================================================================
# 4. DER <-> Raw Signature Conversion (docs/protocol.md §2.6)
# ==============================================================================

def parse_der_integer(der_int_bytes: bytes) -> bytes:
    """
    Parse a single ASN.1 DER INTEGER component per ITU-T X.690 §8.3 (SEC-03).
    - Rejects negative integers (MSB bit 7 set without 0x00 sign-padding).
    - Rejects non-minimal leading zero encodings.
    - Strips valid 0x00 sign-padding octet (for 33-byte components with MSB set).
    - Rejects magnitudes > 32 bytes.
    - Returns 32-byte big-endian magnitude, left-padded with zeros if < 32 bytes.
    """
    if len(der_int_bytes) == 0:
        raise ValueError("Empty DER INTEGER")

    # In ASN.1 DER, integer is signed two's-complement
    if der_int_bytes[0] & 0x80:
        raise ValueError("Negative integer in DER")

    # Check for redundant leading zeros or valid sign padding
    if len(der_int_bytes) > 1 and der_int_bytes[0] == 0x00:
        if (der_int_bytes[1] & 0x80) == 0:
            raise ValueError("Non-minimal DER integer encoding: redundant leading 0x00")
        der_int_bytes = der_int_bytes[1:]

    if len(der_int_bytes) > 32:
        raise ValueError(f"Integer magnitude exceeds 32 bytes: {len(der_int_bytes)}")

    return der_int_bytes.rjust(32, b"\x00")


def der_to_raw_signature(der: bytes) -> bytes:
    """
    Convert an ASN.1 DER ECDSA signature to 64-byte raw r || s.
    - Strictly parses ASN.1 DER SEQUENCE of two INTEGERs.
    - Enforces strict canonical DER rules (ITU-T X.690 §8.3, SEC-03).
    - Enforces canonical low-s (s <= N/2, SEC-11).
    """
    if len(der) < 6:
        raise ValueError(f"DER signature too short: {len(der)} bytes")
    if der[0] != 0x30:
        raise ValueError(f"Expected DER sequence tag 0x30, got 0x{der[0]:02x}")
    seq_len = der[1]
    if seq_len & 0x80:
        raise ValueError("Long form DER sequence length not supported/expected for ECDSA")
    if 2 + seq_len != len(der):
        raise ValueError(f"DER sequence length mismatch: {seq_len} declared, {len(der)-2} actual")

    pos = 2
    # Read r
    if pos >= len(der) or der[pos] != 0x02:
        raise ValueError("Expected DER INTEGER tag 0x02 for r")
    pos += 1
    r_len = der[pos]
    pos += 1
    if pos + r_len > len(der):
        raise ValueError("Truncated DER r integer")
    r_raw = parse_der_integer(der[pos:pos+r_len])
    pos += r_len

    # Read s
    if pos >= len(der) or der[pos] != 0x02:
        raise ValueError("Expected DER INTEGER tag 0x02 for s")
    pos += 1
    s_len = der[pos]
    pos += 1
    if pos + s_len > len(der):
        raise ValueError("Truncated DER s integer")
    s_raw = parse_der_integer(der[pos:pos+s_len])
    pos += s_len

    if pos != len(der):
        raise ValueError(f"Trailing bytes after DER signature: {len(der) - pos} bytes")

    r_val = int.from_bytes(r_raw, "big")
    s_val = int.from_bytes(s_raw, "big")
    if not (1 <= r_val < P256_N):
        raise ValueError(f"r value {r_val} out of range [1, N-1]")
    if not (1 <= s_val < P256_N):
        raise ValueError(f"s value {s_val} out of range [1, N-1]")

    # Canonical low-s enforcement (SEC-11)
    if s_val > P256_N // 2:
        raise ValueError("Non-canonical high-s signature: s > N/2")

    return r_raw + s_raw


def raw_to_der_signature(raw: bytes) -> bytes:
    """Convert 64-byte raw r || s to canonical ASN.1 DER format with low-s normalization."""
    if len(raw) != 64:
        raise ValueError(f"Invalid raw signature length: {len(raw)} bytes (expected 64)")
    r_val = int.from_bytes(raw[:32], "big")
    s_val = int.from_bytes(raw[32:], "big")

    # Normalize to low-s if needed (SEC-11)
    if s_val > P256_N // 2:
        s_val = P256_N - s_val

    def encode_int(val: int) -> bytes:
        b = val.to_bytes((val.bit_length() + 7) // 8, "big") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    der_r = encode_int(r_val)
    der_s = encode_int(s_val)
    seq = der_r + der_s
    return b"\x30" + bytes([len(seq)]) + seq


# ==============================================================================
# 5. Signing Input & Approval Verification (§2.5, §2.6)
# ==============================================================================

SIGNING_INPUT_PREFIX = b"PocketPAM-approval-v1\x00"


def build_signing_input(auth_request_payload_cbor: bytes) -> bytes:
    """
    Construct signing input per §2.6:
    signing_input = b"PocketPAM-approval-v1\x00" || canonical_cbor(AUTH_REQUEST payload)
    """
    return SIGNING_INPUT_PREFIX + auth_request_payload_cbor


def sign_approval(
    approval_priv: Union[int, bytes],
    auth_request_payload_cbor: bytes,
    k: Optional[int] = None,
) -> bytes:
    """
    Sign signing_input using approval key.
    Returns raw 64-byte r || s signature.
    """
    s_in = build_signing_input(auth_request_payload_cbor)
    r, s = ecdsa_sign(approval_priv, s_in, k=k)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_approval(
    approval_pub: Union[Tuple[int, int], bytes],
    auth_request_payload_cbor: bytes,
    sig_raw: bytes,
) -> bool:
    """Verify approval signature over AUTH_REQUEST payload."""
    if len(sig_raw) != 64:
        return False
    r = int.from_bytes(sig_raw[:32], "big")
    s = int.from_bytes(sig_raw[32:], "big")
    s_in = build_signing_input(auth_request_payload_cbor)
    return ecdsa_verify(approval_pub, s_in, r, s)


# ==============================================================================
# 6. AES-256-GCM & Wire Framing (§2.1, §2.3)
# ==============================================================================

def _gen_sbox() -> List[int]:
    """Generate Rijndael S-box algebraically in GF(2^8)."""
    def rotl(x: int, shift: int) -> int:
        return ((x << shift) | (x >> (8 - shift))) & 0xFF
    exp_t = [0] * 256
    log_t = [0] * 256
    x = 1
    for i in range(256):
        exp_t[i] = x
        log_t[x] = i
        x = (x ^ ((x << 1) ^ (0x11B if (x & 0x80) else 0))) & 0xFF
    sb = [0] * 256
    sb[0] = 0x63
    for i in range(1, 256):
        inv = exp_t[255 - log_t[i]]
        sb[i] = inv ^ rotl(inv, 1) ^ rotl(inv, 2) ^ rotl(inv, 3) ^ rotl(inv, 4) ^ 0x63
    return sb

AES_SBOX = _gen_sbox()
AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _sub_word(w: int) -> int:
    return ((AES_SBOX[(w >> 24) & 0xFF] << 24) |
            (AES_SBOX[(w >> 16) & 0xFF] << 16) |
            (AES_SBOX[(w >> 8) & 0xFF] << 8) |
            AES_SBOX[w & 0xFF])


def _rot_word(w: int) -> int:
    return ((w << 8) & 0xFFFFFFFF) | ((w >> 24) & 0xFF)


def _key_expansion_256(key: bytes) -> List[int]:
    w = [0] * 60
    for i in range(8):
        w[i] = int.from_bytes(key[4*i:4*i+4], "big")
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            temp = _sub_word(_rot_word(temp)) ^ (AES_RCON[i // 8] << 24)
        elif i % 8 == 4:
            temp = _sub_word(temp)
        w[i] = w[i - 8] ^ temp
    return w


def _xtime(a: int) -> int:
    return ((a << 1) ^ (0x1B if (a & 0x80) else 0)) & 0xFF


def _mix_single_column(a: List[int]) -> List[int]:
    t = a[0] ^ a[1] ^ a[2] ^ a[3]
    u = a[0]
    return [
        a[0] ^ t ^ _xtime(a[0] ^ a[1]),
        a[1] ^ t ^ _xtime(a[1] ^ a[2]),
        a[2] ^ t ^ _xtime(a[2] ^ a[3]),
        a[3] ^ t ^ _xtime(a[3] ^ u),
    ]


def _aes_encrypt_block(pt: bytes, w: List[int]) -> bytes:
    s = [list(pt[i*4:(i+1)*4]) for i in range(4)]
    for c in range(4):
        rk = w[c]
        s[c][0] ^= (rk >> 24) & 0xFF
        s[c][1] ^= (rk >> 16) & 0xFF
        s[c][2] ^= (rk >> 8) & 0xFF
        s[c][3] ^= rk & 0xFF
    for r in range(1, 14):
        for c in range(4):
            s[c] = [AES_SBOX[b] for b in s[c]]
        s[0][1], s[1][1], s[2][1], s[3][1] = s[1][1], s[2][1], s[3][1], s[0][1]
        s[0][2], s[1][2], s[2][2], s[3][2] = s[2][2], s[3][2], s[0][2], s[1][2]
        s[0][3], s[1][3], s[2][3], s[3][3] = s[3][3], s[0][3], s[1][3], s[2][3]
        for c in range(4):
            s[c] = _mix_single_column(s[c])
        for c in range(4):
            rk = w[r*4 + c]
            s[c][0] ^= (rk >> 24) & 0xFF
            s[c][1] ^= (rk >> 16) & 0xFF
            s[c][2] ^= (rk >> 8) & 0xFF
            s[c][3] ^= rk & 0xFF
    for c in range(4):
        s[c] = [AES_SBOX[b] for b in s[c]]
    s[0][1], s[1][1], s[2][1], s[3][1] = s[1][1], s[2][1], s[3][1], s[0][1]
    s[0][2], s[1][2], s[2][2], s[3][2] = s[2][2], s[3][2], s[0][2], s[1][2]
    s[0][3], s[1][3], s[2][3], s[3][3] = s[3][3], s[0][3], s[1][3], s[2][3]
    for c in range(4):
        rk = w[14*4 + c]
        s[c][0] ^= (rk >> 24) & 0xFF
        s[c][1] ^= (rk >> 16) & 0xFF
        s[c][2] ^= (rk >> 8) & 0xFF
        s[c][3] ^= rk & 0xFF
    return bytes(s[c][r] for c in range(4) for r in range(4))


def _ghash_multiply(x: int, y: int) -> int:
    r = 0xE1000000000000000000000000000000
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    def pad16(d: bytes) -> bytes:
        rem = len(d) % 16
        return d if rem == 0 else d + b"\x00" * (16 - rem)
    padded = pad16(aad) + pad16(ct) + (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    y = 0
    for i in range(0, len(padded), 16):
        block = int.from_bytes(padded[i:i+16], "big")
        y = _ghash_multiply(y ^ block, h)
    return y.to_bytes(16, "big")


def _inc32(block: bytes) -> bytes:
    return block[:12] + ((int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    """AES-256-GCM encryption. Returns (ciphertext, tag_16)."""
    if len(key) != 32:
        raise ValueError(f"AES-256 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"GCM nonce must be 12 bytes, got {len(nonce)}")
    w = _key_expansion_256(key)
    h = int.from_bytes(_aes_encrypt_block(b"\x00" * 16, w), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    cb = _inc32(j0)
    ct = bytearray()
    for i in range(0, len(plaintext), 16):
        chunk = plaintext[i:i+16]
        stream_block = _aes_encrypt_block(cb, w)
        ct.extend(bytes(a ^ b for a, b in zip(chunk, stream_block[:len(chunk)])))
        cb = _inc32(cb)
    ct_bytes = bytes(ct)
    s = _ghash(h, aad, ct_bytes)
    tag = bytes(a ^ b for a, b in zip(s, _aes_encrypt_block(j0, w)))
    return ct_bytes, tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM decryption and tag authentication. Raises ValueError on tag mismatch."""
    if len(key) != 32:
        raise ValueError(f"AES-256 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"GCM nonce must be 12 bytes, got {len(nonce)}")
    if len(tag) != 16:
        raise ValueError(f"GCM tag must be 16 bytes, got {len(tag)}")
    w = _key_expansion_256(key)
    h = int.from_bytes(_aes_encrypt_block(b"\x00" * 16, w), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s = _ghash(h, aad, ciphertext)
    expected_tag = bytes(a ^ b for a, b in zip(s, _aes_encrypt_block(j0, w)))
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AES-GCM authentication tag mismatch")
    cb = _inc32(j0)
    pt = bytearray()
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i:i+16]
        stream_block = _aes_encrypt_block(cb, w)
        pt.extend(bytes(a ^ b for a, b in zip(chunk, stream_block[:len(chunk)])))
        cb = _inc32(cb)
    return bytes(pt)


# Frame type definitions (§2.2)
TYPE_HELLO = 0x01
TYPE_HELLO_ACK = 0x02
TYPE_AUTH_REQUEST = 0x03
TYPE_AUTH_RESPONSE = 0x04
TYPE_ERROR = 0x05
TYPE_CANCEL = 0x06
TYPE_PING = 0x07
TYPE_PONG = 0x08

DIRECTION_HOST_TO_PHONE = 0
DIRECTION_PHONE_TO_HOST = 1


def build_frame_nonce(direction: int, seq: int) -> bytes:
    """12-byte GCM nonce = direction:u32 || 0x00000000:u32 || seq:u16 || 0x0000:u16 (docs/protocol.md §2.1, SEC-06)."""
    return direction.to_bytes(4, "big") + b"\x00\x00\x00\x00" + (seq & 0xffff).to_bytes(2, "big") + b"\x00\x00"


def build_frame_header(frame_type: int, flags: int, seq: int, payload_len: int) -> bytes:
    """6-byte frame header = type:u8 | flags:u8 | seq:u16 | len:u16 (§2.1)."""
    if payload_len > 4096:
        raise ValueError(f"Frame payload length {payload_len} exceeds maximum 4096")
    return bytes([frame_type, flags]) + (seq & 0xffff).to_bytes(2, "big") + payload_len.to_bytes(2, "big")


def parse_frame_header(header: bytes) -> Tuple[int, int, int, int]:
    """Parse 6-byte frame header. Returns (frame_type, flags, seq, payload_len)."""
    if len(header) < 6:
        raise ValueError(f"Header too short: {len(header)} bytes (expected 6)")
    frame_type = header[0]
    flags = header[1]
    seq = int.from_bytes(header[2:4], "big")
    payload_len = int.from_bytes(header[4:6], "big")
    return frame_type, flags, seq, payload_len


def seal_frame(
    key: bytes,
    direction: int,
    seq: int,
    frame_type: int,
    flags: int,
    plaintext_payload: bytes,
    aad: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """
    Seal a frame using AES-256-GCM (docs/protocol.md §2.1, SEC-06).
    Payload field in frame carries (ciphertext || 16-byte tag).
    Header is authenticated as AAD by default.
    Returns (sealed_frame, tag).
    """
    total_payload_len = len(plaintext_payload) + 16
    header = build_frame_header(frame_type, flags, seq, total_payload_len)
    if aad is None:
        aad = header
    nonce = build_frame_nonce(direction, seq)
    ciphertext, tag = aes_gcm_encrypt(key, nonce, plaintext_payload, aad=aad)
    sealed_frame = header + ciphertext + tag
    return sealed_frame, tag


def open_frame(
    key: bytes,
    direction: int,
    sealed_frame: bytes,
    expected_seq: Optional[int] = None,
    aad: Optional[bytes] = None,
) -> Tuple[int, int, int, bytes]:
    """
    Open and authenticate a sealed frame (docs/protocol.md §2.1, SEC-06).
    Returns (frame_type, flags, seq, plaintext_payload).
    """
    if len(sealed_frame) < 6 + 16:
        raise ValueError(f"Sealed frame too short: {len(sealed_frame)} bytes (min 22)")
    header = sealed_frame[:6]
    frame_type, flags, seq, payload_len = parse_frame_header(header)
    if expected_seq is not None and seq != expected_seq:
        raise ValueError(f"Frame seq mismatch: expected {expected_seq}, got {seq} (SEC-06)")
    if len(sealed_frame) != 6 + payload_len:
        raise ValueError(f"Frame length mismatch: header specifies {payload_len}, frame has {len(sealed_frame) - 6}")
    if payload_len < 16:
        raise ValueError(f"Sealed frame payload length must be >= 16 (tag size), got {payload_len}")
    ciphertext_and_tag = sealed_frame[6:]
    ciphertext = ciphertext_and_tag[:-16]
    tag = ciphertext_and_tag[-16:]
    if aad is None:
        aad = header
    nonce = build_frame_nonce(direction, seq)
    plaintext_payload = aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=aad)
    return frame_type, flags, seq, plaintext_payload


# ==============================================================================
# 7. IPC Serialization & Validation (docs/protocol.md §1)
# ==============================================================================

IPC_MAGIC = b"PPAM"
IPC_VERSION = 0x01
IPC_OP_AUTHENTICATE = 0x01

IPC_STATUS_APPROVED = 0x00
IPC_STATUS_DENIED = 0x01
IPC_STATUS_UNAVAILABLE = 0x02
IPC_STATUS_NO_ENROLLMENT = 0x03
IPC_STATUS_INTERNAL = 0x04


def encode_ipc_request(req_id: bytes, user: str, service: str, flags: int = 0) -> bytes:
    """
    Encode IPC request (shim -> daemon) per §1.1:
    magic(4) | version(1) | op(1) | flags(2) | req_id(16) | user_len(2) | service_len(2) | user | service
    """
    if len(req_id) != 16:
        raise ValueError(f"Invalid req_id length: {len(req_id)} (expected 16)")
    if flags != 0:
        raise ValueError("IPC request reserved flags must be zero")
    user_bytes = user.encode("utf-8")
    service_bytes = service.encode("utf-8")
    if not (1 <= len(user_bytes) <= 256):
        raise ValueError("user must contain 1..256 bytes")
    if not (1 <= len(service_bytes) <= 64):
        raise ValueError("service must contain 1..64 bytes")
    header = (
        IPC_MAGIC +
        bytes([IPC_VERSION, IPC_OP_AUTHENTICATE]) +
        flags.to_bytes(2, "big") +
        req_id +
        len(user_bytes).to_bytes(2, "big") +
        len(service_bytes).to_bytes(2, "big")
    )
    return header + user_bytes + service_bytes


def decode_ipc_request(data: bytes) -> Dict[str, Any]:
    """Decode and validate an IPC request buffer."""
    if len(data) < 28:
        raise ValueError(f"IPC request too short: {len(data)} bytes (min 28)")
    magic = data[0:4]
    if magic != IPC_MAGIC:
        raise ValueError(f"Invalid IPC magic: {magic!r}")
    version = data[4]
    if version != IPC_VERSION:
        raise ValueError(f"Unsupported IPC version: {version}")
    op = data[5]
    if op != IPC_OP_AUTHENTICATE:
        raise ValueError(f"Unsupported IPC op: {op}")
    flags = int.from_bytes(data[6:8], "big")
    if flags != 0:
        raise ValueError("IPC request reserved flags must be zero")
    req_id = data[8:24]
    user_len = int.from_bytes(data[24:26], "big")
    service_len = int.from_bytes(data[26:28], "big")
    if not (1 <= user_len <= 256) or not (1 <= service_len <= 64):
        raise ValueError("Length fields must be within their allowed nonempty ranges")
    expected_len = 28 + user_len + service_len
    if len(data) != expected_len:
        raise ValueError(f"IPC request size mismatch: {len(data)} vs {expected_len}")
    user = data[28:28+user_len].decode("utf-8")
    service = data[28+user_len:].decode("utf-8")
    return {
        "version": version,
        "op": op,
        "flags": flags,
        "req_id": req_id,
        "user": user,
        "service": service,
    }


def encode_ipc_response(status: int, req_id: bytes, msg: str = "", flags: int = 0) -> bytes:
    """
    Encode IPC response (daemon -> shim) per §1.2:
    magic(4) | version(1) | status(1) | flags(2) | req_id(16) | msg_len(2) | msg
    """
    if len(req_id) != 16:
        raise ValueError(f"Invalid req_id length: {len(req_id)} (expected 16)")
    if flags != 0:
        raise ValueError("IPC response reserved flags must be zero")
    if status not in (0, 1, 2, 3, 4):
        raise ValueError(f"Unknown status code: {status}")
    msg_bytes = msg.encode("utf-8")
    if len(msg_bytes) > 256:
        raise ValueError("msg exceeds 256 bytes")
    header = (
        IPC_MAGIC +
        bytes([IPC_VERSION, status]) +
        flags.to_bytes(2, "big") +
        req_id +
        len(msg_bytes).to_bytes(2, "big")
    )
    return header + msg_bytes


def decode_ipc_response(data: bytes) -> Dict[str, Any]:
    """Decode and validate an IPC response buffer."""
    if len(data) < 26:
        raise ValueError(f"IPC response too short: {len(data)} bytes (min 26)")
    magic = data[0:4]
    if magic != IPC_MAGIC:
        raise ValueError(f"Invalid IPC magic: {magic!r}")
    version = data[4]
    if version != IPC_VERSION:
        raise ValueError(f"Unsupported IPC version: {version}")
    status = data[5]
    flags = int.from_bytes(data[6:8], "big")
    if flags != 0:
        raise ValueError("IPC response reserved flags must be zero")
    req_id = data[8:24]
    msg_len = int.from_bytes(data[24:26], "big")
    if msg_len > 256:
        raise ValueError("msg_len exceeds 256 bytes")
    if len(data) != 26 + msg_len:
        raise ValueError(f"IPC response size mismatch: {len(data)} vs {26 + msg_len}")
    msg = data[26:].decode("utf-8")
    return {
        "version": version,
        "status": status,
        "flags": flags,
        "req_id": req_id,
        "msg": msg,
    }


# ==============================================================================
# 8. Request Lifecycle & Validation Rules (§2.5, §2.6)
# ==============================================================================

def validate_auth_request_schema(req: Dict[int, Any]) -> None:
    """Validate schema and field types of an AUTH_REQUEST payload (§2.5, SEC-05)."""
    expected_keys = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
    if set(req.keys()) != expected_keys:
        raise ValueError(f"AUTH_REQUEST keys must be exactly 1..11, got {sorted(req.keys())}")
    if req[1] != 1:
        raise ValueError(f"AUTH_REQUEST version must be 1, got {req[1]}")
    if not isinstance(req[2], bytes) or len(req[2]) != 16:
        raise ValueError("AUTH_REQUEST req_id (key 2) must be 16 bytes")
    if not isinstance(req[3], bytes) or len(req[3]) != 32:
        raise ValueError("AUTH_REQUEST nonce (key 3) must be 32 bytes")
    if not isinstance(req[4], str):
        raise ValueError("AUTH_REQUEST host_name (key 4) must be text")
    if not isinstance(req[5], str):
        raise ValueError("AUTH_REQUEST account (key 5) must be text")
    if not isinstance(req[6], str):
        raise ValueError("AUTH_REQUEST service (key 6) must be text")
    if not isinstance(req[7], int) or req[7] < 0:
        raise ValueError("AUTH_REQUEST issued_at (key 7) must be uint")
    if not isinstance(req[8], int) or req[8] < 0:
        raise ValueError("AUTH_REQUEST expires_at (key 8) must be uint")
    if req[8] > req[7] + 60:
        raise ValueError("AUTH_REQUEST expires_at must be <= issued_at + 60")
    if req[9] is not None and not isinstance(req[9], str):
        raise ValueError("AUTH_REQUEST tty (key 9) must be text or null")
    if not isinstance(req[10], bytes) or len(req[10]) != 32:
        raise ValueError("AUTH_REQUEST host_pub_sha256 (key 10) must be 32 bytes (SEC-05)")
    if not isinstance(req[11], bytes) or len(req[11]) != 32:
        raise ValueError("AUTH_REQUEST channel_binding (key 11) must be 32 bytes (SEC-05)")


def validate_auth_response_schema(resp: Dict[int, Any]) -> None:
    """Validate schema and field types of an AUTH_RESPONSE payload (§2.6, SEC-07)."""
    expected_keys = {1, 2, 3, 4}
    if set(resp.keys()) != expected_keys:
        raise ValueError(f"AUTH_RESPONSE keys must be exactly 1..4, got {sorted(resp.keys())}")
    if resp[1] != 1:
        raise ValueError(f"AUTH_RESPONSE version must be 1, got {resp[1]}")
    if not isinstance(resp[2], bytes) or len(resp[2]) != 16:
        raise ValueError("AUTH_RESPONSE req_id (key 2) must be 16 bytes")
    if resp[3] not in ("approve", "deny"):
        raise ValueError(f"AUTH_RESPONSE decision (key 3) must be 'approve' or 'deny', got {resp[3]!r}")
    if not isinstance(resp[4], bytes) or len(resp[4]) != 64:
        raise ValueError(f"AUTH_RESPONSE sig (key 4) must be 64 bytes for decision {resp[3]!r} (SEC-07)")


def evaluate_response_acceptance(
    pending_request: Dict[int, Any],
    response: Dict[int, Any],
    approval_pub: bytes,
    phone_static_pub: bytes,
    evaluated_at: int,
    consumed_req_ids: set,
) -> Tuple[bool, str]:
    """
    Full request/response validation (§2.6):
    1. Check request ID correlation.
    2. Check expiry against evaluated_at timestamp.
    3. Check duplicate consumption (consume-once rule).
    4. If approved, verify signature using approval_pub.
    5. If denied, verify signed denial using phone_static_pub (SEC-07).
    Returns (accepted, reason).
    """
    req_id = pending_request[2]
    resp_req_id = response[2]
    if req_id != resp_req_id:
        return False, "REJECT_REQ_ID_MISMATCH"
    if evaluated_at > pending_request[8]:
        return False, "REJECT_EXPIRED"
    if req_id in consumed_req_ids:
        return False, "REJECT_DUPLICATE_RESPONSE"

    req_cbor = cbor_encode(pending_request)
    if response[3] == "approve":
        if not verify_approval(approval_pub, req_cbor, response[4]):
            return False, "REJECT_INVALID_SIGNATURE"
    elif response[3] == "deny":
        if not verify_approval(phone_static_pub, req_cbor, response[4]):
            return False, "REJECT_INVALID_SIGNATURE"
    else:
        return False, "REJECT_UNKNOWN_DECISION"

    # Mark consumed
    consumed_req_ids.add(req_id)
    return True, "ACCEPTED"

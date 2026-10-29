"""Reference Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s for docs/protocol_v2.md §5.

Test-vector generation only: a small, direct transcription of the Noise
Protocol Framework (revision 34) for the one pattern PocketPAM uses, with
fixed ephemeral keys so handshakes are reproducible. It is cross-checked
against Rust `snow` by crates/auth_core/tests/noise_v2_snow.rs. Not for
production use: no constant-time guarantees beyond those of `cryptography`.

    <- s
    ...
    -> e, es, s, ss        (message 1)
    <- e, ee, se, psk      (message 2)
"""

import hashlib
import hmac
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL_NAME = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
PROLOGUE = b"PocketPAM-wire-v2"
DHLEN = 32
HASHLEN = 32
TAGLEN = 16
MAX_NONCE = 2**64 - 1

# §5.1 caps on the Noise message (not the plaintext), revision 18.
MSG1_MAX = 256
MSG2_MAX = 128
TRANSPORT_MAX = {1: 2048 + TAGLEN, 2: 16384 + TAGLEN}


class NoiseError(ValueError):
    pass


def blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def hkdf(ck: bytes, ikm: bytes, n: int) -> Tuple[bytes, ...]:
    temp = hmac_blake2s(ck, ikm)
    out1 = hmac_blake2s(temp, b"\x01")
    out2 = hmac_blake2s(temp, out1 + b"\x02")
    if n == 2:
        return out1, out2
    return out1, out2, hmac_blake2s(temp, out2 + b"\x03")


def public_key(private: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def dh(private: bytes, public: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError as exc:  # low-order point: all-zero result
        raise NoiseError("dh") from exc


class CipherState:
    def __init__(self, key: Optional[bytes] = None):
        self.k = key
        self.n = 0

    def _nonce(self) -> bytes:
        if self.n >= MAX_NONCE:
            raise NoiseError("nonce exhausted")
        return b"\x00" * 4 + self.n.to_bytes(8, "little")

    def encrypt(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        out = ChaCha20Poly1305(self.k).encrypt(self._nonce(), plaintext, ad)
        self.n += 1
        return out

    def decrypt(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        try:
            out = ChaCha20Poly1305(self.k).decrypt(self._nonce(), ciphertext, ad)
        except Exception as exc:
            raise NoiseError("decrypt") from exc
        self.n += 1
        return out


class SymmetricState:
    def __init__(self):
        self.h = PROTOCOL_NAME.ljust(HASHLEN, b"\x00") if len(PROTOCOL_NAME) <= HASHLEN else blake2s(PROTOCOL_NAME)
        self.ck = self.h
        self.cs = CipherState()

    def mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = hkdf(self.ck, ikm, 2)
        self.cs = CipherState(temp_k)

    def mix_hash(self, data: bytes) -> None:
        self.h = blake2s(self.h + data)

    def mix_key_and_hash(self, ikm: bytes) -> None:
        self.ck, temp_h, temp_k = hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.cs = CipherState(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self.cs.encrypt(self.h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self.cs.decrypt(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> Tuple[CipherState, CipherState]:
        k1, k2 = hkdf(self.ck, b"", 2)
        return CipherState(k1), CipherState(k2)


class Transport:
    """After the handshake: `send` and `recv` cipher states and the hash."""

    def __init__(self, send: CipherState, recv: CipherState, handshake_hash: bytes):
        self.send = send
        self.recv = recv
        self.handshake_hash = handshake_hash

    def encrypt(self, plaintext: bytes) -> bytes:
        return self.send.encrypt(b"", plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.recv.decrypt(b"", ciphertext)


class Initiator:
    """The phone (§5.2): knows the host static key and, for mode 1, the PSK."""

    def __init__(self, s_priv: bytes, rs: bytes, psk: bytes, e_priv: bytes):
        self.s_priv, self.rs, self.psk, self.e_priv = s_priv, rs, psk, e_priv
        self.ss = SymmetricState()
        self.ss.mix_hash(PROLOGUE)
        self.ss.mix_hash(rs)

    def write_message1(self, payload: bytes, *, low_order_e: Optional[bytes] = None,
                       low_order_s: Optional[bytes] = None) -> bytes:
        """`low_order_e` / `low_order_s` build attack vectors: that point is sent
        as the ephemeral (or static) key, and es (or ss) is the all-zero value
        any X25519 with it yields, so the message is otherwise correctly
        authenticated."""
        e_pub = low_order_e if low_order_e is not None else public_key(self.e_priv)
        self.ss.mix_hash(e_pub)
        self.ss.mix_key(e_pub)  # psk handshake: "e" also calls MixKey
        self.ss.mix_key(bytes(DHLEN) if low_order_e is not None else dh(self.e_priv, self.rs))  # es
        enc_s = self.ss.encrypt_and_hash(low_order_s if low_order_s is not None else public_key(self.s_priv))
        self.ss.mix_key(bytes(DHLEN) if low_order_s is not None else dh(self.s_priv, self.rs))  # ss
        return e_pub + enc_s + self.ss.encrypt_and_hash(payload)

    def read_message2(self, msg: bytes) -> Tuple[bytes, Transport]:
        if len(msg) > MSG2_MAX:
            raise NoiseError("too_long")
        if len(msg) < DHLEN + TAGLEN:
            raise NoiseError("too_short")
        re = msg[:DHLEN]
        self.ss.mix_hash(re)
        self.ss.mix_key(re)
        self.ss.mix_key(dh(self.e_priv, re))  # ee
        self.ss.mix_key(dh(self.s_priv, re))  # se
        self.ss.mix_key_and_hash(self.psk)  # psk
        payload = self.ss.decrypt_and_hash(msg[DHLEN:])
        c1, c2 = self.ss.split()
        return payload, Transport(c1, c2, self.ss.h)


class Responder:
    """The daemon (§5.2): learns the phone key from message 1, then sets the PSK."""

    def __init__(self, s_priv: bytes, e_priv: bytes):
        self.s_priv, self.e_priv = s_priv, e_priv
        self.ss = SymmetricState()
        self.ss.mix_hash(PROLOGUE)
        self.ss.mix_hash(public_key(s_priv))
        self.re = b""
        self.rs = b""

    def read_message1(self, msg: bytes) -> Tuple[bytes, bytes]:
        """Returns (phone static public key, payload)."""
        if len(msg) > MSG1_MAX:
            raise NoiseError("too_long")
        if len(msg) < DHLEN + DHLEN + TAGLEN + TAGLEN:
            raise NoiseError("too_short")
        self.re = msg[:DHLEN]
        self.ss.mix_hash(self.re)
        self.ss.mix_key(self.re)
        self.ss.mix_key(dh(self.s_priv, self.re))  # es
        self.rs = self.ss.decrypt_and_hash(msg[DHLEN:DHLEN + DHLEN + TAGLEN])
        self.ss.mix_key(dh(self.s_priv, self.rs))  # ss
        payload = self.ss.decrypt_and_hash(msg[DHLEN + DHLEN + TAGLEN:])
        return self.rs, payload

    def write_message2(self, psk: bytes, payload: bytes, *,
                       low_order_e: Optional[bytes] = None) -> Tuple[bytes, Transport]:
        """`low_order_e`: as in Initiator.write_message1 (ee and se are zero)."""
        e_pub = low_order_e if low_order_e is not None else public_key(self.e_priv)
        self.ss.mix_hash(e_pub)
        self.ss.mix_key(e_pub)
        zero = bytes(DHLEN)
        self.ss.mix_key(zero if low_order_e is not None else dh(self.e_priv, self.re))  # ee
        self.ss.mix_key(zero if low_order_e is not None else dh(self.e_priv, self.rs))  # se
        self.ss.mix_key_and_hash(psk)
        msg = e_pub + self.ss.encrypt_and_hash(payload)
        if len(msg) > MSG2_MAX:
            raise NoiseError("too_long")
        c1, c2 = self.ss.split()
        return msg, Transport(c2, c1, self.ss.h)


def frame(msg: bytes) -> bytes:
    """§5.1: len:u16 (big-endian) followed by the Noise message."""
    return len(msg).to_bytes(2, "big") + msg

"""Derive the messaging keys with HKDF-SHA256 (RFC 5869)."""

from common.steps import emit
from sha256_hmac.hmac_sha256 import hmac_sha256


_INFO = b"CryptoProject session keys v1"


def derive_keys(secret: bytes) -> tuple[bytes, bytes]:
    """Return a 16-byte AES key and a 32-byte HMAC key."""
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("key derivation requires a nonempty byte string")

    # Extract with the RFC default salt. Expand in two blocks for 48 bytes.
    pseudorandom_key = hmac_sha256(bytes(32), secret)
    first = hmac_sha256(pseudorandom_key, _INFO + b"\x01")
    second = hmac_sha256(pseudorandom_key, first + _INFO + b"\x02")
    key_material = first + second
    emit("HANDSHAKE", "AES and HMAC session keys derived")
    return key_material[:16], key_material[16:48]

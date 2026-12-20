# Session key derivation with HKDF-SHA256 (RFC 5869).

from common.steps import emit
from sha256_hmac.hmac_sha256 import hmac_sha256


# Context string, so these keys cannot be confused with keys derived for another purpose.
_INFO = b"CryptoProject session keys v1"


def derive_keys(secret: bytes) -> tuple[bytes, bytes]:
    """Turn a shared secret into (16-byte AES key, 32-byte HMAC key)."""
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("key derivation requires a nonempty byte string")

    # Extract: compress the secret into a uniform 32-byte key.
    pseudorandom_key = hmac_sha256(bytes(32), secret)
    # Expand: two HMAC blocks give 64 bytes, of which we use 48.
    first = hmac_sha256(pseudorandom_key, _INFO + b"\x01")
    second = hmac_sha256(pseudorandom_key, first + _INFO + b"\x02")
    key_material = first + second
    emit("HANDSHAKE", "AES and HMAC session keys derived", "HKDF-SHA256",
         {"AES key": key_material[:16], "HMAC key": key_material[16:48]})
    return key_material[:16], key_material[16:48]

"""Member 1: turn the DH shared secret into session keys."""


def derive_keys(secret: bytes):
    """Return (aes_key: 16 bytes, hmac_key: 32 bytes)."""
    raise NotImplementedError

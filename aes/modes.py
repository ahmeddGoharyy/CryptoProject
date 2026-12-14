"""Member 2: CBC and CFB modes on top of aes_core."""


def aes_cbc_encrypt(key: bytes, plaintext: bytes):
    """Return (iv, ciphertext)."""
    raise NotImplementedError


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    raise NotImplementedError


def aes_cfb_encrypt(key: bytes, plaintext: bytes):
    """Return (iv, ciphertext)."""
    raise NotImplementedError


def aes_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    raise NotImplementedError

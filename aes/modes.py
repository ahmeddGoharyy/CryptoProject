"""Member 2: CBC and CFB modes on top of aes_core.

The iv argument of the encrypt functions is only for tests with known vectors:
normal callers leave it out and get a fresh random IV.
"""

import secrets

from aes.aes_core import decrypt_block, encrypt_block, expand_key
from aes.padding import pkcs7_pad, pkcs7_unpad
from common.steps import emit


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))  # stops at the shorter one


def _check_iv(iv: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    return iv


def aes_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """Return (iv, ciphertext)."""
    round_keys = expand_key(key)
    iv = _check_iv(iv if iv is not None else secrets.token_bytes(16))
    data = pkcs7_pad(plaintext)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        prev = encrypt_block(_xor(data[i:i + 16], prev), round_keys)
        out += prev
    emit("ENCRYPT", "AES-128-CBC encrypt", f"IV = {iv.hex()[:16]}…, {len(out)} bytes ciphertext")
    return iv, bytes(out)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    round_keys = expand_key(key)
    _check_iv(iv)
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC ciphertext must be a non-empty multiple of 16 bytes")
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        out += _xor(decrypt_block(block, round_keys), prev)
        prev = block
    emit("DECRYPT", "AES-128-CBC decrypt", f"IV = {iv.hex()[:16]}…, {len(ciphertext)} bytes ciphertext")
    return pkcs7_unpad(bytes(out))


def _cfb(key: bytes, iv: bytes, data: bytes, decrypting: bool) -> bytes:
    """CFB-128: keystream = AES-encrypt(previous ciphertext block). Same AES direction both ways."""
    round_keys = expand_key(key)
    out, prev = bytearray(), _check_iv(iv)
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        result = _xor(chunk, encrypt_block(prev, round_keys))  # last chunk may be short: no padding
        out += result
        prev = chunk if decrypting else result  # feedback is always the ciphertext block
    return bytes(out)


def aes_cfb_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """Return (iv, ciphertext). Ciphertext is as long as the plaintext."""
    iv = iv if iv is not None else secrets.token_bytes(16)
    ciphertext = _cfb(key, iv, plaintext, decrypting=False)
    emit("ENCRYPT", "AES-128-CFB encrypt", f"IV = {iv.hex()[:16]}…, {len(ciphertext)} bytes ciphertext")
    return iv, ciphertext


def aes_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    plaintext = _cfb(key, iv, ciphertext, decrypting=True)
    emit("DECRYPT", "AES-128-CFB decrypt", f"IV = {iv.hex()[:16]}…, {len(ciphertext)} bytes ciphertext")
    return plaintext

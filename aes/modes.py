# AES-128 modes of operation: CBC (with PKCS#7 padding) and CFB-128 (no padding).

import secrets

from aes.aes_core import decrypt_block, encrypt_block, expand_key
from aes.padding import pkcs7_pad, pkcs7_unpad
from common.steps import emit


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _check_iv(iv: bytes) -> bytes:
    """An IV must be exactly one block (16 bytes)."""
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    return iv


def aes_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """CBC encrypt: C_i = E(P_i XOR C_{i-1}), with C_0 = IV. Returns (iv, ciphertext)."""
    round_keys = expand_key(key)
    # A new random IV for every message, so equal messages encrypt differently.
    iv = _check_iv(iv if iv is not None else secrets.token_bytes(16))
    data = pkcs7_pad(plaintext)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        prev = encrypt_block(_xor(data[i:i + 16], prev), round_keys)
        out += prev
    emit("ENCRYPT", "AES-128-CBC encrypt", f"{len(out)} bytes ciphertext", {"IV": iv, "Ciphertext": bytes(out)})
    return iv, bytes(out)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """CBC decrypt: P_i = D(C_i) XOR C_{i-1}, then remove the padding."""
    round_keys = expand_key(key)
    _check_iv(iv)
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC ciphertext must be a non-empty multiple of 16 bytes")
    out, prev = bytearray(), iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        out += _xor(decrypt_block(block, round_keys), prev)
        prev = block
    emit("DECRYPT", "AES-128-CBC decrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return pkcs7_unpad(bytes(out))


def _cfb(key: bytes, iv: bytes, data: bytes, decrypting: bool) -> bytes:
    """CFB-128: XOR the data with E(previous ciphertext block). Uses AES encryption in both directions."""
    round_keys = expand_key(key)
    out, prev = bytearray(), _check_iv(iv)
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        result = _xor(chunk, encrypt_block(prev, round_keys))
        out += result
        # The feedback is always the ciphertext block.
        prev = chunk if decrypting else result
    return bytes(out)


def aes_cfb_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """CFB encrypt. Returns (iv, ciphertext); the ciphertext has the same length as the plaintext."""
    iv = iv if iv is not None else secrets.token_bytes(16)
    ciphertext = _cfb(key, iv, plaintext, decrypting=False)
    emit("ENCRYPT", "AES-128-CFB encrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return iv, ciphertext


def aes_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """CFB decrypt."""
    plaintext = _cfb(key, iv, ciphertext, decrypting=True)
    emit("DECRYPT", "AES-128-CFB decrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return plaintext

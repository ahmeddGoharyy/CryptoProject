# AES-128 modes of operation: CBC (with PKCS#7 padding) and CFB-128 (no padding).

import secrets

from aes.aes_core import decrypt_block, encrypt_block, expand_key
from aes.padding import pkcs7_pad, pkcs7_unpad
from common.steps import emit


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings byte by byte. If one is shorter, stop at its end."""
    length = min(len(a), len(b))
    result = bytearray()
    for i in range(length):
        result.append(a[i] ^ b[i])
    return bytes(result)


def check_iv(iv: bytes) -> None:
    """An IV must be exactly one block (16 bytes)."""
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")


# ---------- CBC ----------

def aes_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """CBC encrypt: C_i = E(P_i XOR C_{i-1}), with C_0 = IV. Returns (iv, ciphertext)."""
    round_keys = expand_key(key)

    # A new random IV for every message, so equal messages encrypt differently.
    # (Only tests pass their own iv, to compare with the NIST examples.)
    if iv is None:
        iv = secrets.token_bytes(16)
    check_iv(iv)

    data = pkcs7_pad(plaintext)
    ciphertext = b""
    previous = iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        encrypted = encrypt_block(xor_bytes(block, previous), round_keys)
        ciphertext = ciphertext + encrypted
        previous = encrypted             # the next block is chained to this ciphertext block

    emit("ENCRYPT", "AES-128-CBC encrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return iv, ciphertext


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """CBC decrypt: P_i = D(C_i) XOR C_{i-1}, then remove the padding."""
    round_keys = expand_key(key)
    check_iv(iv)
    if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
        raise ValueError("CBC ciphertext must be a non-empty multiple of 16 bytes")

    padded = b""
    previous = iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        padded = padded + xor_bytes(decrypt_block(block, round_keys), previous)
        previous = block                 # keep this ciphertext block for the next one

    emit("DECRYPT", "AES-128-CBC decrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return pkcs7_unpad(padded)


# ---------- CFB ----------
# CFB-128: the data is XORed with E(previous ciphertext block), so no padding is needed
# and both directions use AES encryption, never decrypt_block.

def aes_cfb_encrypt(key: bytes, plaintext: bytes, iv: bytes = None):
    """CFB encrypt. Returns (iv, ciphertext); the ciphertext has the same length as the plaintext."""
    round_keys = expand_key(key)
    if iv is None:
        iv = secrets.token_bytes(16)
    check_iv(iv)

    ciphertext = b""
    previous = iv
    for i in range(0, len(plaintext), 16):
        chunk = plaintext[i:i + 16]                     # the last chunk may be shorter than 16
        keystream = encrypt_block(previous, round_keys)
        cipher_chunk = xor_bytes(chunk, keystream)
        ciphertext = ciphertext + cipher_chunk
        previous = cipher_chunk                         # the feedback is the ciphertext block

    emit("ENCRYPT", "AES-128-CFB encrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return iv, ciphertext


def aes_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """CFB decrypt."""
    round_keys = expand_key(key)
    check_iv(iv)

    plaintext = b""
    previous = iv
    for i in range(0, len(ciphertext), 16):
        chunk = ciphertext[i:i + 16]
        keystream = encrypt_block(previous, round_keys)  # encrypt, not decrypt: the same keystream as the sender
        plaintext = plaintext + xor_bytes(chunk, keystream)
        previous = chunk                                 # the feedback is the ciphertext block

    emit("DECRYPT", "AES-128-CFB decrypt", f"{len(ciphertext)} bytes ciphertext", {"IV": iv, "Ciphertext": ciphertext})
    return plaintext

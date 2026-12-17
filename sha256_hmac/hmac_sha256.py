"""Member 3: HMAC-SHA256 (from scratch, built on sha256).

RFC 2104: HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m)), where K' is the
key hashed (if longer than the block size) and zero-padded to 64 bytes.
"""

from sha256_hmac.sha256 import BLOCK_SIZE, sha256

IPAD = 0x36
OPAD = 0x5C


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag of data under key."""
    key = bytes(key)
    if len(key) > BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")
    inner = sha256(bytes(k ^ IPAD for k in key) + bytes(data))
    return sha256(bytes(k ^ OPAD for k in key) + inner)


def hmac_equal(a: bytes, b: bytes) -> bool:
    """Compare two tags in constant time (no early exit on the first mismatch).

    Use this instead of ``==`` when checking a received HMAC, so the response
    time does not reveal how many leading bytes of a forged tag were right.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

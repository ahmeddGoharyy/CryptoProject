# Small helpers to move bytes and big integers through JSON.

import base64
import binascii


def b64e(data: bytes) -> str:
    """Bytes to a base64 string (binary fields travel as base64 in JSON)."""
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text: str) -> bytes:
    """Base64 string to bytes. Strict: anything that is not valid base64 raises ValueError."""
    if not isinstance(text, str):
        raise ValueError("base64 field must be a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError("invalid base64") from None


def int_to_bytes(n: int) -> bytes:
    """Non-negative int to big-endian bytes, using as few bytes as possible."""
    if type(n) is not int or n < 0:
        raise ValueError("int_to_bytes needs a non-negative int")
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def bytes_to_int(data: bytes) -> int:
    """Big-endian bytes to int."""
    if not data:
        raise ValueError("bytes_to_int needs at least one byte")
    return int.from_bytes(data, "big")

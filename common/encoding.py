"""Shared helpers for turning values into JSON-safe forms (base64, int <-> bytes)."""

import base64
import binascii


def b64e(data: bytes) -> str:
    """Standard base64 (with padding) as an ASCII string, for binary fields in JSON."""
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text: str) -> bytes:
    """Strict inverse of b64e. Raises ValueError on anything that is not valid base64."""
    if not isinstance(text, str):
        raise ValueError("base64 field must be a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError("invalid base64") from None


def int_to_bytes(n: int) -> bytes:
    """Minimal big-endian encoding of a non-negative int (0 -> b"\\x00")."""
    if type(n) is not int or n < 0:
        raise ValueError("int_to_bytes needs a non-negative int")
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def bytes_to_int(data: bytes) -> int:
    """Big-endian bytes -> int. Empty input is rejected so a missing value is never read as 0."""
    if not data:
        raise ValueError("bytes_to_int needs at least one byte")
    return int.from_bytes(data, "big")

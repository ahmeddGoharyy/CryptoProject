"""Shared helpers for turning values into JSON-safe forms (base64, int <-> bytes)."""


def b64e(data: bytes) -> str:
    raise NotImplementedError


def b64d(text: str) -> bytes:
    raise NotImplementedError


def int_to_bytes(n: int) -> bytes:
    raise NotImplementedError


def bytes_to_int(data: bytes) -> int:
    raise NotImplementedError

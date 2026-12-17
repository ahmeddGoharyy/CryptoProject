"""Member 2: PKCS#7 padding (used by CBC)."""


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Always adds 1..block_size bytes, each equal to the number of bytes added."""
    n = block_size - len(data) % block_size
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("invalid padding")
    n = data[-1]
    if not 1 <= n <= block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return data[:-n]

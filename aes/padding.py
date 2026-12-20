# PKCS#7 padding: add n bytes of value n so the length becomes a multiple of the block size.

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Always adds 1 to 16 bytes (a full block if the data already fits)."""
    n = block_size - len(data) % block_size
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Check that every padding byte is correct, then remove the padding."""
    if not data or len(data) % block_size:
        raise ValueError("invalid padding")
    n = data[-1]
    if not 1 <= n <= block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return data[:-n]

# PKCS#7 padding: add n bytes of value n so the length becomes a multiple of the block size.

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Always adds 1 to 16 bytes (a full block if the data already fits)."""
    pad_len = block_size - (len(data) % block_size)
    padding = bytes([pad_len] * pad_len)     # pad_len bytes, each with the value pad_len
    return data + padding


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Check that every padding byte is correct, then remove the padding."""
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError("invalid padding")

    pad_len = data[-1]                       # the last byte says how many padding bytes there are
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("invalid padding")

    for i in range(1, pad_len + 1):          # every one of the last pad_len bytes must equal pad_len
        if data[-i] != pad_len:
            raise ValueError("invalid padding")

    return data[:-pad_len]

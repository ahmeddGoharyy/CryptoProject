"""Member 2: PKCS#7 padding (used by CBC)."""


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    raise NotImplementedError


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    raise NotImplementedError

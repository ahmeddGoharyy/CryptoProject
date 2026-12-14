"""Member 2: AES-128 block cipher core (from scratch): S-box, key expansion, rounds."""


def expand_key(key: bytes) -> list:
    raise NotImplementedError


def encrypt_block(block: bytes, round_keys) -> bytes:
    raise NotImplementedError


def decrypt_block(block: bytes, round_keys) -> bytes:
    raise NotImplementedError

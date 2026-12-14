"""Member 1: RSA key generation, encryption and signatures (from scratch)."""


def rsa_generate_keypair(bits: int = 2048):
    """Return (pub, priv) with pub=(n, e) and priv=(n, d)."""
    raise NotImplementedError


def rsa_encrypt(pub, m: bytes) -> bytes:
    raise NotImplementedError


def rsa_decrypt(priv, c: bytes) -> bytes:
    raise NotImplementedError


def rsa_sign(priv, data: bytes) -> bytes:
    """Sign sha256(data)."""
    raise NotImplementedError


def rsa_verify(pub, data: bytes, sig: bytes) -> bool:
    raise NotImplementedError

"""Member 1: Diffie-Hellman over a fixed safe-prime group (from scratch)."""

DH_P = None  # RFC 3526 2048-bit MODP group prime
DH_G = 2


def dh_generate_keypair():
    """Return (priv: int, pub: int)."""
    raise NotImplementedError


def dh_shared_secret(my_priv: int, peer_pub: int) -> bytes:
    raise NotImplementedError

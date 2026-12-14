"""Member 1: number theory helpers for RSA and DH (from scratch)."""


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test."""
    raise NotImplementedError


def generate_prime(bits: int) -> int:
    raise NotImplementedError


def mod_inverse(a: int, m: int) -> int:
    """Extended Euclidean algorithm."""
    raise NotImplementedError

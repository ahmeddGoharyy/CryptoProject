"""Ephemeral Diffie–Hellman using the RFC 3526 group 14 safe prime."""

from secrets import randbelow

from common.steps import emit

from .primes import mod_exp


DH_P = int(
    """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
    """.replace(" ", "").replace("\n", ""),
    16,
)
DH_G = 2
_DH_Q = (DH_P - 1) // 2
_SECRET_BYTES = (DH_P.bit_length() + 7) // 8


def dh_generate_keypair() -> tuple[int, int]:
    """Return a fresh (private exponent, public value) for one handshake."""
    private = randbelow(_DH_Q - 2) + 2
    public = mod_exp(DH_G, private, DH_P)
    emit("KEYGEN", "Ephemeral Diffie–Hellman key pair generated", "2048-bit MODP group")
    return private, public


def dh_shared_secret(my_priv: int, peer_pub: int) -> bytes:
    """Compute the fixed-length shared secret after checking the peer value."""
    if type(my_priv) is not int or not 2 <= my_priv < _DH_Q:
        raise ValueError("invalid DH private exponent")
    if type(peer_pub) is not int or not 2 <= peer_pub <= DH_P - 2:
        raise ValueError("invalid DH public value")
    if mod_exp(peer_pub, _DH_Q, DH_P) != 1:
        raise ValueError("DH public value is outside the prime-order subgroup")

    secret = mod_exp(peer_pub, my_priv, DH_P).to_bytes(_SECRET_BYTES, "big")
    emit("HANDSHAKE", "Diffie–Hellman shared secret computed")
    return secret

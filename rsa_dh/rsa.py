"""RSA key transport and signatures for the messaging project (RFC 8017)."""

from math import gcd
from secrets import compare_digest, token_bytes

from common.steps import emit
from sha256_hmac.sha256 import sha256

from .primes import generate_prime, mod_exp, mod_inverse


_HASH_BYTES = 32
_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_generate_keypair(bits: int = 2048):
    """Return ((n, e), (p, q, d)). The default modulus length is 2048 bits."""
    if type(bits) is not int or bits < 1024:
        raise ValueError("RSA key size must be an integer of at least 1024 bits")

    e = 65537
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits - bits // 2)
        n = p * q
        if p == q or n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = mod_inverse(e, phi)
            emit("KEYGEN", "RSA key pair generated", f"{bits}-bit modulus")
            return (n, e), (p, q, d)


def _private_components(priv) -> tuple[int, int]:
    """Compute the modulus from the factors, or load a legacy (n, d) key."""
    if len(priv) == 2:
        n, d = priv
        return n, d
    p, q, d = priv
    if any(type(factor) is not int or factor < 3 or factor % 2 == 0 for factor in (p, q)) or p == q:
        raise ValueError("invalid RSA private key factors")
    return p * q, d


def _key_size(n: int, exponent: int) -> int:
    if type(n) is not int or n < 3 or n % 2 == 0:
        raise ValueError("invalid RSA modulus")
    if type(exponent) is not int or not 1 < exponent < n or exponent % 2 == 0:
        raise ValueError("invalid RSA exponent")
    return (n.bit_length() + 7) // 8


def _mgf1(seed: bytes, length: int) -> bytes:
    """Expand a seed to a mask with MGF1 using the team's SHA-256."""
    blocks = (length + _HASH_BYTES - 1) // _HASH_BYTES
    return b"".join(sha256(seed + counter.to_bytes(4, "big")) for counter in range(blocks))[:length]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def rsa_encrypt(pub, m: bytes) -> bytes:
    """Wrap a short secret with RSAES-OAEP and SHA-256, using an empty label."""
    n, e = pub
    size = _key_size(n, e)
    if not isinstance(m, bytes):
        raise TypeError("RSA plaintext must be bytes")
    padding_length = size - len(m) - 2 * _HASH_BYTES - 2
    if padding_length < 0:
        raise ValueError("plaintext too long for RSA-OAEP")

    data_block = sha256(b"") + bytes(padding_length) + b"\x01" + m
    seed = token_bytes(_HASH_BYTES)
    masked_data = _xor(data_block, _mgf1(seed, len(data_block)))
    masked_seed = _xor(seed, _mgf1(masked_data, _HASH_BYTES))
    encoded = b"\x00" + masked_seed + masked_data

    ciphertext = mod_exp(int.from_bytes(encoded, "big"), e, n).to_bytes(size, "big")
    emit("HANDSHAKE", "Session secret wrapped with RSA-OAEP")
    return ciphertext


def rsa_decrypt(priv, c: bytes) -> bytes:
    """Unwrap an RSAES-OAEP ciphertext and reject malformed encodings."""
    n, d = _private_components(priv)
    size = _key_size(n, d)
    error = "invalid RSA-OAEP ciphertext"
    if not isinstance(c, bytes) or len(c) != size or size < 2 * _HASH_BYTES + 2:
        raise ValueError(error)

    ciphertext = int.from_bytes(c, "big")
    if ciphertext >= n:
        raise ValueError(error)

    encoded = mod_exp(ciphertext, d, n).to_bytes(size, "big")
    masked_seed = encoded[1:1 + _HASH_BYTES]
    masked_data = encoded[1 + _HASH_BYTES:]
    seed = _xor(masked_seed, _mgf1(masked_data, _HASH_BYTES))
    data_block = _xor(masked_data, _mgf1(seed, len(masked_data)))
    label_matches = compare_digest(data_block[:_HASH_BYTES], sha256(b""))
    padding_and_message = data_block[_HASH_BYTES:].lstrip(b"\x00")
    if encoded[0] != 0 or not label_matches or not padding_and_message.startswith(b"\x01"):
        raise ValueError(error)

    emit("HANDSHAKE", "Session secret unwrapped with RSA-OAEP")
    return padding_and_message[1:]


def _signature_encoding(data: bytes, size: int) -> bytes:
    digest_info = _DIGEST_INFO_SHA256 + sha256(data)
    padding_length = size - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("RSA modulus is too short for a SHA-256 signature")
    return b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info


def rsa_sign(priv, data: bytes) -> bytes:
    """Create an RSASSA-PKCS1-v1_5 signature over the original bytes."""
    n, d = _private_components(priv)
    size = _key_size(n, d)
    encoded = _signature_encoding(data, size)
    return mod_exp(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big")


def rsa_verify(pub, data: bytes, sig: bytes) -> bool:
    """Check the entire signature encoding and return False for malformed input."""
    if not isinstance(data, bytes) or not isinstance(sig, bytes):
        return False

    try:
        n, e = pub
        size = _key_size(n, e)
        if len(sig) != size:
            return False
        signature = int.from_bytes(sig, "big")
        if signature >= n:
            return False
        expected = _signature_encoding(data, size)
    except (TypeError, ValueError):
        return False

    recovered = mod_exp(signature, e, n).to_bytes(size, "big")
    return compare_digest(recovered, expected)

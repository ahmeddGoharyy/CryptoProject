# RSA from scratch: key generation, OAEP encryption (key transport) and PKCS#1 v1.5 signatures, following RFC 8017.

from math import gcd
from secrets import compare_digest, token_bytes

from common.steps import emit
from sha256_hmac.sha256 import sha256

from .primes import generate_prime, mod_exp, mod_inverse


_HASH_BYTES = 32
# ASN.1 prefix that says "the following 32 bytes are a SHA-256 hash" inside a signature.
_DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_generate_keypair(bits: int = 2048):
    """Return ((n, e), (p, q, d)) for a modulus of `bits` bits."""
    if type(bits) is not int or bits < 1024:
        raise ValueError("RSA key size must be an integer of at least 1024 bits")

    # Standard public exponent: prime, and only two 1-bits so verification is fast.
    e = 65537
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits - bits // 2)
        n = p * q
        # Retry if the primes are equal or the product came out one bit short.
        if p == q or n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            # d * e = 1 mod phi(n), so (m^e)^d = m mod n.
            d = mod_inverse(e, phi)
            emit("KEYGEN", "RSA key pair generated", f"{bits}-bit modulus")
            return (n, e), (p, q, d)


def _private_components(priv) -> tuple[int, int]:
    """Return (n, d) from a private key stored as (p, q, d)."""
    if len(priv) == 2:
        n, d = priv
        return n, d
    p, q, d = priv
    if any(type(factor) is not int or factor < 3 or factor % 2 == 0 for factor in (p, q)) or p == q:
        raise ValueError("invalid RSA private key factors")
    return p * q, d


def _key_size(n: int, exponent: int) -> int:
    """Check the key numbers and return the modulus length in bytes."""
    if type(n) is not int or n < 3 or n % 2 == 0:
        raise ValueError("invalid RSA modulus")
    if type(exponent) is not int or not 1 < exponent < n or exponent % 2 == 0:
        raise ValueError("invalid RSA exponent")
    return (n.bit_length() + 7) // 8


def _mgf1(seed: bytes, length: int) -> bytes:
    """Mask generation function: stretch a seed to `length` bytes using SHA-256 with a counter."""
    blocks = (length + _HASH_BYTES - 1) // _HASH_BYTES
    return b"".join(sha256(seed + counter.to_bytes(4, "big")) for counter in range(blocks))[:length]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def rsa_encrypt(pub, m: bytes) -> bytes:
    """Encrypt a short secret with RSA-OAEP (SHA-256, empty label)."""
    n, e = pub
    size = _key_size(n, e)
    if not isinstance(m, bytes):
        raise TypeError("RSA plaintext must be bytes")
    padding_length = size - len(m) - 2 * _HASH_BYTES - 2
    if padding_length < 0:
        raise ValueError("plaintext too long for RSA-OAEP")

    # Layout: label hash | zero padding | 0x01 | message.
    data_block = sha256(b"") + bytes(padding_length) + b"\x01" + m
    # The random seed makes encryption non-deterministic: the same secret never gives the same ciphertext.
    seed = token_bytes(_HASH_BYTES)
    masked_data = _xor(data_block, _mgf1(seed, len(data_block)))
    masked_seed = _xor(seed, _mgf1(masked_data, _HASH_BYTES))
    # Leading zero keeps the encoded number smaller than n.
    encoded = b"\x00" + masked_seed + masked_data

    ciphertext = mod_exp(int.from_bytes(encoded, "big"), e, n).to_bytes(size, "big")
    emit("HANDSHAKE", "Session secret wrapped with RSA-OAEP", "", {"Secret": m, "Ciphertext": ciphertext})
    return ciphertext


def rsa_decrypt(priv, c: bytes) -> bytes:
    """Decrypt an RSA-OAEP ciphertext and reject anything that is not correctly encoded."""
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
    # Undo the two masks in the reverse order of encryption.
    seed = _xor(masked_seed, _mgf1(masked_data, _HASH_BYTES))
    data_block = _xor(masked_data, _mgf1(seed, len(masked_data)))
    label_matches = compare_digest(data_block[:_HASH_BYTES], sha256(b""))
    padding_and_message = data_block[_HASH_BYTES:].lstrip(b"\x00")
    # Check all conditions together and give one generic error, so failures look the same.
    if encoded[0] != 0 or not label_matches or not padding_and_message.startswith(b"\x01"):
        raise ValueError(error)

    emit("HANDSHAKE", "Session secret unwrapped with RSA-OAEP", "", {"Ciphertext": c, "Secret": padding_and_message[1:]})
    return padding_and_message[1:]


def _signature_encoding(data: bytes, size: int) -> bytes:
    """Build the PKCS#1 v1.5 block: 00 01 FF..FF 00 DigestInfo(SHA-256(data))."""
    digest_info = _DIGEST_INFO_SHA256 + sha256(data)
    padding_length = size - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("RSA modulus is too short for a SHA-256 signature")
    return b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info


def rsa_sign(priv, data: bytes) -> bytes:
    """Sign data: encode its SHA-256 hash and raise it to the private exponent d."""
    n, d = _private_components(priv)
    size = _key_size(n, d)
    encoded = _signature_encoding(data, size)
    return mod_exp(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big")


def rsa_verify(pub, data: bytes, sig: bytes) -> bool:
    """Return True if sig is a valid signature of data. Never raises for bad input."""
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

    # sig^e mod n must give back exactly the block we would have signed.
    recovered = mod_exp(signature, e, n).to_bytes(size, "big")
    return compare_digest(recovered, expected)

"""Member 4: test fixtures.

Members 1 and 3 have not pushed rsa_dh / sha256 yet, so these tests use a small fake RSA built on
Python's pow() and hashlib. The fake lives ONLY in this test folder and is patched over the names
the CA code imports. When the real functions land, swap them in by deleting `fake_crypto`.
"""

import hashlib
import random

import pytest
from asn1crypto import csr as asn1_csr
from asn1crypto import keys as asn1_keys
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509

_rng = random.Random(12345)
_key_cache = []


def _is_probable_prime(n):
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = _rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c):
            return c


def fake_generate_keypair(bits=2048):
    """512-bit toy key, enough room for a SHA-256 digest. Keys are cached to keep tests fast."""
    if len(_key_cache) < 8:
        e = 65537
        while True:
            p, q = _prime(256), _prime(256)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e != 0:
                break
        n = p * q
        d = pow(e, -1, phi)
        _key_cache.append(((n, e), (p, q, d)))
        return _key_cache[-1]
    return _key_cache[_rng.randrange(len(_key_cache))]


def _digest_int(data):
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def fake_sign(priv, data):
    if len(priv) == 2:
        n, d = priv
    else:
        p, q, d = priv
        n = p * q
    return pow(_digest_int(data), d, n).to_bytes((n.bit_length() + 7) // 8, "big")


def fake_verify(pub, data, sig):
    n, e = pub
    return pow(int.from_bytes(sig, "big"), e, n) == _digest_int(data)


def make_csr(identity, pub, priv):
    """Build a CSR the way Member 5's build_csr must (Architecture.md 4.1). Test-only helper.

    Written directly on asn1crypto so the tests do not depend on Member 5's unfinished code.
    """
    info = asn1_csr.CertificationRequestInfo(
        {
            "version": "v1",
            "subject": asn1_x509.Name.build({"common_name": identity}),
            "subject_pk_info": asn1_keys.PublicKeyInfo(
                {
                    "algorithm": {"algorithm": "rsa", "parameters": None},
                    "public_key": asn1_keys.RSAPublicKey({"modulus": pub[0], "public_exponent": pub[1]}),
                }
            ),
            "attributes": [],
        }
    )
    request = asn1_csr.CertificationRequest(
        {
            "certification_request_info": info,
            "signature_algorithm": {"algorithm": "sha256_rsa", "parameters": None},
            "signature": fake_sign(priv, info.dump()),
        }
    )
    return asn1_pem.armor("CERTIFICATE REQUEST", request.dump())


@pytest.fixture(autouse=True)
def fake_crypto(monkeypatch):
    """Patch our RSA names wherever the CA code or the codec imported them."""
    for name, fn in (
        ("rsa_generate_keypair", fake_generate_keypair),
        ("rsa_sign", fake_sign),
        ("rsa_verify", fake_verify),
    ):
        try:
            monkeypatch.setattr(f"ca.core.{name}", fn)
        except AttributeError:
            pass  # ca.core does not import this name yet

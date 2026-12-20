"""Member 4: test fixtures.

The CA tests run on the team's real crypto: rsa_dh.rsa (Member 1) and sha256_hmac (Member 3).
Only key *generation* is shortened for speed: `cached_keypair` hands out a small pool of real
1024-bit keys made once by rsa_generate_keypair, and the autouse fixture gives the CA one of them
instead of generating a fresh 2048-bit key in every test.
"""

import random

import pytest
from asn1crypto import csr as asn1_csr
from asn1crypto import keys as asn1_keys
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509

from rsa_dh.rsa import rsa_generate_keypair, rsa_sign, rsa_verify  # noqa: F401 (re-exported to tests)

TEST_KEY_BITS = 1024
_POOL_SIZE = 6
_rng = random.Random(12345)
_key_pool = []


def cached_keypair(bits=TEST_KEY_BITS):
    """A real RSA key pair from a small cached pool (keys are reused across tests)."""
    if len(_key_pool) < _POOL_SIZE:
        _key_pool.append(rsa_generate_keypair(TEST_KEY_BITS))
        return _key_pool[-1]
    return _key_pool[_rng.randrange(len(_key_pool))]


def make_csr(identity, pub, priv):
    """Build a CSR directly with asn1crypto and our rsa_sign: an independent check of the
    format that common.x509_codec.build_csr must produce (Architecture.md 4.1)."""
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
            "signature": rsa_sign(priv, info.dump()),
        }
    )
    return asn1_pem.armor("CERTIFICATE REQUEST", request.dump())


@pytest.fixture(autouse=True)
def fast_ca_keygen(monkeypatch):
    """The CA's own key pair comes from the cached pool of real keys."""
    monkeypatch.setattr("ca.core.rsa_generate_keypair", cached_keypair)

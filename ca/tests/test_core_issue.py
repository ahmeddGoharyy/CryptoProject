"""Member 4: enrollment (issuing the first certificate)."""

from datetime import timedelta

import pytest

from ca.config import CAConfig
from ca.core import BadRequest, Conflict, Forbidden, Unauthorized, load_or_create_ca
from ca.tests.conftest import fake_generate_keypair, fake_verify
from common import x509_codec

TOKENS = {"alice": "alice-tok", "bob": "bob-tok"}


@pytest.fixture
def ca(tmp_path):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens=TOKENS, cert_validity_seconds=300))


def csr_for(identity):
    pub, priv = fake_generate_keypair()
    return x509_codec.build_csr(identity, pub, priv), pub


def test_enroll_issues_valid_signed_certificate(ca):
    csr, pub = csr_for("alice")
    cert = x509_codec.parse_certificate(ca.issue_certificate(csr, "alice-tok"))
    assert cert["subject"] == "alice"
    assert cert["issuer"] == "Project Root CA"
    assert cert["rsa_pub"] == pub
    assert cert["not_after"] - cert["not_before"] == timedelta(seconds=300)
    assert fake_verify(ca.pub, cert["tbs"], cert["signature"])


def test_issued_certificate_is_stored(ca):
    csr, _ = csr_for("alice")
    cert = ca.issue_certificate(csr, "alice-tok")
    from ca import store
    assert store.get_certificate("alice", ca.issued_dir) == cert


def test_bad_token_is_401(ca):
    csr, _ = csr_for("alice")
    with pytest.raises(Unauthorized):
        ca.issue_certificate(csr, "wrong")


def test_token_of_other_identity_is_403(ca):
    csr, _ = csr_for("alice")
    with pytest.raises(Forbidden):
        ca.issue_certificate(csr, "bob-tok")


def test_unlisted_identity_is_401_or_403(ca):
    csr, _ = csr_for("mallory")
    with pytest.raises((Unauthorized, Forbidden)):
        ca.issue_certificate(csr, "alice-tok")


def test_garbage_csr_is_400(ca):
    with pytest.raises(BadRequest):
        ca.issue_certificate(b"not a csr", "alice-tok")


def test_csr_signed_with_wrong_key_is_400(ca):
    pub, _ = fake_generate_keypair()
    other = fake_generate_keypair()
    # advertise `pub` but sign with a different private key (find one with a different modulus)
    while other[0] == pub:
        other = fake_generate_keypair()
    csr = x509_codec.build_csr("alice", pub, other[1])
    with pytest.raises(BadRequest):
        ca.issue_certificate(csr, "alice-tok")


def test_second_enrollment_is_409(ca):
    csr, _ = csr_for("alice")
    ca.issue_certificate(csr, "alice-tok")
    with pytest.raises(Conflict):
        ca.issue_certificate(csr, "alice-tok")


def test_rejected_request_signs_nothing(ca):
    csr, _ = csr_for("alice")
    with pytest.raises(Unauthorized):
        ca.issue_certificate(csr, "wrong")
    from ca import store
    assert not store.has_certificate("alice", ca.issued_dir)

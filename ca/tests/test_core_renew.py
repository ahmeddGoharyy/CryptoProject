"""Member 4: renewal and retrieval of certificates."""

from datetime import datetime, timedelta, timezone

import pytest

from ca.config import CAConfig
from ca.core import BadRequest, Conflict, Forbidden, Gone, NotFound, Unauthorized, load_or_create_ca
from ca.tests.conftest import fake_generate_keypair, fake_verify
from common import x509_codec

TOKENS = {"alice": "alice-tok", "bob": "bob-tok"}


class Clock:
    def __init__(self):
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def ca(tmp_path, clock):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens=TOKENS, cert_validity_seconds=300), clock)


def csr_for(identity):
    pub, priv = fake_generate_keypair()
    return x509_codec.build_csr(identity, pub, priv), pub


def test_renew_after_expiry_issues_new_certificate(ca, clock):
    csr, _ = csr_for("alice")
    old = x509_codec.parse_certificate(ca.issue_certificate(csr, "alice-tok"))
    clock.advance(301)
    new = x509_codec.parse_certificate(ca.renew_certificate(csr, "alice-tok"))
    assert new["serial"] != old["serial"]
    assert new["not_before"] > old["not_after"]
    assert fake_verify(ca.pub, new["tbs"], new["signature"])
    assert x509_codec.parse_certificate(ca.get_certificate("alice"))["serial"] == new["serial"]


def test_renew_can_carry_a_new_public_key(ca, clock):
    csr, pub = csr_for("alice")
    ca.issue_certificate(csr, "alice-tok")
    clock.advance(301)
    pub2, priv2 = pub, None
    while pub2 == pub:
        pub2, priv2 = fake_generate_keypair()
    new = x509_codec.parse_certificate(ca.renew_certificate(x509_codec.build_csr("alice", pub2, priv2), "alice-tok"))
    assert new["rsa_pub"] == pub2


def test_renew_while_still_valid_is_409(ca, clock):
    csr, _ = csr_for("alice")
    ca.issue_certificate(csr, "alice-tok")
    clock.advance(299)
    with pytest.raises(Conflict):
        ca.renew_certificate(csr, "alice-tok")


def test_renew_without_previous_certificate_is_404(ca):
    csr, _ = csr_for("alice")
    with pytest.raises(NotFound):
        ca.renew_certificate(csr, "alice-tok")


def test_renew_checks_token_and_identity(ca, clock):
    csr, _ = csr_for("alice")
    ca.issue_certificate(csr, "alice-tok")
    clock.advance(301)
    with pytest.raises(Unauthorized):
        ca.renew_certificate(csr, "wrong")
    with pytest.raises(Forbidden):
        ca.renew_certificate(csr, "bob-tok")
    with pytest.raises(BadRequest):
        ca.renew_certificate(b"junk", "alice-tok")


def test_get_certificate_unknown_is_404(ca):
    with pytest.raises(NotFound):
        ca.get_certificate("bob")
    with pytest.raises(NotFound):
        ca.get_certificate("../etc")


def test_get_certificate_valid_then_expired_410(ca, clock):
    csr, _ = csr_for("alice")
    cert = ca.issue_certificate(csr, "alice-tok")
    assert ca.get_certificate("alice") == cert
    clock.advance(300)
    with pytest.raises(Gone):
        ca.get_certificate("alice")

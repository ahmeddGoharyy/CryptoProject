"""Member 4: tests for common/x509_codec.py (encoding/parsing only)."""

from datetime import datetime, timedelta, timezone

import pytest

from ca.tests.conftest import fake_generate_keypair, fake_sign, fake_verify
from common import x509_codec as codec


def _now():
    return datetime(2030, 1, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)


def test_csr_roundtrip_and_signature():
    pub, priv = fake_generate_keypair()
    csr = codec.build_csr("alice", pub, priv)
    assert csr.startswith(b"-----BEGIN CERTIFICATE REQUEST-----")
    parsed = codec.parse_csr(csr)
    assert parsed["identity"] == "alice"
    assert parsed["rsa_pub"] == pub
    assert fake_verify(pub, parsed["tbs"], parsed["signature"])


def test_tampered_csr_body_fails_signature():
    pub, priv = fake_generate_keypair()
    parsed = codec.parse_csr(codec.build_csr("alice", pub, priv))
    assert not fake_verify(pub, parsed["tbs"] + b"x", parsed["signature"])


def test_certificate_roundtrip():
    ca_pub, ca_priv = fake_generate_keypair()
    pub, _ = fake_generate_keypair()
    start = _now()
    tbs = codec.build_tbs_certificate("alice", "Project Root CA", 42, start, start + timedelta(seconds=300), pub)
    cert = codec.assemble_certificate(tbs, fake_sign(ca_priv, tbs))
    assert cert.startswith(b"-----BEGIN CERTIFICATE-----")

    parsed = codec.parse_certificate(cert)
    assert parsed["subject"] == "alice"
    assert parsed["issuer"] == "Project Root CA"
    assert parsed["serial"] == 42
    assert parsed["rsa_pub"] == pub
    assert parsed["not_before"] == start.replace(microsecond=0)
    assert parsed["not_after"] == (start + timedelta(seconds=300)).replace(microsecond=0)
    assert parsed["tbs"] == tbs
    assert fake_verify(ca_pub, parsed["tbs"], parsed["signature"])


def test_naive_datetime_rejected():
    pub, _ = fake_generate_keypair()
    with pytest.raises(ValueError):
        codec.build_tbs_certificate("a", "ca", 1, datetime(2030, 1, 1), datetime(2030, 1, 2), pub)


@pytest.mark.parametrize("junk", [b"", b"hello", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"])
def test_garbage_is_valueerror(junk):
    with pytest.raises(ValueError):
        codec.parse_certificate(junk)
    with pytest.raises(ValueError):
        codec.parse_csr(junk)


def test_wrong_pem_label_is_valueerror():
    pub, priv = fake_generate_keypair()
    with pytest.raises(ValueError):
        codec.parse_certificate(codec.build_csr("alice", pub, priv))

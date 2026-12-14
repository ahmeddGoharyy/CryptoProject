"""Member 4: CA key pair and self-signed root certificate."""

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.tests.conftest import fake_verify
from common import x509_codec


def make_ca(tmp_path, **kw):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens={"alice": "t"}, **kw))


def test_first_run_creates_key_and_root_cert(tmp_path):
    ca = make_ca(tmp_path)
    assert (tmp_path / "ca.key").exists()
    assert (tmp_path / "root_ca.crt").read_bytes() == ca.root_cert


def test_root_cert_is_self_signed_and_valid(tmp_path):
    ca = make_ca(tmp_path)
    root = x509_codec.parse_certificate(ca.root_cert)
    assert root["subject"] == root["issuer"] == "Project Root CA"
    assert root["rsa_pub"] == ca.pub
    assert fake_verify(ca.pub, root["tbs"], root["signature"])
    assert root["not_before"] < root["not_after"]


def test_restart_keeps_same_identity(tmp_path):
    first = make_ca(tmp_path)
    second = make_ca(tmp_path)
    assert second.pub == first.pub and second.priv == first.priv
    assert second.root_cert == first.root_cert


def test_deleted_root_cert_is_rebuilt_from_same_key(tmp_path):
    first = make_ca(tmp_path)
    (tmp_path / "root_ca.crt").unlink()
    second = make_ca(tmp_path)
    assert second.pub == first.pub
    assert x509_codec.parse_certificate(second.root_cert)["rsa_pub"] == first.pub

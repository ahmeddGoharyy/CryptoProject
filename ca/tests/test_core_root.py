"""Member 4: CA key pair and self-signed root certificate."""

import json

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.tests.conftest import fake_verify
from common import x509_codec


def make_ca(tmp_path, **kw):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens={"alice": "t"}, **kw))


def test_first_run_creates_key_and_root_cert(tmp_path):
    ca = make_ca(tmp_path)
    key = json.loads((tmp_path / "ca.key").read_text(encoding="utf-8"))
    assert set(key) == {"p", "q", "e", "d"}
    assert int(key["p"], 16) * int(key["q"], 16) == ca.pub[0]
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


def test_legacy_key_can_rebuild_root_certificate(tmp_path):
    first = make_ca(tmp_path)
    n, e = first.pub
    d = first.priv[2]
    legacy_key = {"n": hex(n), "e": hex(e), "d": hex(d)}
    first.key_path.write_text(json.dumps(legacy_key), encoding="utf-8")
    first.root_cert_path.unlink()

    second = make_ca(tmp_path)
    assert second.pub == first.pub
    assert second.priv == (n, d)
    root = x509_codec.parse_certificate(second.root_cert)
    assert root["rsa_pub"] == first.pub
    assert fake_verify(first.pub, root["tbs"], root["signature"])


def test_deleted_root_cert_is_rebuilt_from_same_key(tmp_path):
    first = make_ca(tmp_path)
    (tmp_path / "root_ca.crt").unlink()
    second = make_ca(tmp_path)
    assert second.pub == first.pub
    assert x509_codec.parse_certificate(second.root_cert)["rsa_pub"] == first.pub


def test_only_root_is_marked_as_ca(tmp_path):
    from ca.core import load_or_create_ca as load
    from ca.tests.conftest import fake_generate_keypair, make_csr

    ca = make_ca(tmp_path)
    assert x509_codec.parse_certificate(ca.root_cert)["is_ca"] is True
    pub, priv = fake_generate_keypair()
    leaf = ca.issue_certificate(make_csr("alice", pub, priv), "t")
    assert x509_codec.parse_certificate(leaf)["is_ca"] is False

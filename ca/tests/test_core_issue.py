"""Member 4: enrollment (issuing the first certificate)."""

from datetime import timedelta

import pytest

from ca.config import CAConfig
from ca.core import BadRequest, Conflict, Forbidden, Unauthorized, load_or_create_ca
from ca.tests.conftest import make_csr, fake_generate_keypair, fake_verify
from common import x509_codec

TOKENS = {"alice": "alice-tok", "bob": "bob-tok"}


@pytest.fixture
def ca(tmp_path):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens=TOKENS, cert_validity_seconds=300))


def csr_for(identity):
    pub, priv = fake_generate_keypair()
    return make_csr(identity, pub, priv), pub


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
    csr = make_csr("alice", pub, other[1])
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


def test_tokens_added_while_running_are_picked_up(tmp_path):
    """The app server writes a new user's token into enrollment_tokens.json while the CA runs."""
    import json

    cfg = tmp_path / "ca.json"
    tokens = tmp_path / "enrollment_tokens.json"
    cfg.write_text(json.dumps({"cert_validity_seconds": 300}))  # no token file yet: no users
    ca = load_or_create_ca(tmp_path / "data", config_path=cfg)

    csr, _ = csr_for("carol")
    with pytest.raises(Unauthorized):
        ca.issue_certificate(csr, "carol-tok")

    tokens.write_text(json.dumps({"alice": "alice-tok", "carol": "carol-tok"}))
    assert x509_codec.parse_certificate(ca.issue_certificate(csr, "carol-tok"))["subject"] == "carol"

    tokens.write_text(json.dumps({"alice": "alice-tok"}))
    other, _ = csr_for("carol")
    with pytest.raises(Unauthorized):  # revoked token no longer works
        ca.issue_certificate(other, "carol-tok")


@pytest.mark.parametrize("broken", ["ca.json", "enrollment_tokens.json"])
def test_unreadable_config_keeps_previous_settings(tmp_path, broken):
    import json

    cfg = tmp_path / "ca.json"
    cfg.write_text("{}")
    (tmp_path / "enrollment_tokens.json").write_text(json.dumps({"alice": "alice-tok"}))
    ca = load_or_create_ca(tmp_path / "data", config_path=cfg)
    (tmp_path / broken).write_text("{ not json")
    csr, _ = csr_for("alice")
    assert ca.issue_certificate(csr, "alice-tok")


def test_tokens_in_the_committed_config_are_ignored(tmp_path):
    """ca.json is shared through git, so tokens in it would belong to someone else's machine."""
    import json

    cfg = tmp_path / "ca.json"
    cfg.write_text(json.dumps({"enrollment_tokens": {"alice": "alice-tok"}}))
    ca = load_or_create_ca(tmp_path / "data", config_path=cfg)
    csr, _ = csr_for("alice")
    with pytest.raises(Unauthorized):
        ca.issue_certificate(csr, "alice-tok")

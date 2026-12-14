"""Member 5: enrollment/renewal and peer certificate verification tests."""

import json
import stat

import pytest

from common import x509_codec
from common.errors import CAUnavailableError, CertError, EnrollmentError
from pki import config, ensure_certificate, fetch_and_verify, storage
from pki.tests.conftest import fake_generate_keypair, fake_verify


# ---------------------------------------------------------------- build_csr


def test_build_csr_matches_the_ca_parser():
    pub, priv = fake_generate_keypair()
    parsed = x509_codec.parse_csr(x509_codec.build_csr("alice", pub, priv))
    assert parsed["identity"] == "alice"
    assert parsed["rsa_pub"] == pub
    assert fake_verify(pub, parsed["tbs"], parsed["signature"])


def test_build_csr_is_pem():
    pub, priv = fake_generate_keypair()
    assert x509_codec.build_csr("alice", pub, priv).startswith(b"-----BEGIN CERTIFICATE REQUEST-----")


# ---------------------------------------------------------------- config + storage


def test_load_config_resolves_root_path(project):
    cfg = config.load_config("alice")
    assert cfg["ca_url"] == "http://localhost:5001"
    assert cfg["root_ca_cert"].is_absolute()


def test_load_config_rejects_missing_keys(project):
    (config.CONFIG_DIR / "carol.json").write_text(json.dumps({"identity": "carol"}))
    with pytest.raises(ValueError, match="missing"):
        config.load_config("carol")


def test_fetch_requires_activation(project):
    with pytest.raises(RuntimeError):
        fetch_and_verify("bob")


def test_private_key_file_is_owner_only(project):
    pub, priv = fake_generate_keypair()
    storage.save_keypair("alice", pub, priv)
    mode = (storage.DATA_DIR / "alice" / "alice.key").stat().st_mode
    assert stat.S_IMODE(mode) == 0o600
    assert storage.load_keypair("alice") == (pub, priv)


def test_storage_rejects_path_tricks(project):
    with pytest.raises(ValueError):
        storage.load_certificate("../ca/ca")


# ---------------------------------------------------------------- enrollment + renewal


def test_first_run_generates_key_and_enrolls(project, ca_app, steps_log):
    cert_pem = ensure_certificate("alice")
    cert = x509_codec.parse_certificate(cert_pem)
    assert cert["subject"] == "alice"
    assert cert["rsa_pub"] == storage.load_keypair("alice")[0]
    assert storage.load_certificate("alice") == cert_pem
    titles = [title for _, title, _ in steps_log]
    assert "RSA key pair generated" in titles
    assert "CSR built and signed" in titles
    assert "POST /enroll → 201" in titles
    assert "Certificate stored" in titles


def test_valid_certificate_is_reused_without_calling_the_ca(project, ca_app, monkeypatch):
    first = ensure_certificate("alice")
    monkeypatch.setattr("pki.ca_client._client", lambda: pytest.fail("CA was called"))
    assert ensure_certificate("alice") == first


def test_expired_certificate_is_renewed(project, ca_app, clock, steps_log):
    first = x509_codec.parse_certificate(ensure_certificate("alice"))
    clock.advance(301)
    renewed = x509_codec.parse_certificate(ensure_certificate("alice"))
    assert renewed["serial"] != first["serial"]
    assert renewed["not_after"] > clock.now
    assert "POST /renew → 200" in [title for _, title, _ in steps_log]


def test_lost_certificate_is_recovered_from_the_ca(project, ca_app):
    issued = ensure_certificate("alice")
    (storage.DATA_DIR / "alice" / "alice.crt").unlink()
    assert ensure_certificate("alice") == issued


def test_new_key_while_old_certificate_valid_is_refused(project, ca_app):
    ensure_certificate("alice")
    (storage.DATA_DIR / "alice" / "alice.key").unlink()
    with pytest.raises(EnrollmentError, match="different key"):
        ensure_certificate("alice")


def test_new_key_after_old_certificate_expired_renews(project, ca_app, clock):
    ensure_certificate("alice")
    (storage.DATA_DIR / "alice" / "alice.key").unlink()
    clock.advance(301)
    cert = x509_codec.parse_certificate(ensure_certificate("alice"))
    assert cert["rsa_pub"] == storage.load_keypair("alice")[0]


def test_wrong_token_is_an_enrollment_error(project, ca_app):
    path = config.CONFIG_DIR / "alice.json"
    raw = json.loads(path.read_text())
    raw["enrollment_token"] = "bob-tok"
    path.write_text(json.dumps(raw))
    with pytest.raises(EnrollmentError):
        ensure_certificate("alice")


def test_ca_down_is_ca_unavailable(project):
    path = config.CONFIG_DIR / "alice.json"
    raw = json.loads(path.read_text())
    raw["ca_url"] = "http://127.0.0.1:9"  # nothing listens here
    path.write_text(json.dumps(raw))
    with pytest.raises(CAUnavailableError):
        ensure_certificate("alice")


def test_missing_root_certificate_is_a_cert_error(project, ca_app):
    (config.CONFIG_DIR / "root_ca.crt").unlink()
    with pytest.raises(CertError, match="not installed"):
        ensure_certificate("alice")


# ---------------------------------------------------------------- peer verification


@pytest.fixture
def both_enrolled(project, ca_app):
    ensure_certificate("bob")
    ensure_certificate("alice")  # alice is the active instance from here on


def test_fetch_and_verify_returns_peer_key(both_enrolled, steps_log):
    steps_log.clear()  # drop the enrollment steps
    assert fetch_and_verify("bob") == storage.load_keypair("bob")[0]
    titles = [title for _, title, _ in steps_log]
    order = ["GET /certificate/bob → 200", "Signature OK", "Validity OK", "Identity OK", "Peer public key extracted"]
    assert [t for t in titles if t in order] == order


def test_unknown_peer_is_a_cert_error(both_enrolled):
    with pytest.raises(CertError, match="carol"):
        fetch_and_verify("carol")


def test_expired_peer_is_a_cert_error(both_enrolled, clock):
    clock.advance(301)
    with pytest.raises(CertError):
        fetch_and_verify("bob")


def test_tampered_signature_is_rejected(both_enrolled, ca):
    path = ca.issued_dir / "bob.crt"
    cert = x509_codec.parse_certificate(path.read_bytes())
    bad = bytearray(cert["signature"])
    bad[-1] ^= 0x01
    path.write_bytes(x509_codec.assemble_certificate(cert["tbs"], bytes(bad)))
    with pytest.raises(CertError, match="not signed by the trusted CA"):
        fetch_and_verify("bob")


def test_certificate_from_another_ca_is_rejected(both_enrolled, ca, clock):
    rogue_pub, rogue_priv = fake_generate_keypair()
    tbs = x509_codec.build_tbs_certificate("bob", "Project Root CA", 99, clock.now, clock.now.replace(year=2031),
                                           storage.load_keypair("bob")[0])
    from pki.tests.conftest import fake_sign
    (ca.issued_dir / "bob.crt").write_bytes(x509_codec.assemble_certificate(tbs, fake_sign(rogue_priv, tbs)))
    with pytest.raises(CertError, match="not signed by the trusted CA"):
        fetch_and_verify("bob")


def test_wrong_subject_is_rejected(both_enrolled, ca):
    # The CA answers the request for "bob" with alice's certificate.
    (ca.issued_dir / "bob.crt").write_bytes((ca.issued_dir / "alice.crt").read_bytes())
    with pytest.raises(CertError, match="not 'bob'"):
        fetch_and_verify("bob")

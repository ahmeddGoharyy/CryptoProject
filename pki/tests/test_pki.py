"""Member 5: enrollment/renewal and peer certificate verification tests.

A real CA (ca.core + ca.server) runs in-process behind fastapi's TestClient; pki.ca_client's HTTP
calls are routed to it. Both the CA and the instance read the same controllable clock, so tests
can expire certificates. All crypto is the team's own (1024-bit keys to keep the tests fast).
"""

import json
import os
import stat
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.server import create_app
from common import x509_codec
from common.errors import CAUnavailableError, CertError, EnrollmentError
from pki import config as pki_config
from pki import enrollment, storage, verify
from rsa_dh.rsa import rsa_generate_keypair, rsa_sign, rsa_verify

CA_URL = "http://ca.test"
VALIDITY = 300


class Clock:
    def __init__(self):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Temporary config/ and data/, an in-process CA, and configs for alice and bob."""
    clock = Clock()
    config_dir, data_dir = tmp_path / "config", tmp_path / "data"
    config_dir.mkdir()
    tokens = {"alice": "alice-token", "bob": "bob-token"}
    ca = load_or_create_ca(
        data_dir=data_dir / "ca",
        config=CAConfig(enrollment_tokens=tokens, cert_validity_seconds=VALIDITY, key_bits=1024),
        clock=clock,
    )
    root_path = config_dir / "root_ca.crt"
    root_path.write_bytes(ca.root_cert)  # the "trusted initial configuration" copy
    for name, token in tokens.items():
        (config_dir / f"{name}.json").write_text(json.dumps({
            "identity": name, "port": 0, "ca_url": CA_URL, "enrollment_token": token,
            "root_ca_cert": str(root_path), "rsa_bits": 1024,
        }))

    monkeypatch.setattr(pki_config, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(storage, "DATA_DIR", data_dir)
    monkeypatch.setattr(verify, "_now", clock)

    ca_http = TestClient(create_app(ca))
    calls = []

    def route(method, url, timeout=None, **kwargs):
        assert url.startswith(CA_URL)
        calls.append((method, url[len(CA_URL):]))
        return ca_http.request(method, url[len(CA_URL):], **kwargs)

    monkeypatch.setattr("pki.ca_client.httpx.request", route)

    class Env:
        pass

    e = Env()
    e.ca, e.clock, e.calls, e.data_dir, e.root_path = ca, clock, calls, data_dir, root_path
    return e


# ---------------------------------------------------------------- CSR (common/x509_codec.build_csr)


def test_build_csr_parses_and_its_signature_verifies():
    pub, priv = rsa_generate_keypair(1024)
    parsed = x509_codec.parse_csr(x509_codec.build_csr("alice", pub, priv))
    assert parsed["identity"] == "alice"
    assert parsed["rsa_pub"] == pub
    assert rsa_verify(pub, parsed["tbs"], parsed["signature"])


# ---------------------------------------------------------------- storage


def test_private_key_file_is_owner_only_and_round_trips(env):
    pub, priv = rsa_generate_keypair(1024)
    storage.save_keypair("alice", pub, priv)
    mode = stat.S_IMODE(os.stat(storage.key_path("alice")).st_mode)
    assert mode == 0o600
    assert storage.load_keypair("alice") == (pub, priv)


def test_storage_rejects_path_tricks(env):
    with pytest.raises(ValueError):
        storage.load_certificate("../ca/ca")


# ---------------------------------------------------------------- enrollment and renewal


def test_first_start_generates_keys_and_enrolls(env):
    cert = enrollment.ensure_certificate("alice")
    assert cert["subject"] == "alice"
    assert storage.load_keypair("alice") is not None
    assert storage.load_certificate("alice") == cert["pem"]
    assert ("POST", "/enroll") in env.calls
    # the private key never went to the CA: only the CSR (public key + signature) did
    assert cert["rsa_pub"] == storage.load_keypair("alice")[0]


def test_valid_certificate_is_reused_without_calling_the_ca(env):
    first = enrollment.ensure_certificate("alice")
    env.calls.clear()
    again = enrollment.ensure_certificate("alice")
    assert again["serial"] == first["serial"]
    assert env.calls == []


def test_expired_certificate_is_renewed_with_the_same_key(env):
    first = enrollment.ensure_certificate("alice")
    env.clock.advance(VALIDITY + 1)
    assert enrollment.local_status("alice", first["rsa_pub"], verify.load_root(env.root_path))[0] == enrollment.EXPIRED
    renewed = enrollment.ensure_certificate("alice")
    assert ("POST", "/renew") in env.calls
    assert renewed["serial"] != first["serial"]
    assert renewed["not_after"] > env.clock.now
    assert renewed["rsa_pub"] == first["rsa_pub"]


def test_lost_certificate_file_is_recovered_from_the_ca(env):
    first = enrollment.ensure_certificate("alice")
    storage.cert_path("alice").unlink()
    again = enrollment.ensure_certificate("alice")  # /enroll -> 409 -> GET own certificate
    assert again["serial"] == first["serial"]


def test_lost_key_cannot_take_over_a_still_valid_certificate(env):
    enrollment.ensure_certificate("alice")
    storage.key_path("alice").unlink()
    storage.cert_path("alice").unlink()
    with pytest.raises(EnrollmentError, match="409"):
        enrollment.ensure_certificate("alice")  # the CA still holds a valid certificate for the old key
    env.clock.advance(VALIDITY + 1)  # once the CA's copy expires, the new key is certified (via /renew)
    cert = enrollment.ensure_certificate("alice")
    assert cert["rsa_pub"] == storage.load_keypair("alice")[0]


def test_wrong_token_is_an_enrollment_error(env):
    path = pki_config.CONFIG_DIR / "alice.json"
    data = json.loads(path.read_text())
    data["enrollment_token"] = "bob-token"  # bob's token cannot claim "alice"
    path.write_text(json.dumps(data))
    with pytest.raises(EnrollmentError, match="403"):
        enrollment.ensure_certificate("alice")


def test_ca_offline_is_reported(env, monkeypatch):
    monkeypatch.undo()  # back to real HTTP and real paths, then point at a closed port
    monkeypatch.setattr(pki_config, "CONFIG_DIR", env.root_path.parent)
    monkeypatch.setattr(storage, "DATA_DIR", env.data_dir)
    path = env.root_path.parent / "alice.json"
    data = json.loads(path.read_text())
    data["ca_url"] = "http://127.0.0.1:9"
    path.write_text(json.dumps(data))
    with pytest.raises(CAUnavailableError):
        enrollment.ensure_certificate("alice")


def test_missing_trusted_root_stops_enrollment(env):
    env.root_path.unlink()
    with pytest.raises(CertError, match="trusted root"):
        enrollment.ensure_certificate("alice")


def test_renew_now_on_a_valid_certificate_shows_the_cas_refusal(env):
    enrollment.ensure_certificate("alice")
    with pytest.raises(EnrollmentError, match="409"):
        enrollment.renew_now("alice")


# ---------------------------------------------------------------- peer certificates


def test_fetch_and_verify_returns_the_peers_certified_key(env):
    bob = enrollment.ensure_certificate("bob")
    assert verify.fetch_and_verify("alice", "bob") == bob["rsa_pub"]


def test_unknown_peer_is_a_cert_error(env):
    with pytest.raises(CertError, match="no certificate"):
        verify.fetch_and_verify("alice", "bob")


def test_expired_peer_certificate_is_rejected(env):
    enrollment.ensure_certificate("bob")
    env.clock.advance(VALIDITY + 1)
    with pytest.raises(CertError, match="expired"):
        verify.fetch_and_verify("alice", "bob")


def _root(env):
    return verify.load_root(env.root_path)


def test_check_order_signature_first(env):
    """A certificate signed by someone else fails on the signature, even though dates and subject are fine."""
    pub, _ = rsa_generate_keypair(1024)
    fake_ca_pub, fake_ca_priv = rsa_generate_keypair(1024)
    now = env.clock.now
    tbs = x509_codec.build_tbs_certificate("bob", "Project Root CA", 7, now, now + timedelta(seconds=60), pub)
    forged = x509_codec.assemble_certificate(tbs, rsa_sign(fake_ca_priv, tbs))
    with pytest.raises(CertError, match="invalid CA signature"):
        verify.verify_certificate(forged, "bob", _root(env))


def test_tampered_certificate_fails_signature(env):
    pem = enrollment.ensure_certificate("bob")["pem"]
    cert = x509_codec.parse_certificate(pem)
    other_pub, _ = rsa_generate_keypair(1024)  # swap the public key, keep the CA signature
    tbs = x509_codec.build_tbs_certificate(cert["subject"], cert["issuer"], cert["serial"],
                                           cert["not_before"], cert["not_after"], other_pub)
    tampered = x509_codec.assemble_certificate(tbs, cert["signature"])
    with pytest.raises(CertError, match="invalid CA signature"):
        verify.verify_certificate(tampered, "bob", _root(env))


def test_dates_are_checked_before_subject(env):
    pem = enrollment.ensure_certificate("bob")["pem"]
    later = env.clock.now + timedelta(seconds=VALIDITY + 1)
    with pytest.raises(CertError, match="expired"):
        verify.verify_certificate(pem, "mallory", _root(env), now=later)


def test_wrong_subject_is_rejected(env):
    pem = enrollment.ensure_certificate("bob")["pem"]
    with pytest.raises(CertError, match="expected 'carol'"):
        verify.verify_certificate(pem, "carol", _root(env))


def test_garbage_certificate_is_a_cert_error(env):
    with pytest.raises(CertError, match="malformed"):
        verify.verify_certificate(b"not a certificate", "bob", _root(env))


def test_ca_unreachable_when_fetching_peer(env, monkeypatch):
    def offline(*args, **kwargs):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr("pki.ca_client.httpx.request", offline)
    with pytest.raises(CAUnavailableError):
        verify.fetch_and_verify("alice", "bob")


# ---------------------------------------------------------------- CA administration (revoke / renew)


def test_admin_renewal_is_used_when_ours_expires(env):
    first = enrollment.ensure_certificate("alice")
    env.clock.advance(100)
    env.ca.reissue("alice")  # CA admin page -> Renew: valid until first + 100 s
    env.clock.advance(VALIDITY - 99)  # our copy has expired, the CA's newer one has not
    cert = enrollment.ensure_certificate("alice")  # /renew -> 409 -> use the CA's copy
    assert cert["serial"] != first["serial"] and cert["rsa_pub"] == first["rsa_pub"]


def test_renew_after_revocation_makes_a_new_key(env):
    first = enrollment.ensure_certificate("alice")
    env.ca.revoke("alice", "keyCompromise")
    with pytest.raises(CertError, match="revoked"):
        verify.fetch_and_verify("bob", "alice")  # peers stop trusting it at once
    cert = enrollment.renew_now("alice")  # GUI Renew: /renew 404 -> /enroll 403 key_revoked -> new key -> 201
    assert cert["rsa_pub"] != first["rsa_pub"]
    assert storage.load_keypair("alice")[0] == cert["rsa_pub"]
    assert verify.fetch_and_verify("bob", "alice") == cert["rsa_pub"]


def test_enrolling_with_a_revoked_key_generates_a_new_one(env):
    first = enrollment.ensure_certificate("alice")
    env.ca.revoke("alice")
    storage.delete_certificate("alice")  # instance still has the old key
    cert = enrollment.ensure_certificate("alice")  # /enroll -> 403 key_revoked -> new key -> 201
    assert cert["rsa_pub"] != first["rsa_pub"]

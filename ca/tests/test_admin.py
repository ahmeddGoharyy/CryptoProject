"""Member 4: CA administration: revocation, admin renewal, overview, and the admin web page."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from ca import store
from ca.config import CAConfig
from ca.core import BadRequest, Forbidden, NotFound, load_or_create_ca
from ca.server import create_app
from ca.tests.conftest import cached_keypair, make_csr
from common import x509_codec

TOKENS = {"alice": "alice-tok", "bob": "bob-tok", "carol": "carol-tok"}


class Clock:
    def __init__(self):
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def ca(tmp_path, clock):
    return load_or_create_ca(tmp_path, CAConfig(enrollment_tokens=TOKENS, cert_validity_seconds=300), clock)


@pytest.fixture
def client(ca):
    return TestClient(create_app(ca))


def enroll(ca, identity="alice", keys=None):
    pub, priv = keys or cached_keypair()
    return ca.issue_certificate(make_csr(identity, pub, priv), f"{identity}-tok"), (pub, priv)


# ---------------------------------------------------------------- revocation


def test_revoked_certificate_is_gone_with_reason(ca, client):
    enroll(ca)
    entry = ca.revoke("alice", "keyCompromise")
    assert entry["identity"] == "alice" and entry["reason"] == "keyCompromise"
    r = client.get("/certificate/alice")
    assert r.status_code == 410
    assert r.json()["reason"] == "revoked"
    assert not store.has_certificate("alice", ca.issued_dir)
    assert ca.revoked()[0]["serial"] == entry["serial"]
    assert list((ca.data_dir / "revoked").glob("alice-*.crt"))  # archived copy


def test_expired_certificate_reason_is_expired(ca, client, clock):
    enroll(ca)
    clock.now += timedelta(seconds=301)
    assert client.get("/certificate/alice").json()["reason"] == "expired"


def test_revoked_key_cannot_be_certified_again(ca):
    _, keys = enroll(ca)
    ca.revoke("alice")
    with pytest.raises(Forbidden) as info:
        ca.issue_certificate(make_csr("alice", *keys), "alice-tok")
    assert info.value.reason == "key_revoked"


def test_new_key_after_revocation_is_enrolled(ca):
    _, keys = enroll(ca)
    ca.revoke("alice")
    other = cached_keypair()
    while other[0] == keys[0]:
        other = cached_keypair()
    cert = x509_codec.parse_certificate(ca.issue_certificate(make_csr("alice", *other), "alice-tok"))
    assert cert["rsa_pub"] == other[0]


def test_revoke_unknown_or_with_bad_reason(ca):
    with pytest.raises(NotFound):
        ca.revoke("alice")
    enroll(ca)
    with pytest.raises(BadRequest):
        ca.revoke("alice", "because")


def test_revocation_list_survives_restart(ca, tmp_path, clock):
    enroll(ca)
    ca.revoke("alice", "superseded")
    again = load_or_create_ca(tmp_path, CAConfig(enrollment_tokens=TOKENS), clock)
    assert again.revoked()[0]["reason"] == "superseded"


# ---------------------------------------------------------------- admin renewal


def test_admin_renew_keeps_key_and_extends_validity(ca, clock):
    first_pem, keys = enroll(ca)
    first = x509_codec.parse_certificate(first_pem)
    clock.now += timedelta(seconds=200)
    renewed = x509_codec.parse_certificate(ca.reissue("alice"))
    assert renewed["rsa_pub"] == keys[0]
    assert renewed["serial"] != first["serial"]
    assert renewed["not_after"] == first["not_after"] + timedelta(seconds=200)


def test_admin_renew_unknown_is_404(client):
    assert client.post("/admin/api/certificates/alice/renew").status_code == 404


# ---------------------------------------------------------------- admin API + page


def test_overview_lists_certificates_and_status(ca, client, clock):
    enroll(ca, "alice")
    enroll(ca, "bob")
    clock.now += timedelta(seconds=301)
    ca.revoke("bob", "cessationOfOperation")
    data = client.get("/admin/api/overview").json()
    assert [c["identity"] for c in data["certificates"]] == ["alice"]
    alice = data["certificates"][0]
    assert alice["status"] == "expired" and alice["signature_ok"] is True
    assert len(alice["fingerprint"]) == 64 and alice["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert data["revoked"][0]["identity"] == "bob"
    assert data["not_enrolled"] == ["bob", "carol"]
    assert data["root"]["subject"] == "Project Root CA" and data["root"]["signature_ok"]
    assert "keyCompromise" in data["reasons"]


def test_tampered_stored_certificate_is_flagged(ca, client):
    pem, _ = enroll(ca)
    cert = x509_codec.parse_certificate(pem)
    other_pub, _ = cached_keypair()
    tbs = x509_codec.build_tbs_certificate("alice", cert["issuer"], cert["serial"], cert["not_before"],
                                           cert["not_after"], other_pub)
    store.save_certificate("alice", x509_codec.assemble_certificate(tbs, cert["signature"]), ca.issued_dir)
    assert client.get("/admin/api/overview").json()["certificates"][0]["signature_ok"] is False


def test_admin_routes(ca, client):
    enroll(ca)
    r = client.post("/admin/api/certificates/alice/renew")
    assert r.status_code == 200 and r.json()["subject"] == "alice"
    d = client.get("/admin/api/certificates/alice.crt")
    assert d.status_code == 200 and d.text.startswith("-----BEGIN CERTIFICATE-----")
    assert "attachment" in d.headers["content-disposition"]
    assert client.post("/admin/api/certificates/alice/revoke", json={"reason": "nope"}).status_code == 400
    r = client.post("/admin/api/certificates/alice/revoke", json={"reason": "keyCompromise"})
    assert r.status_code == 200
    assert client.get("/admin/api/certificates/alice.crt").status_code == 404
    events = client.get("/admin/api/activity").json()["events"]
    assert any("revoked" in e["message"] for e in events)
    last = events[-1]["id"]
    assert client.get(f"/admin/api/activity?after={last}").json()["events"] == []


def test_admin_page_is_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "Certificate authority" in r.text
    assert client.get("/static/ca.js").status_code == 200

"""Member 4: CA API tests using fastapi.testclient.TestClient."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.server import create_app
from ca.tests.conftest import make_csr, fake_generate_keypair, fake_verify
from common import x509_codec

TOKENS = {"alice": "alice-tok", "bob": "bob-tok"}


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


def csr_pem(identity):
    pub, priv = fake_generate_keypair()
    return make_csr(identity, pub, priv).decode()


def enroll(client, identity="alice", token="alice-tok", csr=None):
    return client.post("/enroll", json={"csr": csr or csr_pem(identity), "token": token})


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_enroll_201_returns_verifiable_certificate(client, ca):
    r = enroll(client)
    assert r.status_code == 201
    cert = x509_codec.parse_certificate(r.json()["certificate"].encode())
    assert cert["subject"] == "alice"
    assert fake_verify(ca.pub, cert["tbs"], cert["signature"])


def test_enroll_bad_token_401(client):
    assert enroll(client, token="nope").status_code == 401


def test_enroll_identity_not_allowed_403(client):
    assert enroll(client, "alice", token="bob-tok").status_code == 403


def test_enroll_malformed_csr_400(client):
    assert enroll(client, csr="garbage").status_code == 400


def test_missing_fields_and_wrong_types_400_not_422(client):
    assert client.post("/enroll", json={"token": "x"}).status_code == 400
    assert client.post("/enroll", json={"csr": 5, "token": "x"}).status_code == 400
    assert client.post("/enroll", content=b"not json", headers={"content-type": "application/json"}).status_code == 400
    assert client.post("/renew", json={}).status_code == 400


def test_enroll_twice_409(client):
    csr = csr_pem("alice")
    assert enroll(client, csr=csr).status_code == 201
    assert enroll(client, csr=csr).status_code == 409


def test_get_certificate_200_404_410(client, clock):
    assert client.get("/certificate/alice").status_code == 404
    cert = enroll(client).json()["certificate"]
    r = client.get("/certificate/alice")
    assert r.status_code == 200 and r.json()["certificate"] == cert
    clock.now += timedelta(seconds=301)
    assert client.get("/certificate/alice").status_code == 410


def test_get_certificate_path_traversal_is_404(client):
    assert client.get("/certificate/..%2Fca.key").status_code == 404
    assert client.get("/certificate/.hidden").status_code == 404


def test_renew_flow(client, clock):
    csr = csr_pem("alice")
    assert client.post("/renew", json={"csr": csr, "token": "alice-tok"}).status_code == 404  # never enrolled
    assert enroll(client, csr=csr).status_code == 201
    assert client.post("/renew", json={"csr": csr, "token": "alice-tok"}).status_code == 409  # still valid
    clock.now += timedelta(seconds=301)
    assert client.post("/renew", json={"csr": csr, "token": "wrong"}).status_code == 401
    r = client.post("/renew", json={"csr": csr, "token": "alice-tok"})
    assert r.status_code == 200
    assert client.get("/certificate/alice").json()["certificate"] == r.json()["certificate"]


def test_error_body_has_detail(client):
    r = enroll(client, token="nope")
    assert "detail" in r.json()


def test_port_option():
    from ca.server import parse_args

    assert parse_args(["--port", "5001"]).port == 5001
    assert parse_args([]).port is None

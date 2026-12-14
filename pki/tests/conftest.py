"""Member 5: test fixtures.

Members 1 and 3 have not pushed rsa_dh / sha256 yet, so these tests use a small fake RSA built on
Python's pow() and hashlib. The fake lives ONLY in this test folder and is patched over the names
the pki, codec and CA code import. When the real functions land, delete `fake_crypto`.

The tests talk to Member 4's real CA app through fastapi's TestClient, so they also check that
build_csr produces exactly what the CA's parse_csr expects.
"""

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from ca.config import CAConfig
from ca.core import load_or_create_ca
from ca.server import create_app

TOKENS = {"alice": "alice-tok", "bob": "bob-tok"}

_rng = random.Random(54321)
_key_cache = []


def _is_probable_prime(n):
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = _rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c):
            return c


def fake_generate_keypair(bits=2048):
    """512-bit toy key, enough room for a SHA-256 digest. A few keys are cached to stay fast."""
    if len(_key_cache) < 6:
        e = 65537
        while True:
            p, q = _prime(256), _prime(256)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e != 0:
                break
        _key_cache.append(((p * q, e), (p * q, pow(e, -1, phi))))
        return _key_cache[-1]
    return _key_cache[_rng.randrange(len(_key_cache))]


def _digest_int(data):
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def fake_sign(priv, data):
    n, d = priv
    return pow(_digest_int(data), d, n).to_bytes((n.bit_length() + 7) // 8, "big")


def fake_verify(pub, data, sig):
    n, e = pub
    return pow(int.from_bytes(sig, "big"), e, n) == _digest_int(data)


class Clock:
    """Shared by the CA and the instance so tests can move time forward."""

    def __init__(self):
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


@pytest.fixture(autouse=True)
def fake_crypto(monkeypatch):
    for target, fn in (
        ("pki.enrollment.rsa_generate_keypair", fake_generate_keypair),
        ("pki.verify.rsa_verify", fake_verify),
        ("common.x509_codec.rsa_sign", fake_sign),
        ("ca.core.rsa_generate_keypair", fake_generate_keypair),
        ("ca.core.rsa_sign", fake_sign),
        ("ca.core.rsa_verify", fake_verify),
    ):
        monkeypatch.setattr(target, fn)


@pytest.fixture
def clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr("pki.verify._now", clock)
    return clock


@pytest.fixture
def steps_log(monkeypatch):
    """Every common.steps.emit call, as (category, title, detail)."""
    log = []
    monkeypatch.setattr("common.steps._subscribers", [lambda *event: log.append(event)])
    monkeypatch.setattr("pki.enrollment._announced", set())
    return log


@pytest.fixture
def ca(tmp_path, clock):
    return load_or_create_ca(tmp_path / "ca", CAConfig(enrollment_tokens=TOKENS, cert_validity_seconds=300), clock)


@pytest.fixture
def ca_app(ca, monkeypatch):
    """Route the instance's CA calls to the real CA app in-process."""
    app = create_app(ca)
    monkeypatch.setattr("pki.ca_client._client", lambda: TestClient(app))
    return app


@pytest.fixture
def project(tmp_path, ca, monkeypatch, steps_log):
    """config/ and data/ for alice and bob, with the CA's root certificate installed."""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "root_ca.crt").write_bytes(ca.root_cert)
    for name, port in (("alice", 5002), ("bob", 5003)):
        (config_dir / f"{name}.json").write_text(json.dumps({
            "identity": name,
            "port": port,
            "ca_url": "http://localhost:5001",
            "directory_url": "http://localhost:5000",
            "enrollment_token": TOKENS[name],
            "root_ca_cert": str(config_dir / "root_ca.crt"),
        }))
    monkeypatch.setattr("pki.config.CONFIG_DIR", config_dir)
    monkeypatch.setattr("pki.config._active", None)
    monkeypatch.setattr("pki.storage.DATA_DIR", tmp_path / "data")
    return tmp_path

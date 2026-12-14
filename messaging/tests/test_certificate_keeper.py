"""Member 6: CertificateKeeper mirrors pki's certificate state into the GUI hub."""

from datetime import datetime, timedelta, timezone

import pytest

from common import x509_codec
from common.errors import CAUnavailableError
from messaging import main
from messaging.ui import UIHub

NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


def make_cert(not_after):
    tbs = x509_codec.build_tbs_certificate("alice", "Project Root CA", 0x1234, NOW, not_after, (0xC0FFEE1, 65537))
    return x509_codec.assemble_certificate(tbs, b"\x00" * 64)


@pytest.fixture
def hub():
    return UIHub("alice", 5002)


@pytest.fixture
def keeper(hub, monkeypatch):
    monkeypatch.setattr(main, "_now", lambda: NOW)
    monkeypatch.setattr(main.storage, "load_certificate", lambda identity: None)
    return main.CertificateKeeper(hub, "alice")


def errors(hub):
    return [s for s in hub.snapshot()["steps"] if s["category"] == "ERROR"]


def test_valid_certificate_is_shown(hub, keeper, monkeypatch):
    monkeypatch.setattr(main, "ensure_certificate", lambda identity: make_cert(NOW + timedelta(seconds=300)))
    keeper.check()
    cert = hub.snapshot()["cert"]
    assert cert["status"] == "VALID"
    assert cert["subject"] == "alice"
    assert cert["serial"] == "0x1234"


def test_missing_crypto_names_the_stub_and_reports_once(hub, keeper, monkeypatch):
    def stub(identity):
        raise NotImplementedError

    monkeypatch.setattr(main, "ensure_certificate", stub)
    keeper.check()
    keeper.check()
    reported = errors(hub)
    assert len(reported) == 1
    assert "not implemented yet" in reported[0]["detail"]
    assert hub.snapshot()["cert"]["status"] == "NONE"


def test_new_problem_is_reported_again(hub, keeper, monkeypatch):
    def down(identity):
        raise CAUnavailableError("CA unreachable")

    monkeypatch.setattr(main, "ensure_certificate", down)
    keeper.check()
    monkeypatch.setattr(main, "ensure_certificate", lambda identity: make_cert(NOW + timedelta(seconds=300)))
    keeper.check()
    monkeypatch.setattr(main, "ensure_certificate", down)
    keeper.check()
    assert len(errors(hub)) == 2


def test_renew_keeps_a_valid_certificate(hub, keeper, monkeypatch):
    monkeypatch.setattr(main.storage, "load_certificate", lambda identity: make_cert(NOW + timedelta(seconds=60)))
    monkeypatch.setattr(main, "ensure_certificate", lambda identity: pytest.fail("CA was asked to renew"))
    seen = []
    monkeypatch.setattr(main.steps, "emit", lambda *event: seen.append(event))
    keeper.renew()
    assert seen and seen[0][1] == "Certificate still valid, nothing to renew"


def test_renew_after_expiry_calls_the_ca(hub, keeper, monkeypatch):
    monkeypatch.setattr(main.storage, "load_certificate", lambda identity: make_cert(NOW - timedelta(seconds=1)))
    monkeypatch.setattr(main, "ensure_certificate", lambda identity: make_cert(NOW + timedelta(seconds=300)))
    keeper.renew()
    assert hub.snapshot()["cert"]["status"] == "VALID"

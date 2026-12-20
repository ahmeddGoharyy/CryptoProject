"""The instance's certificate handling: one action at a time, and noticing a revocation."""

import threading
from datetime import datetime, timedelta, timezone

import pytest

from common.errors import CAUnavailableError
from messaging import node as node_module
from messaging.node import Node
from messaging.session import Session
from pki import enrollment


class FakeHub:
    """Records what the page would show."""

    def __init__(self):
        self.cert_states = []
        self.errors = []
        self.session_changes = []

    def set_cert(self, status, **kwargs):
        self.cert_states.append(status)

    def error(self, title, message):
        self.errors.append((title, message))

    def set_peers(self, peers):
        pass

    def set_session(self, peer, up, kex=None, mode=None):
        self.session_changes.append((peer, up))


def make_cert():
    now = datetime.now(timezone.utc)
    return {"subject": "bob", "issuer": "Project Root CA", "serial": 7, "not_after": now + timedelta(minutes=5)}


class Env:
    """Replaces everything Node talks to (files, the CA) with simple fakes."""

    def __init__(self, monkeypatch):
        self.ca_answer = (200, {"certificate": "pem"})
        self.ca_calls = 0
        self.ensure_calls = 0
        self.deleted = 0
        self.local = (enrollment.VALID, make_cert())
        monkeypatch.setattr(node_module.storage, "load_keypair", lambda identity: ((3, 5), (3, 5)))
        monkeypatch.setattr(node_module.storage, "delete_certificate", self._delete)
        monkeypatch.setattr(node_module, "load_root", lambda path: {})
        monkeypatch.setattr(node_module, "load_config",
                            lambda identity: {"root_ca_cert": "root", "ca_url": "http://ca"})
        monkeypatch.setattr(node_module.enrollment, "local_status", lambda *a, **k: self.local)
        monkeypatch.setattr(node_module.enrollment, "ensure_certificate", self._ensure)
        monkeypatch.setattr(node_module.ca_client, "get_certificate", self._get_certificate)

    def _delete(self, identity):
        self.deleted += 1

    def _ensure(self, identity):
        self.ensure_calls += 1
        return make_cert()

    def _get_certificate(self, ca_url, identity):
        self.ca_calls += 1
        if isinstance(self.ca_answer, Exception):
            raise self.ca_answer
        return self.ca_answer


@pytest.fixture
def env(monkeypatch):
    return Env(monkeypatch)


@pytest.fixture
def node():
    n = Node("bob", FakeHub())
    n._last_revocation_check = float("-inf")  # the first poll checks with the CA straight away
    return n


def test_revoked_certificate_drops_sessions_and_enrolls_again(env, node):
    node.sessions.set(Session("alice", "DH", "CBC", b"k" * 16, b"m" * 32, True))
    env.ca_answer = (410, {"detail": "revoked", "reason": "revoked"})
    node.refresh()
    assert env.deleted == 1 and env.ensure_calls == 1
    assert node.hub.cert_states == ["VALID", "REVOKED", "VALID"]
    assert node.sessions.peers() == []
    assert ("alice", False) in node.hub.session_changes
    assert node.hub.errors == []


def test_certificate_still_valid_at_the_ca_changes_nothing(env, node):
    node.refresh()
    assert env.ca_calls == 1 and env.ensure_calls == 0 and env.deleted == 0


def test_expired_at_the_ca_is_not_a_revocation(env, node):
    env.ca_answer = (410, {"detail": "expired", "reason": "expired"})
    node.refresh()
    assert env.ensure_calls == 0 and env.deleted == 0


def test_the_ca_is_not_asked_on_every_poll(env, node):
    node.refresh()
    node.refresh()
    node.refresh()
    assert env.ca_calls == 1


def test_ca_that_is_down_is_ignored(env, node):
    env.ca_answer = CAUnavailableError("CA unreachable")
    node.refresh()
    assert env.ensure_calls == 0 and node.hub.errors == []


def test_poll_skips_its_certificate_check_while_the_renew_button_is_working(env, node, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow_renew(identity):
        started.set()
        release.wait(5)
        return make_cert()

    monkeypatch.setattr(node_module.enrollment, "renew_now", slow_renew)
    env.local = (enrollment.MISSING, None)  # without the lock the poll would enroll as well
    button = threading.Thread(target=node.renew)
    button.start()
    assert started.wait(5)
    node.refresh()
    assert env.ensure_calls == 0 and env.ca_calls == 0
    release.set()
    button.join(5)


def test_two_certificate_actions_never_overlap(env, node, monkeypatch):
    inside, peak, guard = [0], [0], threading.Lock()

    def slow_renew(identity):
        with guard:
            inside[0] += 1
            peak[0] = max(peak[0], inside[0])
        threading.Event().wait(0.1)
        with guard:
            inside[0] -= 1
        return make_cert()

    monkeypatch.setattr(node_module.enrollment, "renew_now", slow_renew)
    threads = [threading.Thread(target=node.renew) for _ in range(3)]
    [t.start() for t in threads]
    [t.join(5) for t in threads]
    assert peak[0] == 1

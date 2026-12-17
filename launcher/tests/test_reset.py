"""Member 6: enrollment tokens and POST /api/reset, run against temporary config/ and data/ folders."""

import json

import pytest
from fastapi.testclient import TestClient

from ca.config import load_config
from launcher import registry
from launcher.app import create_app
from launcher.processes import ProcessManager


@pytest.fixture
def project(tmp_path, monkeypatch):
    config, data = tmp_path / "config", tmp_path / "data"
    config.mkdir()
    data.mkdir()
    (data / ".gitkeep").touch()
    for name, value in {
        "CONFIG_DIR": config,
        "DATA_DIR": data,
        "LAUNCHER_FILE": config / "launcher.json",
        "USERS_FILE": config / "users.json",
        "CA_FILE": config / "ca.json",
        "TOKENS_FILE": config / "enrollment_tokens.json",
        "ROOT_CERT_SOURCE": data / "ca" / "root_ca.crt",
        "ROOT_CERT_TRUSTED": config / "root_ca.crt",
    }.items():
        monkeypatch.setattr(registry, name, value)
    monkeypatch.setattr(registry, "port_free", lambda port: True)
    registry.LAUNCHER_FILE.write_text(json.dumps({"port": 5000, "ca_port": 5001, "first_user_port": 5002}))
    registry.CA_FILE.write_text(json.dumps({"port": 5001, "cert_validity_seconds": 120}))
    return tmp_path


@pytest.fixture
def calls(monkeypatch):
    """Record process starts/stops instead of launching anything."""
    log = []
    monkeypatch.setattr(ProcessManager, "start", lambda self, key, *args: log.append(("start", key)))
    monkeypatch.setattr(ProcessManager, "stop_all", lambda self: log.append(("stop_all",)))
    return log


@pytest.fixture
def client(project, calls):
    return TestClient(create_app())  # no lifespan: nothing is started


def fill(client):
    client.post("/api/users", json={"name": "alice"})
    for path in ("ca/ca.key", "ca/root_ca.crt", "ca/issued/alice.crt", "alice/alice.key", "logs/ca.log"):
        file = registry.DATA_DIR / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("x")
    registry.sync_root_cert()


def names(folder):
    return sorted(p.name for p in folder.iterdir())


def user_token(name):
    return json.loads((registry.CONFIG_DIR / f"{name}.json").read_text())["enrollment_token"]


def test_ca_reads_the_tokens_the_launcher_writes(client):
    committed = registry.CA_FILE.read_text()
    client.post("/api/users", json={"name": "alice"})
    client.post("/api/users", json={"name": "bob"})
    assert load_config(registry.CA_FILE).enrollment_tokens == {
        "alice": user_token("alice"), "bob": user_token("bob")}
    client.delete("/api/users/alice")
    assert load_config(registry.CA_FILE).enrollment_tokens == {"bob": user_token("bob")}
    assert registry.CA_FILE.read_text() == committed  # the file shared through git never changes


def test_startup_rebuilds_tokens_from_the_registered_users(project, calls):
    registry.add_user("alice")
    registry.TOKENS_FILE.write_text(json.dumps({"stranger": "tok"}))
    with TestClient(create_app()):
        assert load_config(registry.CA_FILE).enrollment_tokens == {"alice": user_token("alice")}


def test_token_file_name_is_not_a_valid_user(client):
    assert client.post("/api/users", json={"name": "enrollment_tokens"}).status_code == 400


def test_reset_leaves_a_fresh_clone(client, calls):
    fill(client)
    calls.clear()
    assert client.post("/api/reset", json={"confirm": "reset"}).status_code == 200
    assert names(registry.DATA_DIR) == [".gitkeep"]
    assert names(registry.CONFIG_DIR) == ["ca.json", "launcher.json"]
    assert json.loads(registry.CA_FILE.read_text()) == {"port": 5001, "cert_validity_seconds": 120}
    assert calls == [("stop_all",), ("start", "ca")]


def test_same_name_can_be_added_after_reset(client):
    fill(client)
    client.post("/api/reset", json={"confirm": "reset"})
    assert client.post("/api/users", json={"name": "alice"}).status_code == 201


@pytest.mark.parametrize("body", [{}, {"confirm": "yes"}])
def test_reset_needs_confirmation(client, body):
    fill(client)
    assert client.post("/api/reset", json=body).status_code == 400
    assert (registry.DATA_DIR / "alice" / "alice.key").exists()


def test_reset_refuses_while_an_external_ca_runs(client, calls, monkeypatch):
    fill(client)
    calls.clear()
    monkeypatch.setattr(registry, "port_free", lambda port: port != 5001)
    response = client.post("/api/reset", json={"confirm": "reset"})
    assert response.status_code == 409
    assert ":5001" in response.json()["detail"]
    assert (registry.DATA_DIR / "ca" / "ca.key").exists()
    assert calls == []


def test_reset_does_not_follow_symlinks(client, project):
    outside = project / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x")
    (registry.DATA_DIR / "link").symlink_to(outside)
    client.post("/api/reset", json={"confirm": "reset"})
    assert (outside / "keep.txt").exists()
    assert names(registry.DATA_DIR) == [".gitkeep"]

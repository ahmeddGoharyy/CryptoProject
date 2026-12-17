"""Member 6: app server tests: user registry, control-panel API, user directory, child processes.

The registry's files are redirected to a temporary config/ and data/, and the ProcessManager is
replaced by a recorder, so no real CA or instance is started (except in the ProcessManager test,
which runs a tiny Python module).
"""

import json
import time

import pytest
from fastapi.testclient import TestClient

from launcher import app as launcher_app
from launcher import registry
from launcher.processes import ProcessManager
from pki import config as pki_config

PORTS = {"port": 55950, "ca_port": 55951, "first_user_port": 55952}


class FakeProcesses:
    def __init__(self, root, log_dir):
        self.running, self.log = {}, []

    def start(self, key, module, *args):
        self.log.append(("start", key, module, args))
        self.running[key] = True

    def stop(self, key):
        self.log.append(("stop", key))
        self.running.pop(key, None)

    def stop_all(self):
        for key in list(self.running):
            self.stop(key)

    def state(self, key):
        return "running" if key in self.running else "stopped"

    def log_tail(self, key, lines=20):
        return ""


@pytest.fixture
def setup(tmp_path, monkeypatch):
    config_dir, data_dir = tmp_path / "config", tmp_path / "data"
    config_dir.mkdir()
    (config_dir / "launcher.json").write_text(json.dumps(PORTS))
    (config_dir / "ca.json").write_text(json.dumps({"port": PORTS["ca_port"], "cert_validity_seconds": 300}))
    for name, value in {
        "CONFIG_DIR": config_dir, "DATA_DIR": data_dir,
        "LAUNCHER_FILE": config_dir / "launcher.json", "USERS_FILE": config_dir / "users.json",
        "CA_FILE": config_dir / "ca.json", "TOKENS_FILE": config_dir / "enrollment_tokens.json",
        "ROOT_CERT_SOURCE": data_dir / "ca" / "root_ca.crt",
        "ROOT_CERT_TRUSTED": config_dir / "root_ca.crt",
    }.items():
        monkeypatch.setattr(registry, name, value)
    procs = {}

    def make_procs(root, log_dir):
        procs["it"] = FakeProcesses(root, log_dir)
        return procs["it"]

    monkeypatch.setattr(launcher_app, "ProcessManager", make_procs)
    client = TestClient(launcher_app.create_app())
    return client, procs["it"], config_dir


def read(path):
    return json.loads(path.read_text())


# ---------------------------------------------------------------- adding and removing users


def test_add_user_writes_config_token_and_registry_then_starts_it(setup):
    client, procs, config_dir = setup
    r = client.post("/api/users", json={"name": "alice"})
    assert r.status_code == 201
    assert r.json() == {"name": "alice", "url": "http://127.0.0.1:55952"}

    user = read(config_dir / "alice.json")
    assert user["port"] == 55952
    assert user["ca_url"] == "http://127.0.0.1:55951"
    assert user["directory_url"] == "http://127.0.0.1:55950"
    assert read(config_dir / "enrollment_tokens.json")["alice"] == user["enrollment_token"]
    assert read(config_dir / "users.json") == [{"name": "alice", "port": 55952}]
    assert ("start", "user-alice", "messaging.main", ("--id", "alice")) in procs.log


def test_users_get_consecutive_ports_and_distinct_tokens(setup):
    client, _, config_dir = setup
    client.post("/api/users", json={"name": "alice"})
    client.post("/api/users", json={"name": "bob"})
    assert read(config_dir / "bob.json")["port"] == 55953
    assert read(config_dir / "alice.json")["enrollment_token"] != read(config_dir / "bob.json")["enrollment_token"]
    assert client.get("/api/users").json() == {"users": [
        {"name": "alice", "url": "http://127.0.0.1:55952"},
        {"name": "bob", "url": "http://127.0.0.1:55953"}]}


def test_written_config_is_what_the_instance_reads(setup, monkeypatch):
    client, _, config_dir = setup
    client.post("/api/users", json={"name": "alice"})
    monkeypatch.setattr(pki_config, "CONFIG_DIR", config_dir)
    config = pki_config.load_config("alice")
    assert config["identity"] == "alice" and config["port"] == 55952
    assert config["root_ca_cert"].name == "root_ca.crt"


@pytest.mark.parametrize("name,status", [
    ("a", 400),            # too short
    ("Alice!", 400),       # bad characters
    ("1alice", 400),       # must start with a letter
    ("ca", 400),           # reserved
])
def test_invalid_names_are_400(setup, name, status):
    client, procs, _ = setup
    assert client.post("/api/users", json={"name": name}).status_code == status
    assert procs.log == []


def test_duplicate_user_is_409(setup):
    client, _, _ = setup
    client.post("/api/users", json={"name": "alice"})
    assert client.post("/api/users", json={"name": "alice"}).status_code == 409


def test_malformed_body_is_400_not_422(setup):
    client, _, _ = setup
    assert client.post("/api/users", json={"nom": "alice"}).status_code == 400


def test_remove_user_stops_it_and_revokes_its_token(setup):
    client, procs, config_dir = setup
    client.post("/api/users", json={"name": "alice"})
    assert client.delete("/api/users/alice").status_code == 200
    assert ("stop", "user-alice") in procs.log
    assert not (config_dir / "alice.json").exists()
    assert "alice" not in read(config_dir / "enrollment_tokens.json")
    assert client.get("/api/users").json() == {"users": []}
    assert client.delete("/api/users/alice").status_code == 404


def test_start_and_stop_routes(setup):
    client, procs, _ = setup
    client.post("/api/users", json={"name": "alice"})
    assert client.post("/api/users/alice/stop").status_code == 200
    assert procs.state("user-alice") == "stopped"
    assert client.post("/api/users/alice/start").status_code == 200
    assert procs.state("user-alice") == "running"
    assert client.post("/api/users/nobody/start").status_code == 404
    assert client.post("/api/ca/start").status_code == 200
    assert ("start", "ca", "ca.server", ("--port", "55951")) in procs.log
    assert client.post("/api/ca/stop").status_code == 200


# ---------------------------------------------------------------- startup, status, root certificate


def test_startup_starts_ca_and_every_user_and_shutdown_stops_them(setup):
    client, procs, config_dir = setup
    (config_dir / "users.json").write_text(json.dumps([{"name": "alice", "port": 55952}]))
    with client:
        assert procs.state("ca") == "running"
        assert procs.state("user-alice") == "running"
    assert procs.running == {}


def test_status_reports_processes_and_health(setup):
    client, _, _ = setup
    client.post("/api/users", json={"name": "alice"})
    status = client.get("/api/status").json()
    assert status["port"] == 55950 and status["first_user_port"] == 55952
    assert status["root_cert_trusted"] is False
    assert status["ca"]["port"] == 55951 and status["ca"]["online"] is False
    assert status["users"][0]["name"] == "alice"
    assert status["users"][0]["process"] == "running"  # started, but nothing answers /health here
    assert status["users"][0]["online"] is False


def test_root_certificate_is_copied_locally(setup):
    registry.ROOT_CERT_SOURCE.parent.mkdir(parents=True)
    assert registry.sync_root_cert() is False
    registry.ROOT_CERT_SOURCE.write_bytes(b"-----BEGIN CERTIFICATE-----\nroot\n")
    assert registry.sync_root_cert() is True
    assert registry.ROOT_CERT_TRUSTED.read_bytes() == registry.ROOT_CERT_SOURCE.read_bytes()


def test_control_panel_page_is_served(setup):
    client, _, _ = setup
    r = client.get("/")
    assert r.status_code == 200 and "<html" in r.text.lower()


# ---------------------------------------------------------------- real child processes


def test_process_manager_runs_logs_and_reports_exit(tmp_path):
    procs = ProcessManager(tmp_path, tmp_path / "logs")
    procs.start("zen", "this")  # `python -m this` prints the Zen of Python and exits
    deadline = time.time() + 10
    while procs.state("zen") == "running":
        assert time.time() < deadline
        time.sleep(0.05)
    assert procs.state("zen") == "exited (0)"
    assert "Beautiful is better than ugly" in procs.log_tail("zen")
    procs.stop("zen")
    assert procs.state("zen") == "stopped"

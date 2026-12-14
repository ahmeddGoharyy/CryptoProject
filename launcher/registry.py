"""Member 6: user registry for the app server.

Adding a user writes three things:
    config/users.json      registry: [{"name", "port"}]   (the directory instances read)
    config/<name>.json     the instance's own settings, including its enrollment token
    config/ca.json         the token under "enrollment_tokens", which the CA re-reads on each /enroll
"""

import json
import re
import secrets
import shutil
import socket
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DATA_DIR = ROOT / "data"
LAUNCHER_FILE = CONFIG_DIR / "launcher.json"
USERS_FILE = CONFIG_DIR / "users.json"
CA_FILE = CONFIG_DIR / "ca.json"
ROOT_CERT_SOURCE = DATA_DIR / "ca" / "root_ca.crt"
ROOT_CERT_TRUSTED = CONFIG_DIR / "root_ca.crt"

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,19}$")
RESERVED_NAMES = {"ca", "launcher", "admin", "users", "root"}

_lock = threading.Lock()


class RegistryError(ValueError):
    pass


def _read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def _write(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def load_settings():
    return _read(LAUNCHER_FILE, {"port": 5000, "ca_port": 5001, "first_user_port": 5002})


def base_url(port):
    return f"http://localhost:{port}"


def list_users():
    with _lock:
        return _read(USERS_FILE, [])


def _port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _next_port(settings, users):
    taken = {settings["port"], settings["ca_port"]} | {u["port"] for u in users}
    port = settings["first_user_port"]
    while port in taken or not _port_free(port):
        port += 1
    return port


def add_user(name):
    name = name.strip().lower()
    if not NAME_RE.match(name):
        raise RegistryError("Name must be 2-20 characters: lowercase letters, digits, '-' or '_', starting with a letter.")
    if name in RESERVED_NAMES:
        raise RegistryError(f"'{name}' is reserved.")

    settings = load_settings()
    with _lock:
        users = _read(USERS_FILE, [])
        if any(u["name"] == name for u in users):
            raise RegistryError(f"User '{name}' already exists.")
        user = {"name": name, "port": _next_port(settings, users)}
        token = secrets.token_urlsafe(16)

        _write(CONFIG_DIR / f"{name}.json", {
            "identity": name,
            "port": user["port"],
            "ca_url": base_url(settings["ca_port"]),
            "directory_url": base_url(settings["port"]),
            "enrollment_token": token,
            "root_ca_cert": "config/root_ca.crt",
        })
        ca = _read(CA_FILE, {})
        ca.setdefault("enrollment_tokens", {})[name] = token
        _write(CA_FILE, ca)
        _write(USERS_FILE, users + [user])
    return user


def remove_user(name):
    """Unregister a user and revoke its enrollment token. Its keys in data/<name>/ are kept."""
    with _lock:
        users = _read(USERS_FILE, [])
        if not any(u["name"] == name for u in users):
            raise RegistryError(f"No user named '{name}'.")
        _write(USERS_FILE, [u for u in users if u["name"] != name])
        ca = _read(CA_FILE, {})
        ca.get("enrollment_tokens", {}).pop(name, None)
        _write(CA_FILE, ca)
        (CONFIG_DIR / f"{name}.json").unlink(missing_ok=True)


def sync_root_cert():
    """Copy the CA's root certificate into config/ (local trusted setup, never over the network).

    Returns True when the trusted copy is present.
    """
    if not ROOT_CERT_SOURCE.exists():
        return ROOT_CERT_TRUSTED.exists()
    data = ROOT_CERT_SOURCE.read_bytes()
    if not ROOT_CERT_TRUSTED.exists() or ROOT_CERT_TRUSTED.read_bytes() != data:
        shutil.copyfile(ROOT_CERT_SOURCE, ROOT_CERT_TRUSTED)
    return True

# Users and settings on disk: config/users.json, config/<name>.json, config/enrollment_tokens.json, and the root certificate copy.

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
TOKENS_FILE = CONFIG_DIR / "enrollment_tokens.json"
ROOT_CERT_SOURCE = DATA_DIR / "ca" / "root_ca.crt"
# Instances trust only this local copy of the root; it never travels over the network.
ROOT_CERT_TRUSTED = CONFIG_DIR / "root_ca.crt"

# User names: 2-20 characters, lowercase, starting with a letter.
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,19}$")
RESERVED_NAMES = {"ca", "launcher", "admin", "users", "root", "enrollment_tokens"}

# Stops two requests from reading and rewriting the same JSON files at once.
_lock = threading.Lock()


class RegistryError(ValueError):
    pass


def _read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def _write(path, data):
    """Write to a temporary file first and then rename it, so a file is never left half-written."""
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def load_settings():
    """Ports from config/launcher.json (defaults 55550, 55551, 55552)."""
    return _read(LAUNCHER_FILE, {"port": 55550, "ca_port": 55551, "first_user_port": 55552})


def base_url(port):
    """Always 127.0.0.1, never "localhost"."""
    return f"http://127.0.0.1:{port}"


def list_users():
    """Registered users: [{"name", "port"}, ...]."""
    with _lock:
        return _read(USERS_FILE, [])


def port_free(port):
    """True if nothing is listening on the port yet."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _next_port(settings, users):
    """First free port from first_user_port upwards."""
    taken = {settings["port"], settings["ca_port"]} | {u["port"] for u in users}
    port = settings["first_user_port"]
    while port in taken or not port_free(port):
        port += 1
    return port


def add_user(name):
    """Register a user: give it a port, write its config, and authorize it at the CA with a fresh token."""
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
        # Random enrollment token: the user's one secret for asking the CA for certificates.
        token = secrets.token_urlsafe(16)

        _write(CONFIG_DIR / f"{name}.json", {
            "identity": name,
            "port": user["port"],
            "ca_url": base_url(settings["ca_port"]),
            "directory_url": base_url(settings["port"]),
            "enrollment_token": token,
            "root_ca_cert": "config/root_ca.crt",
        })
        _write(TOKENS_FILE, {**_read(TOKENS_FILE, {}), name: token})
        _write(USERS_FILE, users + [user])
    return user


def remove_user(name):
    """Unregister a user and withdraw its enrollment token."""
    with _lock:
        users = _read(USERS_FILE, [])
        if not any(u["name"] == name for u in users):
            raise RegistryError(f"No user named '{name}'.")
        _write(USERS_FILE, [u for u in users if u["name"] != name])
        tokens = _read(TOKENS_FILE, {})
        tokens.pop(name, None)
        _write(TOKENS_FILE, tokens)
        (CONFIG_DIR / f"{name}.json").unlink(missing_ok=True)


def rebuild_tokens():
    """Rebuild enrollment_tokens.json from the users' own config files; run at every launcher start."""
    with _lock:
        tokens = {}
        for user in _read(USERS_FILE, []):
            token = _read(CONFIG_DIR / f"{user['name']}.json", {}).get("enrollment_token")
            if token:
                tokens[user["name"]] = token
        _write(TOKENS_FILE, tokens)


def reset():
    """Delete everything generated at run time (data/, user configs, tokens, root copy), keeping only the committed config."""
    with _lock:
        for path in DATA_DIR.iterdir() if DATA_DIR.exists() else ():
            if path.name == ".gitkeep":
                continue
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        for path in CONFIG_DIR.glob("*.json"):
            if path not in (LAUNCHER_FILE, CA_FILE):
                path.unlink()
        ROOT_CERT_TRUSTED.unlink(missing_ok=True)


def sync_root_cert():
    """Copy data/ca/root_ca.crt to config/root_ca.crt when it is new or has changed."""
    with _lock:
        if not ROOT_CERT_SOURCE.exists():
            return ROOT_CERT_TRUSTED.exists()
        data = ROOT_CERT_SOURCE.read_bytes()
        if not ROOT_CERT_TRUSTED.exists() or ROOT_CERT_TRUSTED.read_bytes() != data:
            shutil.copyfile(ROOT_CERT_SOURCE, ROOT_CERT_TRUSTED)
        return True

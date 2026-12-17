"""Member 6: user registry for the app server.

Adding a user writes three things:
    config/users.json              registry: [{"name", "port"}]   (the directory instances read)
    config/<name>.json             the instance's own settings, including its enrollment token
    config/enrollment_tokens.json  {name: token}, which the CA re-reads on each /enroll
None of them is committed: every machine has its own users. config/ca.json is never written here.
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
TOKENS_FILE = CONFIG_DIR / "enrollment_tokens.json"
ROOT_CERT_SOURCE = DATA_DIR / "ca" / "root_ca.crt"
ROOT_CERT_TRUSTED = CONFIG_DIR / "root_ca.crt"

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,19}$")
RESERVED_NAMES = {"ca", "launcher", "admin", "users", "root", "enrollment_tokens"}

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
    return _read(LAUNCHER_FILE, {"port": 55550, "ca_port": 55551, "first_user_port": 55552})


def base_url(port):
    # 127.0.0.1, not "localhost": our servers listen on IPv4 only, and "localhost" may resolve to IPv6
    # ::1 first and reach another program on the same port (on macOS, AirPlay Receiver uses 5000).
    return f"http://127.0.0.1:{port}"


def list_users():
    with _lock:
        return _read(USERS_FILE, [])


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _next_port(settings, users):
    taken = {settings["port"], settings["ca_port"]} | {u["port"] for u in users}
    port = settings["first_user_port"]
    while port in taken or not port_free(port):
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
        _write(TOKENS_FILE, {**_read(TOKENS_FILE, {}), name: token})
        _write(USERS_FILE, users + [user])
    return user


def remove_user(name):
    """Unregister a user and revoke its enrollment token. Its keys in data/<name>/ are kept."""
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
    """Write enrollment_tokens.json from the registered users' own configs.

    Called at startup, so the CA always knows exactly the users of this machine. It also covers
    users created when the tokens were still kept in config/ca.json.
    """
    with _lock:
        tokens = {}
        for user in _read(USERS_FILE, []):
            token = _read(CONFIG_DIR / f"{user['name']}.json", {}).get("enrollment_token")
            if token:
                tokens[user["name"]] = token
        _write(TOKENS_FILE, tokens)


def reset():
    """Delete everything generated at runtime, leaving only what a fresh clone has.

    Removes data/ (all keys, certificates, logs), every per-user config, users.json, the
    enrollment tokens and the trusted root copy. The committed config/launcher.json and
    config/ca.json are kept. Stop the CA and all instances before calling this.
    """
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
    """Copy the CA's root certificate into config/ (local trusted setup, never over the network).

    Returns True when the trusted copy is present.
    """
    with _lock:  # so a reset never races with a copy of the old root
        if not ROOT_CERT_SOURCE.exists():
            return ROOT_CERT_TRUSTED.exists()
        data = ROOT_CERT_SOURCE.read_bytes()
        if not ROOT_CERT_TRUSTED.exists() or ROOT_CERT_TRUSTED.read_bytes() != data:
            shutil.copyfile(ROOT_CERT_SOURCE, ROOT_CERT_TRUSTED)
        return True

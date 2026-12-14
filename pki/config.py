"""Member 5: load instance settings from config/<identity>.json (port, CA URL, token, root cert path).

The app server writes that file when the user is added. `activate(identity)` is called once at
startup so that fetch_and_verify(peer_id) knows which instance it runs in (CA URL, trusted root).
"""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"

REQUIRED_KEYS = ("identity", "port", "ca_url", "enrollment_token", "root_ca_cert")

_active = None


def load_config(identity: str) -> dict:
    """Read config/<identity>.json. `root_ca_cert` is resolved to an absolute Path.

    Raises FileNotFoundError if the user was never added, ValueError if the file is incomplete.
    """
    path = CONFIG_DIR / f"{identity}.json"
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    missing = [k for k in REQUIRED_KEYS if k not in raw]
    if missing:
        raise ValueError(f"{path} is missing {', '.join(missing)}")
    if raw["identity"] != identity:
        raise ValueError(f"{path} belongs to {raw['identity']!r}, not {identity!r}")
    root = Path(raw["root_ca_cert"])
    return {**raw, "ca_url": raw["ca_url"].rstrip("/"),
            "root_ca_cert": root if root.is_absolute() else PROJECT_ROOT / root}


def activate(identity: str) -> dict:
    """Load and remember this instance's config. Returns it."""
    global _active
    _active = load_config(identity)
    return _active


def active() -> dict:
    if _active is None:
        raise RuntimeError("pki.config.activate(identity) has not been called")
    return _active

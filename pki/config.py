"""Member 5: load instance settings from config/<identity>.json (port, CA URL, token, root cert path).

The app server (launcher/registry.py) writes this file when a user is added:
    {"identity", "port", "ca_url", "directory_url", "enrollment_token", "root_ca_cert"}
"root_ca_cert" is relative to the project root unless it is absolute. That file is the trusted
initial configuration: a local copy of the CA's root certificate, never downloaded.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"  # tests point this at a temporary folder

REQUIRED_KEYS = ("identity", "port", "ca_url", "enrollment_token", "root_ca_cert")
DEFAULT_RSA_BITS = 2048


class ConfigError(Exception):
    """The instance's config file is missing or incomplete."""


def load_config(identity: str) -> dict:
    path = Path(CONFIG_DIR) / f"{identity}.json"
    if not path.exists():
        raise ConfigError(f"{path} not found. Add the user from the app server first.")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from None
    missing = [key for key in REQUIRED_KEYS if key not in config]
    if missing:
        raise ConfigError(f"{path} is missing {', '.join(missing)}")
    if config["identity"] != identity:
        raise ConfigError(f"{path} belongs to {config['identity']!r}, not {identity!r}")

    root_cert = Path(config["root_ca_cert"])
    config["root_ca_cert"] = root_cert if root_cert.is_absolute() else ROOT / root_cert
    for key in ("ca_url", "directory_url"):
        if config.get(key):
            # Configs written before the switch to 127.0.0.1 still say "localhost"; see launcher/registry.py.
            config[key] = config[key].rstrip("/").replace("://localhost:", "://127.0.0.1:")
    config.setdefault("rsa_bits", DEFAULT_RSA_BITS)
    return config

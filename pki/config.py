# Reads an instance's settings from config/<identity>.json (written by the launcher when the user is added).

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"

# The file must contain at least these keys.
REQUIRED_KEYS = ("identity", "port", "ca_url", "enrollment_token", "root_ca_cert")
DEFAULT_RSA_BITS = 2048


class ConfigError(Exception):
    pass


def load_config(identity: str) -> dict:
    """Load and check the config of one identity, and resolve the root certificate path."""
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
    # Always use 127.0.0.1: on macOS "localhost" can reach the AirPlay service instead.
    for key in ("ca_url", "directory_url"):
        if config.get(key):
            config[key] = config[key].rstrip("/").replace("://localhost:", "://127.0.0.1:")
    config.setdefault("rsa_bits", DEFAULT_RSA_BITS)
    return config

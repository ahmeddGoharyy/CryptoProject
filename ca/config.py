"""Member 4: load the CA settings from config/ca.json and the tokens from enrollment_tokens.json.

The tokens are in a file of their own because ca.json is committed and they are not: each machine
has its own users. The app server writes that file; it lies next to ca.json.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "ca.json"
TOKENS_FILENAME = "enrollment_tokens.json"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "ca"


@dataclass(frozen=True)
class CAConfig:
    port: int = 55551
    cert_validity_seconds: int = 300
    enrollment_tokens: dict = field(default_factory=dict)  # identity -> token
    root_subject: str = "Project Root CA"
    root_validity_days: int = 3650
    key_bits: int = 2048


def load_config(path=None) -> CAConfig:
    """Read the CA settings. Missing optional values fall back to the defaults above, and a
    missing token file means no user has been added yet."""
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    try:
        tokens = json.loads(path.with_name(TOKENS_FILENAME).read_text(encoding="utf-8"))
    except FileNotFoundError:
        tokens = {}
    if not isinstance(tokens, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in tokens.items()
    ):
        raise ValueError("enrollment_tokens.json must map identity -> token (strings)")
    defaults = CAConfig()
    return CAConfig(
        port=int(raw.get("port", defaults.port)),
        cert_validity_seconds=int(raw.get("cert_validity_seconds", defaults.cert_validity_seconds)),
        enrollment_tokens=dict(tokens),
        root_subject=str(raw.get("root_subject", defaults.root_subject)),
        root_validity_days=int(raw.get("root_validity_days", defaults.root_validity_days)),
        key_bits=int(raw.get("key_bits", defaults.key_bits)),
    )

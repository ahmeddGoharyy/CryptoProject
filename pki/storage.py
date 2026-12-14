"""Member 5: local key/cert storage under data/<identity>/. The private key never leaves the instance.

    data/<identity>/<identity>.key   {"n", "e", "d"} as hex, readable by the owner only
    data/<identity>/<identity>.crt   latest certificate issued by the CA (PEM)
"""

import json
import os
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"

# Identities become folder and file names.
_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _folder(identity: str) -> Path:
    if not _IDENTITY_RE.fullmatch(identity or ""):
        raise ValueError(f"invalid identity: {identity!r}")
    return DATA_DIR / identity


def _write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    tmp.replace(path)


def load_keypair(identity: str):
    """Return (pub, priv) with pub=(n, e), priv=(n, d), or None if no key is stored yet."""
    path = _folder(identity) / f"{identity}.key"
    if not path.exists():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    n, e, d = (int(raw[k], 16) for k in ("n", "e", "d"))
    return (n, e), (n, d)


def save_keypair(identity: str, pub, priv) -> None:
    n, e = pub
    _, d = priv
    data = json.dumps({"n": hex(n), "e": hex(e), "d": hex(d)}).encode()
    _write_atomic(_folder(identity) / f"{identity}.key", data, mode=0o600)


def load_certificate(identity: str):
    """Return the stored certificate PEM bytes, or None."""
    path = _folder(identity) / f"{identity}.crt"
    return path.read_bytes() if path.exists() else None


def save_certificate(identity: str, cert_pem: bytes) -> None:
    _write_atomic(_folder(identity) / f"{identity}.crt", cert_pem)

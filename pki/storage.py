"""Member 5: local key/cert storage under data/<identity>/. The private key never leaves the instance.

    data/<identity>/<identity>.key   RSA key pair as JSON hex {e, p, q, d}, file mode 0600
    data/<identity>/<identity>.crt   PEM certificate issued by the CA
"""

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"  # tests point this at a temporary folder

_IDENTITY_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$")


def _folder(identity: str) -> Path:
    if not _IDENTITY_RE.match(identity):
        raise ValueError(f"unsupported identity {identity!r}")
    return Path(DATA_DIR) / identity


def key_path(identity: str) -> Path:
    return _folder(identity) / f"{identity}.key"


def cert_path(identity: str) -> Path:
    return _folder(identity) / f"{identity}.crt"


def _write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)  # 0600 for the private key: only this user can read it


def load_keypair(identity: str):
    """Return (pub, priv) = ((n, e), (p, q, d)), or None when no key has been generated yet."""
    path = key_path(identity)
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        e, p, q, d = (int(raw[k], 16) for k in ("e", "p", "q", "d"))
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{path} is not a valid key file: {exc}") from None
    return (p * q, e), (p, q, d)


def save_keypair(identity: str, pub, priv) -> None:
    n, e = pub
    p, q, d = priv
    if p * q != n:
        raise ValueError("private key does not match public key")
    data = json.dumps({"e": hex(e), "p": hex(p), "q": hex(q), "d": hex(d)}).encode()
    _write(key_path(identity), data, 0o600)


def load_certificate(identity: str):
    """Return the stored PEM certificate (bytes), or None."""
    path = cert_path(identity)
    return path.read_bytes() if path.exists() else None


def save_certificate(identity: str, cert_pem: bytes) -> None:
    _write(cert_path(identity), bytes(cert_pem), 0o644)


def delete_keypair(identity: str) -> None:
    """Forget the key pair (after the CA revoked it); a new one is generated on the next enrollment."""
    key_path(identity).unlink(missing_ok=True)


def delete_certificate(identity: str) -> None:
    cert_path(identity).unlink(missing_ok=True)

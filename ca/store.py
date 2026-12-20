# Issued certificates on disk: one file per identity in data/ca/issued/<identity>.crt.

import re
from pathlib import Path

from ca.config import DEFAULT_DATA_DIR

DEFAULT_ISSUED_DIR = DEFAULT_DATA_DIR / "issued"

# Letters, digits, '_', '.', '-'; at most 64 characters and no leading dot, so a name can never point outside the folder.
_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def is_valid_identity(identity: str) -> bool:
    """True if the name is safe to use as a file name."""
    return isinstance(identity, str) and _IDENTITY_RE.fullmatch(identity) is not None


def _path_for(identity: str, base_dir) -> Path:
    if not is_valid_identity(identity):
        raise ValueError(f"invalid identity: {identity!r}")
    return Path(base_dir) / f"{identity}.crt"


def save_certificate(identity: str, cert_pem: bytes, base_dir=DEFAULT_ISSUED_DIR) -> None:
    """Store (or replace) the current certificate of an identity."""
    path = _path_for(identity, base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert_pem)


def get_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bytes:
    """Return the stored PEM certificate. Raises KeyError if there is none."""
    try:
        path = _path_for(identity, base_dir)
    except ValueError:
        raise KeyError(identity) from None
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise KeyError(identity) from None


def has_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bool:
    """True if the identity has a stored certificate."""
    try:
        get_certificate(identity, base_dir)
    except KeyError:
        return False
    return True


def delete_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> None:
    """Remove the identity's certificate (used when it is revoked)."""
    _path_for(identity, base_dir).unlink(missing_ok=True)


def list_certificates(base_dir=DEFAULT_ISSUED_DIR) -> dict:
    """Return {identity: PEM} for every stored certificate."""
    folder = Path(base_dir)
    if not folder.is_dir():
        return {}
    out = {}
    for path in sorted(folder.glob("*.crt")):
        identity = path.stem
        if is_valid_identity(identity):
            out[identity] = path.read_bytes()
    return out

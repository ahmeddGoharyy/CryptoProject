"""Member 4: store of issued certificates (data/ca/issued/<identity>.crt)."""

import re
from pathlib import Path

from ca.config import DEFAULT_DATA_DIR

DEFAULT_ISSUED_DIR = DEFAULT_DATA_DIR / "issued"

# Identities become file names, so only a safe character set is allowed.
_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def is_valid_identity(identity: str) -> bool:
    return isinstance(identity, str) and _IDENTITY_RE.fullmatch(identity) is not None


def _path_for(identity: str, base_dir) -> Path:
    if not is_valid_identity(identity):
        raise ValueError(f"invalid identity: {identity!r}")
    return Path(base_dir) / f"{identity}.crt"


def save_certificate(identity: str, cert_pem: bytes, base_dir=DEFAULT_ISSUED_DIR) -> None:
    """Store (or overwrite) the latest certificate issued to `identity`."""
    path = _path_for(identity, base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".crt.tmp")
    tmp.write_bytes(cert_pem)
    tmp.replace(path)  # atomic: a reader never sees a half-written file


def get_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bytes:
    """Return the stored certificate. Raises KeyError if none exists for `identity`."""
    try:
        path = _path_for(identity, base_dir)
    except ValueError:
        raise KeyError(identity) from None
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise KeyError(identity) from None


def has_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bool:
    try:
        get_certificate(identity, base_dir)
    except KeyError:
        return False
    return True

import re
from pathlib import Path

from ca.config import DEFAULT_DATA_DIR

DEFAULT_ISSUED_DIR = DEFAULT_DATA_DIR / "issued"

# The name rule. ^ start. First character: a letter or digit (so no leading dot). Then 0 to 63 more characters from letters, digits, _, ., -. $ end. Total at most 64.
_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# Prevent Path Traversal


# Returns True only if the name is a string and matches the rule. fullmatch means the whole name must match.
def is_valid_identity(identity: str) -> bool:
    return isinstance(identity, str) and _IDENTITY_RE.fullmatch(identity) is not None

# Builds File Path
def _path_for(identity: str, base_dir) -> Path:
    if not is_valid_identity(identity):
        raise ValueError(f"invalid identity: {identity!r}")
    return Path(base_dir) / f"{identity}.crt"


def save_certificate(identity: str, cert_pem: bytes, base_dir=DEFAULT_ISSUED_DIR) -> None:
    path = _path_for(identity, base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert_pem)

# Returns the stored certificate. A bad name → KeyError. A missing file → KeyError too. So the caller sees one kind of error: "not found".
def get_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bytes:
    try:
        path = _path_for(identity, base_dir)
    except ValueError:
        raise KeyError(identity) from None
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise KeyError(identity) from None

# True if the identity has a stored certificate.
def has_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> bool:
    try:
        get_certificate(identity, base_dir)
    except KeyError:
        return False
    return True


def delete_certificate(identity: str, base_dir=DEFAULT_ISSUED_DIR) -> None:
    _path_for(identity, base_dir).unlink(missing_ok=True)

# Return {identity: PEM} for every stored certificate.
def list_certificates(base_dir=DEFAULT_ISSUED_DIR) -> dict:
    folder = Path(base_dir)
    if not folder.is_dir():
        return {}
    out = {}
    for path in sorted(folder.glob("*.crt")):
        identity = path.stem
        if is_valid_identity(identity):
            out[identity] = path.read_bytes()
    return out

"""Member 5: fetch a peer certificate from the CA and verify it.

Checks, in this order (Architecture.md 9 and 15): CA signature (with the trusted root from
config/root_ca.crt, never from the network) -> validity dates -> subject == expected identity.
Any failure raises CertError and the caller aborts the handshake.
"""

from datetime import datetime, timezone

from common import x509_codec
from common.errors import CertError
from common.steps import emit
from pki import ca_client
from pki.config import load_config
from rsa_dh.rsa import rsa_verify


def _now() -> datetime:
    """Current UTC time. Tests replace this to move the clock."""
    return datetime.now(timezone.utc)


def short_hex(n: int, digits: int = 16) -> str:
    text = f"{n:x}"
    return f"0x{text[:digits]}…" if len(text) > digits else f"0x{text}"


def load_root(root_path) -> dict:
    """Read and check the trusted root certificate that the app server copied into config/."""
    try:
        root_pem = open(root_path, "rb").read()
    except OSError:
        raise CertError(f"trusted root certificate {root_path} is missing; start the CA from the app server") from None
    try:
        root = x509_codec.parse_certificate(root_pem)
    except ValueError as exc:
        raise CertError(f"trusted root certificate is unreadable: {exc}") from None
    if root["subject"] != root["issuer"] or not rsa_verify(root["rsa_pub"], root["tbs"], root["signature"]):
        raise CertError("trusted root certificate is not a valid self-signed certificate")
    return root


def verify_certificate(cert_pem: bytes, expected_subject: str, root: dict, now: datetime = None) -> dict:
    """Run the three checks on a PEM certificate and return the parsed certificate.

    Each passing check is reported to the GUI; the first failing one raises CertError.
    """
    now = now or _now()
    try:
        cert = x509_codec.parse_certificate(cert_pem)
    except ValueError as exc:
        raise CertError(f"certificate for {expected_subject} is malformed: {exc}") from None

    # 1. CA signature (and the certificate must claim our root as its issuer).
    if cert["issuer"] != root["subject"]:
        raise CertError(f"certificate for {expected_subject} was issued by {cert['issuer']!r}, not our CA")
    if not rsa_verify(root["rsa_pub"], cert["tbs"], cert["signature"]):
        raise CertError(f"certificate for {expected_subject} has an invalid CA signature")
    emit("CERT", f"CA signature OK ({cert['subject']})", f"RSA-SHA256 verified with root CN={root['subject']}")

    # 2. Validity period.
    if now < cert["not_before"]:
        raise CertError(f"certificate for {expected_subject} is not valid until {cert['not_before'].isoformat()}")
    if now >= cert["not_after"]:
        raise CertError(f"certificate for {expected_subject} expired at {cert['not_after'].isoformat()}")
    emit("CERT", f"Validity dates OK ({cert['subject']})",
         f"{cert['not_before'].isoformat()} → {cert['not_after'].isoformat()}")

    # 3. Identity.
    if cert["subject"] != expected_subject:
        raise CertError(f"certificate subject is {cert['subject']!r}, expected {expected_subject!r}")
    emit("CERT", f"Subject matches {expected_subject}", f"CN={cert['subject']}, serial {cert['serial']}")
    return cert


def fetch_and_verify(identity: str, peer_id: str):
    """Fetch peer_id's certificate from the CA, verify it and return the peer's RSA public key (n, e).

    `identity` is this instance (whose config gives the CA URL and trusted root).
    Raises CertError on any verification failure, CAUnavailableError when the CA is offline.
    """
    config = load_config(identity)
    root = load_root(config["root_ca_cert"])

    status, body = ca_client.get_certificate(config["ca_url"], peer_id)
    if status == 404:
        raise CertError(f"the CA has no certificate for {peer_id}")
    if status == 410:
        why = "was revoked" if body.get("reason") == "revoked" else "has expired"
        raise CertError(f"the CA reports that {peer_id}'s certificate {why}")
    if status != 200 or not isinstance(body.get("certificate"), str):
        raise CertError(f"could not fetch {peer_id}'s certificate (HTTP {status}) {ca_client.detail(body)}".strip())
    emit("CERT", f"Fetched {peer_id}'s certificate from the CA", f"GET /certificate/{peer_id}")

    cert = verify_certificate(body["certificate"].encode("ascii", "replace"), peer_id, root)
    emit("CERT", f"{peer_id}'s RSA public key extracted", f"n = {short_hex(cert['rsa_pub'][0])}, e = {cert['rsa_pub'][1]}")
    return cert["rsa_pub"]

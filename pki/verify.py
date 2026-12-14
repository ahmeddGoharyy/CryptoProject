"""Member 5: fetch a peer certificate from the CA and verify it.

Checks, in this order (Architecture.md §15): CA signature + issuer, validity dates, subject.
The trusted root is read only from the local file in config/ (never from the network).
"""

from datetime import datetime, timezone

from common import steps, x509_codec
from common.errors import CertError
from pki import ca_client, config
from rsa_dh.rsa import rsa_verify


def _now() -> datetime:
    return datetime.now(timezone.utc)


def short_hex(n: int) -> str:
    h = f"{n:x}"
    return f"0x{h[:8]}…{h[-4:]}" if len(h) > 14 else f"0x{h}"


def load_root(cfg: dict) -> dict:
    """Parse the trusted root certificate from config/root_ca.crt."""
    path = cfg["root_ca_cert"]
    try:
        return x509_codec.parse_certificate(path.read_bytes())
    except FileNotFoundError:
        raise CertError(f"trusted root certificate not installed at {path}") from None
    except ValueError as exc:
        raise CertError(f"trusted root certificate is unreadable: {exc}") from None


def verify_certificate(cert_pem: bytes, expected_subject: str, root: dict) -> dict:
    """Run the three checks and return the parsed certificate. Raises CertError on any failure."""
    try:
        cert = x509_codec.parse_certificate(cert_pem)
    except ValueError as exc:
        raise CertError(f"certificate for {expected_subject!r} is malformed: {exc}") from None

    if cert["issuer"] != root["subject"] or not rsa_verify(root["rsa_pub"], cert["tbs"], cert["signature"]):
        steps.emit("ERROR", "Certificate signature invalid", f"CN={cert['subject']} not signed by CN={root['subject']}")
        raise CertError(f"certificate for {expected_subject!r} is not signed by the trusted CA")
    steps.emit("CERT", "Signature OK", f"CN={cert['subject']} signed by CN={root['subject']}")

    now = _now()
    if not cert["not_before"] <= now < cert["not_after"]:
        steps.emit("ERROR", "Certificate outside its validity period",
                   f"valid {cert['not_before']:%H:%M:%S} to {cert['not_after']:%H:%M:%S} UTC")
        raise CertError(f"certificate for {expected_subject!r} is expired or not yet valid")
    steps.emit("CERT", "Validity OK", f"valid until {cert['not_after']:%H:%M:%S} UTC")

    if cert["subject"] != expected_subject:
        steps.emit("ERROR", "Wrong identity", f"expected CN={expected_subject}, got CN={cert['subject']}")
        raise CertError(f"certificate is for {cert['subject']!r}, not {expected_subject!r}")
    steps.emit("CERT", "Identity OK", f"subject CN={cert['subject']}")
    return cert


def fetch_and_verify(peer_id: str):
    """Check CA signature -> validity dates -> subject == peer_id. Return peer RSA pub.

    Raises common.errors.CertError on any failure (CAUnavailableError if the CA is down).
    """
    cfg = config.active()
    root = load_root(cfg)
    try:
        cert_pem = ca_client.fetch_certificate(cfg["ca_url"], peer_id)
    except ca_client.CARejected as exc:
        steps.emit("ERROR", f"GET /certificate/{peer_id} → {exc.status}", exc.detail)
        raise CertError(f"CA has no valid certificate for {peer_id!r} ({exc.status}: {exc.detail})") from None
    steps.emit("CERT", f"GET /certificate/{peer_id} → 200", "certificate received from the CA")

    cert = verify_certificate(cert_pem, peer_id, root)
    steps.emit("CERT", "Peer public key extracted", f"n = {short_hex(cert['rsa_pub'][0])}, e = {cert['rsa_pub'][1]}")
    return cert["rsa_pub"]

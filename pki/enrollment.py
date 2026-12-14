"""Member 5: startup certificate check: enroll if missing, renew if expired.

ensure_certificate is cheap when the stored certificate is still valid (no network call), so the
instance can call it periodically to renew automatically after the 300 s certificates expire.
"""

from common import steps, x509_codec
from common.errors import EnrollmentError
from pki import ca_client, config, storage, verify
from rsa_dh.rsa import rsa_generate_keypair

KEY_BITS = 2048

_announced = set()  # identities whose loaded key was already reported to the GUI


def _keypair(identity: str):
    keys = storage.load_keypair(identity)
    if keys is None:
        steps.emit("KEYGEN", f"Generating RSA-{KEY_BITS} key pair", "first run, no key in data/")
        pub, priv = rsa_generate_keypair(KEY_BITS)
        storage.save_keypair(identity, pub, priv)
        steps.emit("KEYGEN", "RSA key pair generated",
                   f"n = {verify.short_hex(pub[0])} ({pub[0].bit_length()}-bit) · e = {pub[1]} · private key kept in data/{identity}/")
        _announced.add(identity)
        return pub, priv
    if identity not in _announced:
        steps.emit("KEYGEN", "RSA key pair loaded", f"n = {verify.short_hex(keys[0][0])} from data/{identity}/")
        _announced.add(identity)
    return keys


def _stored_state(identity: str, pub):
    """'missing', 'valid' or 'expired' for the locally stored certificate."""
    cert_pem = storage.load_certificate(identity)
    if cert_pem is None:
        return "missing", None
    try:
        cert = x509_codec.parse_certificate(cert_pem)
    except ValueError:
        return "missing", None  # unreadable file: start over with /enroll
    if cert["rsa_pub"] != pub or cert["subject"] != identity:
        return "missing", None  # belongs to an older key
    return ("valid" if verify._now() < cert["not_after"] else "expired"), cert_pem


def _adopt_existing(cfg, identity, pub, root):
    """/enroll said 409: the CA already has our certificate (e.g. data/<id>/<id>.crt was deleted).
    Take it back if it carries our current public key."""
    try:
        cert_pem = ca_client.fetch_certificate(cfg["ca_url"], identity)
    except ca_client.CARejected:
        cert_pem = None  # 410: the CA's copy has expired; renewal is possible now
    if cert_pem is not None:
        cert = verify.verify_certificate(cert_pem, identity, root)
        if cert["rsa_pub"] == pub:
            steps.emit("CERT", "Existing certificate recovered from the CA", f"serial {cert['serial']:#x}")
            return cert_pem
        raise EnrollmentError(
            f"The CA already holds a certificate for {identity!r} with a different key. "
            f"It can be renewed after it expires at {cert['not_after']:%H:%M:%S} UTC.")
    return None


def ensure_certificate(identity: str):
    """Return a valid certificate (PEM bytes), enrolling or renewing with the CA if needed.

    Raises CAUnavailableError (CA down), EnrollmentError (CA refused), CertError (the issued
    certificate or the trusted root failed verification).
    """
    cfg = config.activate(identity)
    pub, priv = _keypair(identity)
    state, cert_pem = _stored_state(identity, pub)
    if state == "valid":
        return cert_pem

    root = verify.load_root(cfg)
    path = "/renew" if state == "expired" else "/enroll"
    if state == "expired":
        steps.emit("CERT", "Certificate expired", "requesting a renewal from the CA")

    csr = x509_codec.build_csr(identity, pub, priv)
    steps.emit("CERT", "CSR built and signed", f"subject CN={identity} · signed with {identity}.key")
    try:
        issued = ca_client.request_certificate(cfg["ca_url"], path, csr, cfg["enrollment_token"])
    except ca_client.CARejected as exc:
        if path == "/enroll" and exc.status == 409:
            issued = _adopt_existing(cfg, identity, pub, root)
            if issued is None:
                path = "/renew"
                issued = _request_renewal(cfg, csr)
        else:
            steps.emit("ERROR", f"POST {path} → {exc.status}", exc.detail)
            raise EnrollmentError(f"CA refused {path} for {identity!r}: {exc.detail}") from None
    else:
        steps.emit("CERT", f"POST {path} → {'201' if path == '/enroll' else '200'}", "certificate issued by the CA")

    cert = verify.verify_certificate(issued, identity, root)
    if cert["rsa_pub"] != pub:
        raise EnrollmentError("the CA issued a certificate for a different public key")
    storage.save_certificate(identity, issued)
    steps.emit("CERT", "Certificate stored", f"serial {cert['serial']:#x} · valid until {cert['not_after']:%H:%M:%S} UTC")
    return issued


def _request_renewal(cfg, csr):
    try:
        issued = ca_client.request_certificate(cfg["ca_url"], "/renew", csr, cfg["enrollment_token"])
    except ca_client.CARejected as exc:
        steps.emit("ERROR", f"POST /renew → {exc.status}", exc.detail)
        raise EnrollmentError(f"CA refused /renew: {exc.detail}") from None
    steps.emit("CERT", "POST /renew → 200", "certificate issued by the CA")
    return issued

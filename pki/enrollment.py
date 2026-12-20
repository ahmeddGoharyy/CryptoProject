# The instance's own certificate: create keys, enroll with the CA, and renew when the certificate expires or is revoked.

from common import x509_codec
from common.errors import CertError, EnrollmentError
from common.steps import emit
from pki import ca_client, storage, verify
from pki.config import load_config
from pki.verify import load_root, short_hex, verify_certificate
from rsa_dh.rsa import rsa_generate_keypair, rsa_verify

# Possible states of the locally stored certificate.
VALID, EXPIRED, UNUSABLE, MISSING = "VALID", "EXPIRED", "UNUSABLE", "MISSING"


def load_or_create_keys(identity: str, bits: int = 2048):
    """Load our RSA key pair, or generate and save one on first run."""
    keys = storage.load_keypair(identity)
    if keys is not None:
        emit("KEYGEN", "RSA key pair loaded", f"data/{identity}/{identity}.key, n = {short_hex(keys[0][0])}")
        return keys
    emit("KEYGEN", f"Generating RSA-{bits} key pair", "Miller-Rabin primes p, q; e = 65537; d = e⁻¹ mod φ(n)")
    pub, priv = rsa_generate_keypair(bits)
    storage.save_keypair(identity, pub, priv)
    emit("KEYGEN", "Private key stored locally", f"data/{identity}/{identity}.key (mode 0600, never sent); n = {short_hex(pub[0])}")
    return pub, priv


def local_status(identity: str, pub, root: dict, now=None):
    """Check the stored certificate: is it ours, from our CA, and still valid?"""
    pem = storage.load_certificate(identity)
    if pem is None:
        return MISSING, None
    try:
        cert = x509_codec.parse_certificate(pem)
    except ValueError:
        return UNUSABLE, None
    if (cert["issuer"] != root["subject"] or cert["subject"] != identity or cert["rsa_pub"] != tuple(pub)
            or not rsa_verify(root["rsa_pub"], cert["tbs"], cert["signature"])):
        return UNUSABLE, cert
    now = now or verify._now()
    if not cert["not_before"] <= now < cert["not_after"]:
        return EXPIRED, cert
    cert["pem"] = pem
    return VALID, cert


def _accept(identity: str, cert_pem: bytes, pub, root: dict, how: str) -> dict:
    """Verify a certificate the CA gave us, check it holds our key, and save it."""
    cert = verify_certificate(cert_pem, identity, root)
    if cert["rsa_pub"] != tuple(pub):
        raise EnrollmentError("the CA issued a certificate for a different public key")
    storage.save_certificate(identity, cert_pem)
    emit("CERT", f"Certificate {how} and stored",
         f"serial {cert['serial']}, valid until {cert['not_after'].isoformat()}, data/{identity}/{identity}.crt")
    cert["pem"] = cert_pem
    return cert


def rotate_key(identity: str, bits: int):
    """Throw away a revoked key pair and make a new one."""
    storage.delete_certificate(identity)
    storage.delete_keypair(identity)
    emit("KEYGEN", "Revoked key pair discarded", f"data/{identity}/{identity}.key deleted; a new key pair is generated")
    return load_or_create_keys(identity, bits)


def _rejected(route: str, status: int, body: dict) -> EnrollmentError:
    return EnrollmentError(f"CA rejected {route} (HTTP {status}): {ca_client.detail(body) or 'no detail'}")


def _request(route: str, config: dict, identity: str, pub, priv):
    """Build a fresh CSR and send it to /enroll or /renew."""
    csr = x509_codec.build_csr(identity, pub, priv)
    emit("CERT", "CSR built and signed", f"CN={identity}, RSA public key n = {short_hex(pub[0])}, signed with own private key")
    call = ca_client.enroll if route == "/enroll" else ca_client.renew
    status, body = call(config["ca_url"], csr, config["enrollment_token"])
    emit("CERT", f"POST {route} → HTTP {status}", ca_client.detail(body))
    return status, body


def _certificate_pem(body: dict) -> bytes:
    """Take the certificate out of a CA response."""
    pem = body.get("certificate")
    if not isinstance(pem, str):
        raise EnrollmentError("CA response has no certificate")
    return pem.encode("ascii", "replace")


def ensure_certificate(identity: str) -> dict:
    """Make sure we hold a valid certificate: reuse it, renew it or enroll, depending on the state."""
    config = load_config(identity)
    pub, priv = load_or_create_keys(identity, config["rsa_bits"])
    root = load_root(config["root_ca_cert"])

    status, cert = local_status(identity, pub, root)
    if status == VALID:
        emit("CERT", "Stored certificate is valid", f"serial {cert['serial']}, valid until {cert['not_after'].isoformat()}")
        return cert
    if status == EXPIRED:
        emit("CERT", "Stored certificate has expired; renewing", f"expired at {cert['not_after'].isoformat()}")
        route = "/renew"
    else:
        emit("CERT", "No usable certificate; enrolling with the CA",
             "none stored" if status == MISSING else "stored certificate is not ours or not from our CA")
        route = "/enroll"

    code, body = _request(route, config, identity, pub, priv)
    # Our key was revoked: generate a new key pair and enroll again.
    if code == 403 and body.get("reason") == "key_revoked":
        emit("CERT", "The CA refuses our key: it was revoked", ca_client.detail(body))
        pub, priv = rotate_key(identity, config["rsa_bits"])
        route = "/enroll"
        code, body = _request(route, config, identity, pub, priv)
    # The CA has no record of us (e.g. it was reset): enroll instead.
    if code == 404 and route == "/renew":
        route = "/enroll"
        code, body = _request(route, config, identity, pub, priv)
    if code in (200, 201):
        return _accept(identity, _certificate_pem(body), pub, root, "issued" if route == "/enroll" else "renewed")
    # The CA already holds a certificate for us.
    if code == 409:
        return _use_ca_copy(config, identity, pub, priv, root, route, body)
    raise _rejected(route, code, body)


def _use_ca_copy(config, identity, pub, priv, root, route, refusal) -> dict:
    """Handle a 409: use the CA's copy if it carries our key, otherwise renew."""
    code, body = ca_client.get_certificate(config["ca_url"], identity)
    if code == 200:
        pem = _certificate_pem(body)
        try:
            held = x509_codec.parse_certificate(pem)
        except ValueError as exc:
            raise CertError(f"CA returned a malformed certificate: {exc}") from None
        if held["rsa_pub"] == tuple(pub):
            return _accept(identity, pem, pub, root, "fetched from the CA")
    if code == 410 and route == "/enroll":
        code, body = _request("/renew", config, identity, pub, priv)
        if code in (200, 201):
            return _accept(identity, _certificate_pem(body), pub, root, "renewed")
        raise _rejected("/renew", code, body)
    raise _rejected(route, 409, refusal)


def renew_now(identity: str) -> dict:
    """The GUI's Renew button: ask for a new certificate even if the current one is still valid."""
    config = load_config(identity)
    keys = storage.load_keypair(identity)
    root = load_root(config["root_ca_cert"])
    if keys is None or local_status(identity, keys[0], root)[0] != VALID:
        return ensure_certificate(identity)
    pub, priv = keys
    code, body = _request("/renew", config, identity, pub, priv)
    if code in (200, 201):
        return _accept(identity, _certificate_pem(body), pub, root, "renewed")
    # We were revoked: start again from enrollment (with a new key if needed).
    if code == 404 or body.get("reason") == "key_revoked":
        storage.delete_certificate(identity)
        return ensure_certificate(identity)
    raise _rejected("/renew", code, body)

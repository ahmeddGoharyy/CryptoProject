
from datetime import datetime, timezone

from asn1crypto import csr as asn1_csr
from asn1crypto import keys as asn1_keys
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509


# X509 Format :  name, public key, serial number, valid from / until, who issued it + signature: the CA's signature over the TBS bytes\
#CSR : name + the user's public key + signature made with the user's own private key


# the label written in every certificate: "signed with RSA + SHA-256".
_SIG_ALGORITHM = {"algorithm": "sha256_rsa", "parameters": None}


def _public_key_info(rsa_pub) -> asn1_keys.PublicKeyInfo:
    n, e = rsa_pub
    return asn1_keys.PublicKeyInfo(
        {
            "algorithm": {"algorithm": "rsa", "parameters": None},
            "public_key": asn1_keys.RSAPublicKey({"modulus": n, "public_exponent": e}),
        }
    )

# Read (n, e) back out of a SubjectPublicKeyInfo.
def _rsa_pub_from_info(info) -> tuple:
    if info["algorithm"]["algorithm"].native != "rsa":
        raise ValueError("public key is not an RSA key")
    key = info["public_key"].parsed
    return (int(key["modulus"].native), int(key["public_exponent"].native))

# Get Common Name From Certificate
def _common_name(name: asn1_x509.Name) -> str:
    try:
        return name.native["common_name"]
    except (KeyError, TypeError):
        raise ValueError("name has no common name (CN)") from None

# Time Validation
def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware (UTC)")
    return value.astimezone(timezone.utc).replace(microsecond=0)

# DER -> PEM
def _armor(label: str, der: bytes) -> bytes:
    return asn1_pem.armor(label, der)

# PEM -> DER
def _unarmor(label: str, data: bytes) -> bytes:
    try:
        found, _, der = asn1_pem.unarmor(data)
    except (ValueError, TypeError):
        raise ValueError(f"not a PEM {label}") from None
    if found != label:
        raise ValueError(f"expected PEM {label}, got {found}")
    return der


def build_csr(identity: str, rsa_pub, rsa_priv) -> bytes:
    """Build a CSR for `identity`: the public key plus the name, signed with our private key (proof of possession)."""
    from rsa_dh.rsa import rsa_sign

    info = asn1_csr.CertificationRequestInfo(
        {
            "version": "v1",
            "subject": asn1_x509.Name.build({"common_name": identity}),
            "subject_pk_info": _public_key_info(rsa_pub),
            "attributes": [],
        }
    )
    # The signature covers the DER encoding of the request info.
    tbs = info.dump()
    request = asn1_csr.CertificationRequest(
        {
            "certification_request_info": info,
            "signature_algorithm": _SIG_ALGORITHM,
            "signature": rsa_sign(rsa_priv, tbs),
        }
    )
    return _armor("CERTIFICATE REQUEST", request.dump())

# Returns a dict: identity, rsa_pub, tbs (the signed bytes) and signature. Garbage input becomes ValueError. The CA then checks the signature itself.
def parse_csr(csr_pem: bytes) -> dict:
    try:
        request = asn1_csr.CertificationRequest.load(_unarmor("CERTIFICATE REQUEST", csr_pem))
        info = request["certification_request_info"]
        return {
            "identity": _common_name(info["subject"]),
            "rsa_pub": _rsa_pub_from_info(info["subject_pk_info"]),
            "tbs": info.dump(),
            "signature": bytes(request["signature"].native),
        }
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"malformed CSR: {exc}") from None

# It builds the content to be signed.
# INPUTS: who the cert is for (subject), who signs it (issuer), a unique number (serial), The valid dates, the user's public key (n, e), and True only for the root.

def build_tbs_certificate(
    subject: str, issuer: str, serial: int, not_before, not_after, rsa_pub, is_ca: bool = False
) -> bytes:
# what is this key allowed to do?
    if is_ca:
        usage = asn1_x509.KeyUsage({"key_cert_sign", "crl_sign"})
    else:
        usage = asn1_x509.KeyUsage({"digital_signature"})
# "Extensions" are extra rules written in the certificate.
# critical=True means: a program that doesn't understand this rule must reject the cert.
# extensions = [{basic_constraints : CA yes/no(critical)},{key_usage: what the key may do (critical)},]
    extensions = [
        {"extn_id": "basic_constraints", "critical": True, "extn_value": asn1_x509.BasicConstraints({"ca": is_ca})},
        {"extn_id": "key_usage", "critical": True, "extn_value": usage},
    ]
    tbs = asn1_x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": serial,
            "signature": _SIG_ALGORITHM,
            "issuer": asn1_x509.Name.build({"common_name": issuer}),
            "validity": {
                "not_before": asn1_x509.Time({"utc_time": _to_utc(not_before)}),
                "not_after": asn1_x509.Time({"utc_time": _to_utc(not_after)}),
            },
            "subject": asn1_x509.Name.build({"common_name": subject}),
            "subject_public_key_info": _public_key_info(rsa_pub),
            "extensions": extensions,
        }
    )
    return tbs.dump()

# Join the signed body and the CA's signature into a PEM certificate.
def assemble_certificate(tbs: bytes, signature: bytes) -> bytes:
     # The CA has already signed the TBS bytes (in core.py: rsa_sign(self.priv, tbs)).
    certificate = asn1_x509.Certificate(
        {
            "tbs_certificate": asn1_x509.TbsCertificate.load(tbs),
            "signature_algorithm": _SIG_ALGORITHM,
            "signature_value": signature,
        }
    )
    return _armor("CERTIFICATE", certificate.dump())

# Parse a PEM certificate into a dict of its fields. Raises ValueError on garbage.
def parse_certificate(cert_pem: bytes) -> dict:
    try:
        certificate = asn1_x509.Certificate.load(_unarmor("CERTIFICATE", cert_pem))
        tbs = certificate["tbs_certificate"]
        validity = tbs["validity"]
        return {
            "subject": _common_name(tbs["subject"]),
            "issuer": _common_name(tbs["issuer"]),
            "serial": int(tbs["serial_number"].native),
            "is_ca": bool(certificate.ca),
            "not_before": validity["not_before"].native,
            "not_after": validity["not_after"].native,
            "rsa_pub": _rsa_pub_from_info(tbs["subject_public_key_info"]),
            "tbs": tbs.dump(),
            "signature": bytes(certificate["signature_value"].native),
        }
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"malformed certificate: {exc}") from None

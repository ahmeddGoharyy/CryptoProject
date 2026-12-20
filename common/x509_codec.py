# Encode and parse X.509 certificates and CSRs with asn1crypto. This module only builds and reads bytes;
# every signature is made and checked with our own rsa_sign / rsa_verify.

from datetime import datetime, timezone

from asn1crypto import csr as asn1_csr
from asn1crypto import keys as asn1_keys
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509

# Algorithm identifier written into CSRs and certificates: RSA with SHA-256.
_SIG_ALGORITHM = {"algorithm": "sha256_rsa", "parameters": None}


def _public_key_info(rsa_pub) -> asn1_keys.PublicKeyInfo:
    """Wrap an RSA public key (n, e) in the X.509 SubjectPublicKeyInfo structure."""
    n, e = rsa_pub
    return asn1_keys.PublicKeyInfo(
        {
            "algorithm": {"algorithm": "rsa", "parameters": None},
            "public_key": asn1_keys.RSAPublicKey({"modulus": n, "public_exponent": e}),
        }
    )


def _rsa_pub_from_info(info) -> tuple:
    """Read (n, e) back out of a SubjectPublicKeyInfo."""
    if info["algorithm"]["algorithm"].native != "rsa":
        raise ValueError("public key is not an RSA key")
    key = info["public_key"].parsed
    return (int(key["modulus"].native), int(key["public_exponent"].native))


def _common_name(name: asn1_x509.Name) -> str:
    """Return the CN (common name) of an X.509 name; we store the identity there."""
    try:
        return name.native["common_name"]
    except (KeyError, TypeError):
        raise ValueError("name has no common name (CN)") from None


def _to_utc(value: datetime) -> datetime:
    """Validity times are stored in UTC, to the second."""
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware (UTC)")
    return value.astimezone(timezone.utc).replace(microsecond=0)


def _armor(label: str, der: bytes) -> bytes:
    """DER bytes to PEM text ("-----BEGIN ...-----")."""
    return asn1_pem.armor(label, der)


def _unarmor(label: str, data: bytes) -> bytes:
    """PEM text back to DER bytes, checking the label."""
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


def parse_csr(csr_pem: bytes) -> dict:
    """Parse a PEM CSR into identity, public key, signed bytes and signature. Raises ValueError on garbage."""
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


def build_tbs_certificate(
    subject: str, issuer: str, serial: int, not_before, not_after, rsa_pub, is_ca: bool = False
) -> bytes:
    # The root may sign certificates (CA:TRUE); user certificates may only sign data (CA:FALSE).
    """Build the to-be-signed part of a certificate. The CA signs exactly these DER bytes."""
    if is_ca:
        usage = asn1_x509.KeyUsage({"key_cert_sign", "crl_sign"})
    else:
        usage = asn1_x509.KeyUsage({"digital_signature"})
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


def assemble_certificate(tbs: bytes, signature: bytes) -> bytes:
    """Join the signed body and the CA's signature into a PEM certificate."""
    certificate = asn1_x509.Certificate(
        {
            "tbs_certificate": asn1_x509.TbsCertificate.load(tbs),
            "signature_algorithm": _SIG_ALGORITHM,
            "signature_value": signature,
        }
    )
    return _armor("CERTIFICATE", certificate.dump())


def parse_certificate(cert_pem: bytes) -> dict:
    """Parse a PEM certificate into a dict of its fields. Raises ValueError on garbage."""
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

"""X.509 certificate and CSR encoding/parsing (Members 4 + 5).

A standard library may be used here for ASN.1/PEM encoding only. Signatures are always
produced and checked with our own rsa_dh.rsa + sha256_hmac.sha256.
"""


def build_csr(identity: str, rsa_pub, rsa_priv) -> bytes:
    raise NotImplementedError


def parse_csr(csr_pem: bytes) -> dict:
    raise NotImplementedError


def build_tbs_certificate(subject: str, issuer: str, serial: int, not_before, not_after, rsa_pub) -> bytes:
    raise NotImplementedError


def assemble_certificate(tbs: bytes, signature: bytes) -> bytes:
    raise NotImplementedError


def parse_certificate(cert_pem: bytes) -> dict:
    raise NotImplementedError

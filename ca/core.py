"""Member 4: CA key pair, self-signed root certificate, CSR checks, certificate signing."""


def load_or_create_ca():
    """First run: generate CA RSA keys + root_ca.crt into data/ca/."""
    raise NotImplementedError


def issue_certificate(csr_pem: bytes, token: str) -> bytes:
    raise NotImplementedError


def renew_certificate(csr_pem: bytes, token: str) -> bytes:
    raise NotImplementedError

# Request and response bodies of the CA's public API.

from pydantic import BaseModel


class CertRequest(BaseModel):
    """Body of /enroll and /renew: a PEM CSR and the user's enrollment token."""
    csr: str
    token: str


class CertificateResponse(BaseModel):
    """A PEM certificate."""
    certificate: str


class HealthResponse(BaseModel):
    status: str = "ok"

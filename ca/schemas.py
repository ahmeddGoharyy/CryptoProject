"""Member 4: Pydantic request/response models for the CA API.

Certificates and CSRs travel as PEM text (they are already ASCII), not base64.
"""

from pydantic import BaseModel


class CertRequest(BaseModel):
    """Body of POST /enroll and POST /renew."""

    csr: str    # PEM-encoded certificate signing request
    token: str  # enrollment token from config/enrollment_tokens.json


class CertificateResponse(BaseModel):
    certificate: str  # PEM-encoded X.509 certificate


class HealthResponse(BaseModel):
    status: str = "ok"

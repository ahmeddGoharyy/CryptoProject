"""Member 4: CA FastAPI app. Run with: python -m ca.server

Routes: POST /enroll, POST /renew, GET /certificate/{identity}, GET /health

The app is built by create_app(ca) so tests can hand in a CA with a temporary data folder.
Importing this module never generates keys; only main() does.
"""

import logging

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ca.core import CAError, CertificateAuthority, load_or_create_ca
from ca.schemas import CertificateResponse, CertRequest, HealthResponse

log = logging.getLogger("ca")


def create_app(ca: CertificateAuthority) -> FastAPI:
    app = FastAPI(title="Project CA")

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # The team agreed on 400 for malformed bodies (FastAPI's default would be 422).
        return JSONResponse(status_code=400, content={"detail": "malformed request"})

    @app.exception_handler(CAError)
    async def ca_error(request: Request, exc: CAError):
        return JSONResponse(status_code=exc.status, content={"detail": exc.message})

    @app.post("/enroll", status_code=201, response_model=CertificateResponse)
    def enroll(body: CertRequest):
        cert = ca.issue_certificate(body.csr.encode("utf-8"), body.token)
        return CertificateResponse(certificate=cert.decode("ascii"))

    @app.post("/renew", status_code=200, response_model=CertificateResponse)
    def renew(body: CertRequest):
        cert = ca.renew_certificate(body.csr.encode("utf-8"), body.token)
        return CertificateResponse(certificate=cert.decode("ascii"))

    @app.get("/certificate/{identity}", response_model=CertificateResponse)
    def certificate(identity: str):
        return CertificateResponse(certificate=ca.get_certificate(identity).decode("ascii"))

    @app.get("/health", response_model=HealthResponse)
    def health():
        return HealthResponse()

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [CA] %(message)s")
    ca = load_or_create_ca()
    log.info("root certificate for instances: %s (copy it to config/root_ca.crt)", ca.root_cert_path)
    uvicorn.run(create_app(ca), host="127.0.0.1", port=ca.config.port, log_level="info")


if __name__ == "__main__":
    main()

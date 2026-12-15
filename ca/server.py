"""Member 4: CA FastAPI app. Run with: python -m ca.server

Protocol routes (used by instances): POST /enroll, POST /renew, GET /certificate/{identity}, GET /health
Admin page (open http://127.0.0.1:<port>/ in a browser):
    GET  /                                            the page (ca/static/index.html)
    GET  /admin/api/overview                          root, certificates, revocation list, settings
    GET  /admin/api/activity?after=<id>               recent CA log events
    POST /admin/api/certificates/{identity}/renew     new certificate for the same key, valid from now
    POST /admin/api/certificates/{identity}/revoke    {reason}: revoke the current certificate
    GET  /admin/api/certificates/{identity}.crt       download the PEM
The admin routes have no login: everything runs on 127.0.0.1 for the demo. A real CA would put them
behind authentication.

The app is built by create_app(ca) so tests can hand in a CA with a temporary data folder.
Importing this module never generates keys; only main() does.
"""

import argparse
import logging
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ca import store
from ca.core import CAError, CertificateAuthority, NotFound, load_or_create_ca
from ca.schemas import CertificateResponse, CertRequest, HealthResponse

STATIC_DIR = Path(__file__).parent / "static"


class RevokeRequest(BaseModel):
    reason: str = "unspecified"

log = logging.getLogger("ca")


def create_app(ca: CertificateAuthority) -> FastAPI:
    app = FastAPI(title="Project CA")

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # The team agreed on 400 for malformed bodies (FastAPI's default would be 422).
        return JSONResponse(status_code=400, content={"detail": "malformed request"})

    @app.exception_handler(CAError)
    async def ca_error(request: Request, exc: CAError):
        content = {"detail": exc.message}
        if exc.reason:
            content["reason"] = exc.reason
        return JSONResponse(status_code=exc.status, content=content)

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

    # ------------------------------------------------------------ admin page

    @app.get("/", include_in_schema=False)
    def admin_page():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/admin/api/overview", tags=["admin"])
    def overview():
        return ca.overview()

    @app.get("/admin/api/activity", tags=["admin"])
    def recent_activity(after: int = 0):
        return {"events": [event for event in ca.activity if event["id"] > after]}

    @app.post("/admin/api/certificates/{identity}/renew", tags=["admin"])
    def admin_renew(identity: str):
        return ca.describe(ca.reissue(identity))

    @app.post("/admin/api/certificates/{identity}/revoke", tags=["admin"])
    def admin_revoke(identity: str, body: RevokeRequest):
        return ca.revoke(identity, body.reason)

    @app.get("/admin/api/certificates/{identity}.crt", tags=["admin"])
    def download(identity: str):
        try:
            pem = store.get_certificate(identity, ca.issued_dir)
        except KeyError:
            raise NotFound(f"no current certificate for {identity!r}") from None
        return Response(pem, media_type="application/x-pem-file",
                        headers={"Content-Disposition": f'attachment; filename="{identity}.crt"'})

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="ca-static")
    return app


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m ca.server", description="Project Certificate Authority")
    parser.add_argument("--port", type=int, default=None, help="listen port (default: port in config/ca.json)")
    return parser.parse_args(argv)


def main(argv=None) -> None:
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [CA] %(message)s")
    ca = load_or_create_ca()
    port = args.port if args.port is not None else ca.config.port
    log.info("root certificate for instances: %s", ca.root_cert_path)
    uvicorn.run(create_app(ca), host="127.0.0.1", port=port, log_level="info")


if __name__ == "__main__":
    main()

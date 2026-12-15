"""Member 6: instance FastAPI app. Peer routes: POST /handshake, POST /message. The web GUI routes
(/, /ui/...) are added to the same app by messaging.ui.mount_ui.

Status codes (Architecture.md 5, 11):
    /handshake  200 · 400 malformed · 401 certificate or signature check failed · 503 CA offline
    /message    200 · 400 malformed · 401 HMAC mismatch · 409 no session (handshake needed)
"""

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from common.errors import CAUnavailableError, CertError, HandshakeError, IntegrityError
from messaging.schemas import HandshakeRequest, MessageRequest, MessageResponse
from messaging.session import NoSessionError


def create_app(identity: str, node=None) -> FastAPI:
    app = FastAPI(title=f"SecureChat instance: {identity}")

    @app.exception_handler(RequestValidationError)
    async def malformed_request(request: Request, exc: RequestValidationError):
        # Team-agreed status for malformed bodies is 400, not FastAPI's default 422.
        return JSONResponse(status_code=400, content={"detail": "malformed request"})

    def require_node():
        if node is None:
            raise HTTPException(503, "instance is not ready")
        return node

    @app.get("/health")
    def health():
        return {"status": "ok", "identity": identity}

    # Sync handlers: FastAPI runs them in its thread pool (they call the CA and do RSA work).
    @app.post("/handshake")
    def handshake(body: HandshakeRequest):
        try:
            return require_node().handle_handshake(body)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        except (CertError, HandshakeError) as exc:
            raise HTTPException(401, str(exc)) from None
        except CAUnavailableError as exc:
            raise HTTPException(503, str(exc)) from None

    @app.post("/message", response_model=MessageResponse)
    def message(body: MessageRequest):
        try:
            require_node().handle_message(body)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        except IntegrityError as exc:
            raise HTTPException(401, str(exc)) from None
        except NoSessionError as exc:
            raise HTTPException(409, str(exc)) from None
        return MessageResponse()

    return app

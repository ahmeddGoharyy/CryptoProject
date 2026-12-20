# The instance's peer API: /health, /handshake and /message, with errors mapped to the agreed status codes.

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from common.errors import CAUnavailableError, CertError, HandshakeError, IntegrityError
from messaging.schemas import HandshakeRequest, MessageRequest, MessageResponse
from messaging.session import NoSessionError


def create_app(identity: str, node=None) -> FastAPI:
    """Build the FastAPI app for one instance. The GUI routes are added later by mount_ui."""
    app = FastAPI(title=f"SecureChat instance: {identity}")

    # Malformed requests give 400 instead of FastAPI's default 422.
    @app.exception_handler(RequestValidationError)
    async def malformed_request(request: Request, exc: RequestValidationError):
        return JSONResponse(status_code=400, content={"detail": "malformed request"})

    def require_node():
        if node is None:
            raise HTTPException(503, "instance is not ready")
        return node

    @app.get("/health")
    def health():
        return {"status": "ok", "identity": identity}

    # 400 malformed, 401 the peer could not be authenticated, 503 the CA is unreachable.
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

    # 400 malformed or wrong mode, 401 HMAC mismatch, 409 no session.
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

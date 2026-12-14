"""Member 6: instance FastAPI app. Peer routes: POST /handshake, POST /message. The web GUI routes
(/, /ui/...) are added to the same app by messaging.ui.mount_ui."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


def create_app(identity: str) -> FastAPI:
    app = FastAPI(title=f"SecureChat instance: {identity}")

    @app.exception_handler(RequestValidationError)
    async def malformed_request(request: Request, exc: RequestValidationError):
        # Team-agreed status for malformed bodies is 400, not FastAPI's default 422.
        return JSONResponse(status_code=400, content={"detail": exc.errors()})

    @app.get("/health")
    def health():
        return {"status": "ok", "identity": identity}

    # TODO(Member 6): POST /handshake and POST /message (Architecture.md §5, §7, §8).

    return app

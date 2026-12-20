# The control panel server on :55550: starts the CA and users, shows their status, and serves the user directory.

import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from launcher import registry
from launcher.processes import ProcessManager

STATIC_DIR = Path(__file__).parent / "static"
# How long to wait for a /health answer before calling a service offline.
HEALTH_TIMEOUT = 0.7


class NewUser(BaseModel):
    name: str


class ResetRequest(BaseModel):
    """The caller must send {"confirm": "reset"}, so a reset never happens by accident."""
    confirm: Literal["reset"]


def create_app():
    """Build the control-panel app."""
    settings = registry.load_settings()
    procs = ProcessManager(registry.ROOT, registry.DATA_DIR / "logs")
    # Nothing may be started or added while a reset is deleting files.
    lifecycle = threading.Lock()

    def start_ca():
        procs.start("ca", "ca.server", "--port", str(settings["ca_port"]))

    def start_user(name):
        procs.start(f"user-{name}", "messaging.main", "--id", name)

    def find_user(name):
        user = next((u for u in registry.list_users() if u["name"] == name), None)
        if user is None:
            raise HTTPException(404, f"No user named '{name}'.")
        return user

    @asynccontextmanager
    async def lifespan(app):
        """On start-up, launch the CA and every registered user; on shut-down, stop them all."""
        # Make sure the CA knows the tokens of every registered user.
        registry.rebuild_tokens()
        start_ca()
        for user in registry.list_users():
            start_user(user["name"])
        yield
        procs.stop_all()

    app = FastAPI(title="SecureChat app server", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def malformed_request(request: Request, exc: RequestValidationError):
        return JSONResponse(status_code=400, content={"detail": exc.errors()})

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/users")
    def directory():
        """User directory: instances read it to find each other."""
        registry.sync_root_cert()
        return {"users": [{"name": u["name"], "url": registry.base_url(u["port"])}
                          for u in registry.list_users()]}

    @app.get("/api/status")
    def status():
        """Everything the control panel shows: which services are up, their ports and recent errors."""
        registry.sync_root_cert()
        services = [{"key": "ca", "name": "Certificate Authority", "kind": "ca", "port": settings["ca_port"],
                     "health": "/health"}]
        services += [{"key": f"user-{u['name']}", "name": u["name"], "kind": "user", "port": u["port"],
                      "health": "/health"} for u in registry.list_users()]

        def probe(svc):
            try:
                return httpx.get(registry.base_url(svc["port"]) + svc["health"], timeout=HEALTH_TIMEOUT).status_code == 200
            except httpx.HTTPError:
                return False

        # Ask each service's /health, one after the other.
        online = [probe(s) for s in services]

        result = []
        for svc, up in zip(services, online):
            process = procs.state(svc["key"])
            result.append({
                "name": svc["name"],
                "kind": svc["kind"],
                "port": svc["port"],
                "url": registry.base_url(svc["port"]),
                # "external" means it answers but was started by hand, not by us.
                "process": process if process != "stopped" or not up else "external",
                "online": up,
                "log": procs.log_tail(svc["key"]) if process.startswith("exited") else "",
            })
        return {"port": settings["port"], "first_user_port": settings["first_user_port"],
                "root_cert_trusted": registry.ROOT_CERT_TRUSTED.exists(),
                "ca": result[0], "users": result[1:]}

    @app.post("/api/users", status_code=201)
    def add_user(body: NewUser):
        """Add a user and start its instance right away."""
        with lifecycle:
            try:
                user = registry.add_user(body.name)
            except registry.RegistryError as exc:
                raise HTTPException(409 if "exists" in str(exc) else 400, str(exc))
            start_user(user["name"])
        return {"name": user["name"], "url": registry.base_url(user["port"])}

    @app.delete("/api/users/{name}")
    def remove_user(name: str):
        """Stop a user's instance and unregister it."""
        with lifecycle:
            find_user(name)
            procs.stop(f"user-{name}")
            registry.remove_user(name)
        return {"status": "removed"}

    @app.post("/api/users/{name}/start")
    def start_user_route(name: str):
        with lifecycle:
            start_user(find_user(name)["name"])
        return {"status": "starting"}

    @app.post("/api/users/{name}/stop")
    def stop_user_route(name: str):
        procs.stop(f"user-{find_user(name)['name']}")
        return {"status": "stopped"}

    @app.post("/api/ca/start")
    def start_ca_route():
        with lifecycle:
            start_ca()
        return {"status": "starting"}

    @app.post("/api/ca/stop")
    def stop_ca_route():
        procs.stop("ca")
        return {"status": "stopped"}

    @app.post("/api/reset")
    def reset_everything(body: ResetRequest):
        """Reset button: stop everything, delete all users, keys, certificates and logs, then start a new CA."""
        with lifecycle:
            services = [("ca", "The CA", settings["ca_port"])]
            services += [(f"user-{u['name']}", u["name"], u["port"]) for u in registry.list_users()]
            # A service started by hand would keep its old keys in memory, so refuse until it is stopped.
            external = [f"{label} (:{port})" for key, label, port in services
                        if procs.state(key) != "running" and not registry.port_free(port)]
            if external:
                raise HTTPException(409, f"Started outside this panel, stop it first: {', '.join(external)}")
            procs.stop_all()
            registry.reset()
            start_ca()
        return {"status": "reset"}

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app

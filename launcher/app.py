"""Member 6: app server (control panel) on :5000.

Starts the CA (:5001) and every registered user (:5002+) as child processes, shows their live
status with links to each GUI, and lets you add or remove users. It is also the user directory
that instances poll (GET /api/users) to discover their peers.
"""

import asyncio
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
ROOT_CERT_SYNC_SECONDS = 2
HEALTH_TIMEOUT = 0.7


class NewUser(BaseModel):
    name: str


class ResetRequest(BaseModel):
    confirm: Literal["reset"]  # guards against an accidental call


def create_app():
    settings = registry.load_settings()
    procs = ProcessManager(registry.ROOT, registry.DATA_DIR / "logs")
    lifecycle = threading.Lock()  # nothing may start or be added while a reset is deleting files

    def start_ca():
        procs.start("ca", "ca.server", "--port", str(settings["ca_port"]))

    def start_user(name):
        procs.start(f"user-{name}", "messaging.main", "--id", name)

    def find_user(name):
        user = next((u for u in registry.list_users() if u["name"] == name), None)
        if user is None:
            raise HTTPException(404, f"No user named '{name}'.")
        return user

    async def keep_root_cert_synced():
        while True:
            registry.sync_root_cert()
            await asyncio.sleep(ROOT_CERT_SYNC_SECONDS)

    @asynccontextmanager
    async def lifespan(app):
        registry.rebuild_tokens()
        start_ca()
        for user in registry.list_users():
            start_user(user["name"])
        task = asyncio.create_task(keep_root_cert_synced())
        yield
        task.cancel()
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
        """Peer directory read by every instance."""
        return {"users": [{"name": u["name"], "url": registry.base_url(u["port"])}
                          for u in registry.list_users()]}

    @app.get("/api/status")
    async def status():
        services = [{"key": "ca", "name": "Certificate Authority", "kind": "ca", "port": settings["ca_port"],
                     "health": "/health"}]
        services += [{"key": f"user-{u['name']}", "name": u["name"], "kind": "user", "port": u["port"],
                      "health": "/health"} for u in registry.list_users()]

        async with httpx.AsyncClient(timeout=HEALTH_TIMEOUT) as client:
            async def probe(svc):
                try:
                    return (await client.get(registry.base_url(svc["port"]) + svc["health"])).status_code == 200
                except httpx.HTTPError:
                    return False

            online = await asyncio.gather(*(probe(s) for s in services))

        result = []
        for svc, up in zip(services, online):
            process = procs.state(svc["key"])
            result.append({
                "name": svc["name"],
                "kind": svc["kind"],
                "port": svc["port"],
                "url": registry.base_url(svc["port"]),
                "process": process if process != "stopped" or not up else "external",
                "online": up,
                "log": procs.log_tail(svc["key"]) if process.startswith("exited") else "",
            })
        return {"port": settings["port"], "first_user_port": settings["first_user_port"],
                "root_cert_trusted": registry.ROOT_CERT_TRUSTED.exists(),
                "ca": result[0], "users": result[1:]}

    @app.post("/api/users", status_code=201)
    def add_user(body: NewUser):
        with lifecycle:
            try:
                user = registry.add_user(body.name)
            except registry.RegistryError as exc:
                raise HTTPException(409 if "exists" in str(exc) else 400, str(exc))
            start_user(user["name"])
        return {"name": user["name"], "url": registry.base_url(user["port"])}

    @app.delete("/api/users/{name}")
    def remove_user(name: str):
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
        """Stop everything, delete all users, keys, certificates and logs, then start a new CA."""
        with lifecycle:
            services = [("ca", "The CA", settings["ca_port"])]
            services += [(f"user-{u['name']}", u["name"], u["port"]) for u in registry.list_users()]
            # A process we did not start would keep its old keys in memory after the files are gone.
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

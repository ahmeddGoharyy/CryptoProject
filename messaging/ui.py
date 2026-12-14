"""Member 6: web GUI served by the instance's own FastAPI app (open http://localhost:<port>/).

UIHub keeps what the page shows (cert status, peers, sessions, chat history, crypto steps) and
pushes every change to open browser tabs over Server-Sent Events. Its methods are thread-safe,
so peer route handlers, worker threads and common.steps can all call them.

Routes added by mount_ui(app, hub):
    GET  /                 the page (messaging/static/index.html)
    GET  /ui/static/...    CSS and JS
    GET  /ui/state         current snapshot (JSON)
    GET  /ui/events        live event stream (text/event-stream)
    POST /ui/send          {peer, text}        -> hub.on_send(peer, text)   (cipher mode comes from the session)
    POST /ui/handshake     {peer, kex, mode}   -> hub.on_handshake(peer, kex, mode)
                           kex: "DH" (signed Diffie-Hellman) or "RSA" (key transport), mode: "CBC" or "CFB"
    POST /ui/renew                             -> hub.on_renew()

Wiring (messaging/main.py):
    hub = UIHub("alice", 5002, directory_url="http://localhost:5000")
    hub.on_send, hub.on_handshake, hub.on_renew = ...
    common.steps.subscribe(hub.step)
    mount_ui(app, hub)
"""

import asyncio
import json
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

STATIC_DIR = Path(__file__).parent / "static"
MAX_STEPS = 500
KEEPALIVE_SECONDS = 15


def _now():
    return datetime.now(timezone.utc).isoformat()


def _sse(kind, data):
    return f"event: {kind}\ndata: {json.dumps(data)}\n\n"


class UIHub:
    def __init__(self, identity, port, directory_url=None):
        self.identity = identity
        self.port = port
        self.directory_url = directory_url  # app server, linked from the page header
        self.on_send = None        # on_send(peer_id, text)
        self.on_handshake = None   # on_handshake(peer_id, kex, mode); kex: DH | RSA, mode: CBC | CFB
        self.on_renew = None       # on_renew()

        self._lock = threading.Lock()
        self._subscribers = set()  # (event loop, asyncio.Queue) per open tab
        self._cert = {"status": "NONE", "subject": None, "issuer": None, "serial": None, "not_after": None}
        self._peers = {}
        self._sessions = {}       # peer_id -> {"kex", "mode"} chosen by the handshake initiator
        self._history = {}
        self._steps = deque(maxlen=MAX_STEPS)

    # ------------------------------------------------------------------ thread-safe API

    def step(self, category, title, detail=""):
        """Matches common.steps.subscribe's callback signature."""
        entry = {"category": category.upper(), "title": title, "detail": detail, "time": _now()}
        with self._lock:
            self._steps.append(entry)
            self._publish("step", entry)

    def message(self, peer_id, text, incoming=True, mode="CBC"):
        entry = {"peer": peer_id, "text": text, "incoming": incoming, "mode": mode, "time": _now()}
        with self._lock:
            self._history.setdefault(peer_id, []).append(entry)
            self._publish("message", entry)

    def error(self, title, message):
        """Logged as an ERROR step and shown as a toast in the page."""
        self.step("ERROR", title, message)
        with self._lock:
            self._publish("error", {"title": title, "message": message})

    def set_peers(self, peers):
        """peers: {peer_id: url} from the app server's directory; this instance is filtered out."""
        with self._lock:
            self._peers = {p: u for p, u in peers.items() if p != self.identity}
            self._publish("peers", {"peers": self._peers})

    def set_session(self, peer_id, established, kex=None, mode=None):
        """Call on both sides when a handshake completes (kex/mode as chosen by the initiator) or a session ends."""
        with self._lock:
            if established:
                self._sessions[peer_id] = {"kex": kex, "mode": mode}
            else:
                self._sessions.pop(peer_id, None)
            self._publish("session", {"peer": peer_id, "established": established, "kex": kex, "mode": mode})

    def session(self, peer_id):
        """{"kex", "mode"} of the session with peer_id, or None."""
        with self._lock:
            return self._sessions.get(peer_id)

    def set_cert(self, status, subject=None, issuer=None, serial=None, not_after=None):
        """status: VALID | PENDING | EXPIRED | NONE. not_after: aware datetime or None."""
        with self._lock:
            self._cert = {"status": status, "subject": subject, "issuer": issuer,
                          "serial": None if serial is None else str(serial),
                          "not_after": not_after.isoformat() if not_after else None}
            self._publish("cert", self._cert)

    def snapshot(self):
        with self._lock:
            return self._snapshot()

    # ------------------------------------------------------------------ internals

    def _snapshot(self):
        return {"identity": self.identity, "port": self.port, "directory_url": self.directory_url,
                "cert": self._cert,
                "peers": self._peers, "sessions": self._sessions,
                "history": self._history, "steps": list(self._steps)}

    def _publish(self, kind, data):
        # Called with self._lock held, so snapshot + subscribe never miss an event.
        for loop, q in list(self._subscribers):
            try:
                loop.call_soon_threadsafe(q.put_nowait, (kind, data))
            except RuntimeError:  # loop already closed
                self._subscribers.discard((loop, q))

    async def stream(self, request: Request):
        sub = (asyncio.get_running_loop(), asyncio.Queue())
        with self._lock:
            self._subscribers.add(sub)
            snapshot = self._snapshot()
        try:
            yield _sse("snapshot", snapshot)
            while not await request.is_disconnected():
                try:
                    kind, data = await asyncio.wait_for(sub[1].get(), KEEPALIVE_SECONDS)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                yield _sse(kind, data)
        finally:
            with self._lock:
                self._subscribers.discard(sub)

    def run_action(self, label, fn, *args):
        if fn is None:
            raise HTTPException(501, f"{label} is not wired up yet")
        try:
            fn(*args)
        except Exception as exc:  # reported to the page, then returned as 502
            detail = str(exc) or type(exc).__name__
            self.error(f"{label} failed", detail)
            raise HTTPException(502, detail) from exc


class SendRequest(BaseModel):
    peer: str
    text: str = Field(min_length=1, max_length=4000)


class HandshakeRequest(BaseModel):
    peer: str
    kex: Literal["DH", "RSA"] = "DH"
    mode: Literal["CBC", "CFB"] = "CBC"


def mount_ui(app: FastAPI, hub: UIHub):
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @router.get("/ui/state")
    def state():
        return hub.snapshot()

    @router.get("/ui/events")
    def events(request: Request):
        return StreamingResponse(hub.stream(request), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # Sync handlers: FastAPI runs them in its thread pool, so blocking network calls are fine.
    @router.post("/ui/send")
    def send(body: SendRequest):
        session = hub.session(body.peer)
        if session is None:
            raise HTTPException(409, f"No session with {body.peer}. Run the handshake first.")
        hub.run_action("Send", hub.on_send, body.peer, body.text)
        hub.message(body.peer, body.text, incoming=False, mode=session["mode"])
        return {"status": "delivered"}

    @router.post("/ui/handshake")
    def handshake(body: HandshakeRequest):
        hub.run_action("Handshake", hub.on_handshake, body.peer, body.kex, body.mode)
        return {"status": "established", "kex": body.kex, "mode": body.mode}

    @router.post("/ui/renew")
    def renew():
        hub.run_action("Renewal", hub.on_renew)
        return {"status": "renewed"}

    app.include_router(router, tags=["ui"])
    app.mount("/ui/static", StaticFiles(directory=STATIC_DIR), name="ui-static")

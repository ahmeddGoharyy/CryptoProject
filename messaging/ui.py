"""Member 6: web GUI served by the instance's own FastAPI app (open http://127.0.0.1:<port>/).

UIHub keeps what the page shows: certificate status, peers, sessions, chat history and crypto steps.
New steps, messages and errors also go into a numbered event list. The page asks for
GET /ui/state?since=<last id> every second and receives the current state plus the events it has
not seen yet. Before answering, the hub calls `on_refresh` (Node.refresh), which updates the peer
list and keeps the certificate valid, so no background threads are needed.

Routes added by mount_ui(app, hub):
    GET  /                 the page (messaging/static/index.html)
    GET  /ui/static/...    CSS and JS
    GET  /ui/state?since=N current state + events with id > N
    GET  /ui/state?full=1  current state + the whole chat history and step log (first page load)
    POST /ui/send          {peer, text}        -> hub.on_send(peer, text)   (cipher mode comes from the session)
    POST /ui/handshake     {peer, kex, mode}   -> hub.on_handshake(peer, kex, mode)
                           kex: "DH" (signed Diffie-Hellman) or "RSA" (key transport), mode: "CBC" or "CFB"
    POST /ui/renew                             -> hub.on_renew()
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

STATIC_DIR = Path(__file__).parent / "static"
MAX_EVENTS = 500


def _now():
    return datetime.now(timezone.utc).isoformat()


class UIHub:
    def __init__(self, identity, port, directory_url=None):
        self.identity = identity
        self.port = port
        self.directory_url = directory_url  # app server, linked from the page header
        self.on_send = None        # on_send(peer_id, text)
        self.on_handshake = None   # on_handshake(peer_id, kex, mode); kex: DH | RSA, mode: CBC | CFB
        self.on_renew = None       # on_renew()
        self.on_refresh = None     # on_refresh(), called before each /ui/state answer

        self.cert = {"status": "NONE", "subject": None, "issuer": None, "serial": None, "not_after": None}
        self.peers = {}           # peer_id -> url
        self.sessions = {}        # peer_id -> {"kex", "mode"} chosen by the handshake initiator
        self.history = {}         # peer_id -> [message]
        self.steps = []           # every crypto step, oldest first
        self.events = []          # [{"id", "kind": step | message | error, "data"}]
        self.next_id = 1

    def _event(self, kind, data):
        self.events.append({"id": self.next_id, "kind": kind, "data": data})
        self.next_id += 1
        self.events = self.events[-MAX_EVENTS:]

    # ------------------------------------------------------------------ called by the instance

    def step(self, category, title, detail=""):
        """Matches common.steps.subscribe's callback signature."""
        entry = {"category": category.upper(), "title": title, "detail": detail, "time": _now()}
        self.steps = (self.steps + [entry])[-MAX_EVENTS:]
        self._event("step", entry)

    def message(self, peer_id, text, incoming=True, mode="CBC"):
        entry = {"peer": peer_id, "text": text, "incoming": incoming, "mode": mode, "time": _now()}
        self.history.setdefault(peer_id, []).append(entry)
        self._event("message", entry)

    def error(self, title, message):
        """Logged as an ERROR step and shown as a toast in the page."""
        self.step("ERROR", title, message)
        self._event("error", {"title": title, "message": message})

    def set_peers(self, peers):
        """peers: {peer_id: url} from the app server's directory; this instance is filtered out."""
        self.peers = {p: u for p, u in peers.items() if p != self.identity}

    def peer_url(self, peer_id):
        """Base URL of a peer from the directory, or None if it is not listed."""
        return self.peers.get(peer_id)

    def set_session(self, peer_id, established, kex=None, mode=None):
        """Call on both sides when a handshake completes (kex/mode as chosen by the initiator) or a session ends."""
        if established:
            self.sessions[peer_id] = {"kex": kex, "mode": mode}
        else:
            self.sessions.pop(peer_id, None)

    def session(self, peer_id):
        """{"kex", "mode"} of the session with peer_id, or None."""
        return self.sessions.get(peer_id)

    def set_cert(self, status, subject=None, issuer=None, serial=None, not_after=None):
        """status: VALID | PENDING | EXPIRED | NONE. not_after: aware datetime or None."""
        self.cert = {"status": status, "subject": subject, "issuer": issuer,
                     "serial": None if serial is None else str(serial),
                     "not_after": not_after.isoformat() if not_after else None}

    # ------------------------------------------------------------------ read by the page

    def snapshot(self, since=0, full=True):
        state = {"identity": self.identity, "port": self.port, "directory_url": self.directory_url,
                 "cert": self.cert, "peers": self.peers, "sessions": self.sessions,
                 "last_id": self.next_id - 1,
                 "events": [e for e in self.events if e["id"] > since]}
        if full:  # first load: the whole history instead of events
            state["history"] = self.history
            state["steps"] = self.steps
            state["events"] = []
        return state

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
    def state(since: int = 0, full: bool = False):
        if hub.on_refresh is not None:
            hub.on_refresh()
        return hub.snapshot(since, full)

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

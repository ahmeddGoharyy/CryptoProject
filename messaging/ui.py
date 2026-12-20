# The instance's web GUI: page state, a numbered event list the page polls, and the /ui/* routes.

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

STATIC_DIR = Path(__file__).parent / "static"
# Keep at most this many events and crypto steps in memory.
MAX_EVENTS = 500


def _now():
    return datetime.now(timezone.utc).isoformat()


class UIHub:
    """Everything the page shows. The Node updates it; the page reads it through GET /ui/state."""
    def __init__(self, identity, port, directory_url=None):
        self.identity = identity
        self.port = port
        self.directory_url = directory_url
        # Set in main.py to the Node methods that do the real work.
        self.on_send = None
        self.on_handshake = None
        self.on_renew = None
        self.on_refresh = None

        self.cert = {"status": "NONE", "subject": None, "issuer": None, "serial": None, "not_after": None}
        self.peers = {}
        self.sessions = {}
        self.history = {}
        self.steps = []
        self.events = []
        self.next_id = 1

    def _event(self, kind, data):
        """Add an event with the next id, so the page can ask only for what is new."""
        self.events.append({"id": self.next_id, "kind": kind, "data": data})
        self.next_id += 1
        self.events = self.events[-MAX_EVENTS:]


    def step(self, category, title, detail="", values=None):
        """One crypto step for the steps panel (subscribed to common.steps). values: label -> full value text."""
        entry = {"category": category.upper(), "title": title, "detail": detail,
                 "values": dict(values or {}), "time": _now()}
        self.steps = (self.steps + [entry])[-MAX_EVENTS:]
        self._event("step", entry)

    def message(self, peer_id, text, incoming=True, mode="CBC"):
        """A chat message, sent or received."""
        entry = {"peer": peer_id, "text": text, "incoming": incoming, "mode": mode, "time": _now()}
        self.history.setdefault(peer_id, []).append(entry)
        self._event("message", entry)

    def error(self, title, message):
        """An error: shown as a step and as a pop-up on the page."""
        self.step("ERROR", title, message)
        self._event("error", {"title": title, "message": message})

    def set_peers(self, peers):
        """The other users from the launcher's directory."""
        self.peers = {p: u for p, u in peers.items() if p != self.identity}

    def peer_url(self, peer_id):
        return self.peers.get(peer_id)

    def set_session(self, peer_id, established, kex=None, mode=None):
        """Show or clear the session with a peer."""
        if established:
            self.sessions[peer_id] = {"kex": kex, "mode": mode}
        else:
            self.sessions.pop(peer_id, None)

    def session(self, peer_id):
        return self.sessions.get(peer_id)

    def set_cert(self, status, subject=None, issuer=None, serial=None, not_after=None):
        """Update the certificate card."""
        self.cert = {"status": status, "subject": subject, "issuer": issuer,
                     "serial": None if serial is None else str(serial),
                     "not_after": not_after.isoformat() if not_after else None}


    def snapshot(self, since=0, full=True):
        """The page's view: full state on first load, or only the events after `since`."""
        state = {"identity": self.identity, "port": self.port, "directory_url": self.directory_url,
                 "cert": self.cert, "peers": self.peers, "sessions": self.sessions,
                 "last_id": self.next_id - 1,
                 "events": [e for e in self.events if e["id"] > since]}
        if full:
            state["history"] = self.history
            state["steps"] = self.steps
            state["events"] = []
        return state

    def run_action(self, label, fn, *args):
        """Run a button action; if it fails, report it on the page and answer 502."""
        if fn is None:
            raise HTTPException(501, f"{label} is not wired up yet")
        try:
            fn(*args)
        except Exception as exc:
            detail = str(exc) or type(exc).__name__
            self.error(f"{label} failed", detail)
            raise HTTPException(502, detail) from exc


class SendRequest(BaseModel):
    """Body of POST /ui/send."""
    peer: str
    text: str = Field(min_length=1, max_length=4000)


class HandshakeRequest(BaseModel):
    """Body of POST /ui/handshake: the peer and the initiator's choices."""
    peer: str
    kex: Literal["DH", "RSA"] = "DH"
    mode: Literal["CBC", "CFB"] = "CBC"


def mount_ui(app: FastAPI, hub: UIHub):
    """Add the GUI page and its /ui/* API to the instance app."""
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @router.get("/ui/state")
    def state(since: int = 0, full: bool = False):
        """Polled every second by the page. Also runs the periodic work (peer list, certificate renewal)."""
        if hub.on_refresh is not None:
            hub.on_refresh()
        return hub.snapshot(since, full)

    @router.post("/ui/send")
    def send(body: SendRequest):
        """Send a message to a peer that we have a session with."""
        session = hub.session(body.peer)
        if session is None:
            raise HTTPException(409, f"No session with {body.peer}. Run the handshake first.")
        hub.run_action("Send", hub.on_send, body.peer, body.text)
        hub.message(body.peer, body.text, incoming=False, mode=session["mode"])
        return {"status": "delivered"}

    @router.post("/ui/handshake")
    def handshake(body: HandshakeRequest):
        """Start a handshake with the chosen kex and mode."""
        hub.run_action("Handshake", hub.on_handshake, body.peer, body.kex, body.mode)
        return {"status": "established", "kex": body.kex, "mode": body.mode}

    @router.post("/ui/renew")
    def renew():
        """Ask the CA for a new certificate now."""
        hub.run_action("Renewal", hub.on_renew)
        return {"status": "renewed"}

    app.include_router(router, tags=["ui"])
    app.mount("/ui/static", StaticFiles(directory=STATIC_DIR), name="ui-static")

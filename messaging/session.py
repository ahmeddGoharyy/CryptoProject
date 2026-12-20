# Session keys agreed in a handshake. Kept in memory only: they are gone when the instance restarts.

from dataclasses import dataclass


class NoSessionError(Exception):
    """Sending or receiving without a session (answered with 409)."""
    pass


@dataclass(frozen=True)
class Session:
    """Everything one side needs to talk to a peer: the chosen kex and mode and the two session keys."""
    peer: str
    kex: str
    mode: str
    aes_key: bytes
    hmac_key: bytes
    initiator: bool


class SessionTable:
    """Current sessions, one per peer."""
    def __init__(self):
        self.sessions = {}

    def set(self, session: Session) -> None:
        self.sessions[session.peer] = session

    def get(self, peer: str):
        return self.sessions.get(peer)

    def drop(self, peer: str) -> bool:
        return self.sessions.pop(peer, None) is not None

    def peers(self):
        return sorted(self.sessions)

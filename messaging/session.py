"""Member 6: session table: peer_id -> Session(kex, mode, aes_key, hmac_key).

kex and mode are chosen by the handshake initiator and fixed for the session (Architecture.md 7).
A new handshake with the same peer replaces the old session.
"""

from dataclasses import dataclass


class NoSessionError(Exception):
    """No handshake has been done with this peer (HTTP 409: the sender should redo the handshake)."""


@dataclass(frozen=True)
class Session:
    peer: str
    kex: str         # "DH" | "RSA"
    mode: str        # "CBC" | "CFB"
    aes_key: bytes   # 16 bytes
    hmac_key: bytes  # 32 bytes
    initiator: bool


class SessionTable:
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

# One running instance: ties the PKI, handshake and message code to the GUI and the HTTP API.

import httpx

from common.errors import (CAUnavailableError, CertError, EnrollmentError, HandshakeError,
                           IntegrityError, PeerUnavailableError)
from common.steps import emit
from messaging import client, handshake, messages
from messaging.session import NoSessionError, SessionTable
from pki import enrollment, storage
from pki.config import ConfigError, load_config
from pki.verify import fetch_and_verify, load_root


class Node:
    """Holds the identity, the GUI hub and the session table."""
    def __init__(self, identity: str, hub, directory_url: str = None, sessions: SessionTable = None):
        self.identity = identity
        self.hub = hub
        self.directory_url = directory_url
        self.sessions = sessions or SessionTable()
        self.last_cert_error = None


    def _private_key(self):
        """Our RSA private key, read from data/<identity>/."""
        keys = storage.load_keypair(self.identity)
        if keys is None:
            raise HandshakeError("this instance has no RSA key yet (certificate enrollment has not run)")
        return keys[1]

    def _show_cert(self, status, cert=None):
        """Update the certificate card in the GUI."""
        if cert is None:
            self.hub.set_cert(status)
        else:
            self.hub.set_cert(status, subject=cert["subject"], issuer=cert["issuer"],
                              serial=cert["serial"], not_after=cert["not_after"])

    def check_certificate(self) -> dict:
        """Make sure we have a valid certificate; enroll or renew if not."""
        keys = storage.load_keypair(self.identity)
        if keys is not None:
            root = load_root(load_config(self.identity)["root_ca_cert"])
            status, cert = enrollment.local_status(self.identity, keys[0], root)
            if status == enrollment.VALID:
                self._show_cert("VALID", cert)
                return cert
            self._show_cert("EXPIRED" if status == enrollment.EXPIRED else "PENDING", cert)
        else:
            self._show_cert("PENDING")
        cert = enrollment.ensure_certificate(self.identity)
        self._show_cert("VALID", cert)
        return cert

    def renew(self) -> None:
        """The GUI's Renew button."""
        cert = enrollment.renew_now(self.identity)
        self._show_cert("VALID", cert)

    def refresh(self) -> None:
        """Called on every GUI poll: update the peer list from the launcher and keep our certificate valid."""
        if self.directory_url:
            try:
                users = httpx.get(f"{self.directory_url}/api/users", timeout=2).json()["users"]
                self.hub.set_peers({u["name"]: u["url"] for u in users})
            except (httpx.HTTPError, KeyError, ValueError):
                pass
        try:
            self.check_certificate()
            self.last_cert_error = None
        except (CAUnavailableError, EnrollmentError, CertError, ConfigError, ValueError) as exc:
            message = str(exc) or type(exc).__name__
            # Show each certificate error only once, not on every poll.
            if message != self.last_cert_error:
                self.last_cert_error = message
                self.hub.error("Certificate problem", message)


    def verify_peer(self, peer: str):
        """Fetch and check a peer's certificate; returns its public key."""
        return fetch_and_verify(self.identity, peer)

    def _remember(self, session) -> None:
        """Store a new session and show it in the GUI."""
        self.sessions.set(session)
        self.hub.set_session(session.peer, True, session.kex, session.mode)

    def _forget(self, peer: str) -> None:
        """Drop a session (e.g. the peer restarted) and show that in the GUI."""
        if self.sessions.drop(peer):
            self.hub.set_session(peer, False)

    def start_handshake(self, peer: str, kex: str, mode: str) -> None:
        """GUI action: run the handshake with peer using the chosen key exchange and cipher mode. Our own certificate is checked first, because the peer will verify it."""
        url = self.hub.peer_url(peer)
        if url is None:
            raise ValueError(f"{peer} is not in the user directory")
        self.check_certificate()
        try:
            session = handshake.initiate(self.identity, self._private_key(), peer, url, kex, mode, self.verify_peer)
        except (CertError, HandshakeError) as exc:
            emit("ERROR", f"Handshake with {peer} aborted", str(exc))
            raise
        self._remember(session)

    def send(self, peer: str, text: str) -> None:
        """GUI action: encrypt and send a message to peer."""
        session = self.sessions.get(peer)
        if session is None:
            raise NoSessionError(f"no session with {peer}; run the handshake first")
        url = self.hub.peer_url(peer)
        if url is None:
            raise ValueError(f"{peer} is not in the user directory")
        status, body = client.post_message(url, messages.seal(session, self.identity, text))
        # The peer lost its session keys: drop ours too, so the user runs a new handshake.
        if status == 409:
            self._forget(peer)
            raise NoSessionError(f"{peer} has no session with you (it may have restarted). Run the handshake again.")
        if status == 401:
            self._forget(peer)
            raise IntegrityError(f"{peer} rejected the message: {client.detail(body)}. Run the handshake again.")
        if status != 200:
            raise PeerUnavailableError(f"{peer} answered HTTP {status}: {client.detail(body)}")
        emit("ENCRYPT", f"Message delivered to {peer}", f"POST /message → 200, AES-128-{session.mode} + HMAC")


    def handle_handshake(self, request) -> dict:
        """A peer started a handshake with us."""
        try:
            session, response = handshake.respond(self.identity, self._private_key(), request, self.verify_peer)
        except (CertError, HandshakeError, CAUnavailableError) as exc:
            self.hub.error(f"Handshake from {request.from_} rejected", str(exc))
            raise
        self._remember(session)
        return response

    def handle_message(self, request) -> None:
        """A peer sent us a message: check, decrypt and show it."""
        peer = request.from_
        session = self.sessions.get(peer)
        if session is None:
            raise NoSessionError(f"no session with {peer}; handshake first")
        try:
            text = messages.open_message(session, request)
        except IntegrityError as exc:
            self.hub.error(f"Message from {peer} dropped", str(exc))
            raise
        self.hub.message(peer, text, incoming=True, mode=session.mode)

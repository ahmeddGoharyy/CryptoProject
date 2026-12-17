"""Member 6: one messaging instance: keys, certificate upkeep, sessions, handshakes and messages.

main.py builds a Node and wires it to the GUI (hub.on_handshake / on_send / on_renew / on_refresh)
and to the peer routes in server.py (/handshake, /message). Everything the user should see goes
through the hub (state, toasts) or common.steps.emit (crypto steps).

There are no background threads: refresh() runs each time the page polls /ui/state. It reloads the
peer list from the app server and makes sure our certificate is valid (enrolling or renewing it).
"""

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
    def __init__(self, identity: str, hub, directory_url: str = None, sessions: SessionTable = None):
        self.identity = identity
        self.hub = hub
        self.directory_url = directory_url
        self.sessions = sessions or SessionTable()
        self.last_cert_error = None  # shown once, not on every poll

    # ------------------------------------------------------------ keys and certificate

    def _private_key(self):
        keys = storage.load_keypair(self.identity)
        if keys is None:
            raise HandshakeError("this instance has no RSA key yet (certificate enrollment has not run)")
        return keys[1]

    def _show_cert(self, status, cert=None):
        if cert is None:
            self.hub.set_cert(status)
        else:
            self.hub.set_cert(status, subject=cert["subject"], issuer=cert["issuer"],
                              serial=cert["serial"], not_after=cert["not_after"])

    def check_certificate(self) -> dict:
        """Make sure our own certificate is valid, enrolling or renewing if needed."""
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
        """GUI Renew button (also the way back after the CA revoked our certificate)."""
        cert = enrollment.renew_now(self.identity)
        self._show_cert("VALID", cert)

    def refresh(self) -> None:
        """Called on every page poll: update the peer list and keep the certificate valid."""
        if self.directory_url:
            try:
                users = httpx.get(f"{self.directory_url}/api/users", timeout=2).json()["users"]
                self.hub.set_peers({u["name"]: u["url"] for u in users})
            except (httpx.HTTPError, KeyError, ValueError):
                pass  # app server down or restarting; keep the last known peers
        try:
            self.check_certificate()
            self.last_cert_error = None
        except (CAUnavailableError, EnrollmentError, CertError, ConfigError, ValueError) as exc:
            message = str(exc) or type(exc).__name__
            if message != self.last_cert_error:  # report each new problem once; retried on every poll
                self.last_cert_error = message
                self.hub.error("Certificate problem", message)

    # ------------------------------------------------------------ actions from the GUI

    def verify_peer(self, peer: str):
        return fetch_and_verify(self.identity, peer)

    def _remember(self, session) -> None:
        self.sessions.set(session)
        self.hub.set_session(session.peer, True, session.kex, session.mode)

    def _forget(self, peer: str) -> None:
        if self.sessions.drop(peer):
            self.hub.set_session(peer, False)

    def start_handshake(self, peer: str, kex: str, mode: str) -> None:
        """GUI: run the handshake with `peer` using the chosen key exchange and cipher mode."""
        url = self.hub.peer_url(peer)
        if url is None:
            raise ValueError(f"{peer} is not in the user directory")
        self.check_certificate()  # the peer will fetch ours from the CA, so it must be valid
        try:
            session = handshake.initiate(self.identity, self._private_key(), peer, url, kex, mode, self.verify_peer)
        except (CertError, HandshakeError) as exc:
            emit("ERROR", f"Handshake with {peer} aborted", str(exc))
            raise
        self._remember(session)

    def send(self, peer: str, text: str) -> None:
        """GUI: encrypt and send `text` to `peer` with the session's keys and cipher mode."""
        session = self.sessions.get(peer)
        if session is None:
            raise NoSessionError(f"no session with {peer}; run the handshake first")
        url = self.hub.peer_url(peer)
        if url is None:
            raise ValueError(f"{peer} is not in the user directory")
        status, body = client.post_message(url, messages.seal(session, self.identity, text))
        if status == 409:
            self._forget(peer)
            raise NoSessionError(f"{peer} has no session with you (it may have restarted). Run the handshake again.")
        if status == 401:
            self._forget(peer)
            raise IntegrityError(f"{peer} rejected the message: {client.detail(body)}. Run the handshake again.")
        if status != 200:
            raise PeerUnavailableError(f"{peer} answered HTTP {status}: {client.detail(body)}")
        emit("ENCRYPT", f"Message delivered to {peer}", f"POST /message → 200, AES-128-{session.mode} + HMAC")

    # ------------------------------------------------------------ requests from peers

    def handle_handshake(self, request) -> dict:
        try:
            session, response = handshake.respond(self.identity, self._private_key(), request, self.verify_peer)
        except (CertError, HandshakeError, CAUnavailableError) as exc:
            self.hub.error(f"Handshake from {request.from_} rejected", str(exc))
            raise
        self._remember(session)
        return response

    def handle_message(self, request) -> None:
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

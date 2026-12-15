"""Exceptions shared across modules. Messaging maps them to HTTP codes and GUI errors."""


class CertError(Exception):
    """Peer certificate is missing, expired, badly signed, or for the wrong identity."""


class CAUnavailableError(Exception):
    """The CA server could not be reached."""


class EnrollmentError(Exception):
    """The CA rejected an enrollment or renewal request."""


class HandshakeError(Exception):
    """A DH handshake signature failed or the peer response was invalid."""


class PeerUnavailableError(Exception):
    """Another instance could not be reached over HTTP."""


class IntegrityError(Exception):
    """HMAC mismatch: the message was tampered with or keys do not match."""

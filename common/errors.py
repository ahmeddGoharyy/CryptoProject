# Error types shared by the modules, so each layer can tell failures apart.

# A certificate is missing, expired, revoked, badly signed or for the wrong subject.
class CertError(Exception):
    pass


# The CA cannot be reached.
class CAUnavailableError(Exception):
    pass


# The CA refused to issue or renew our certificate.
class EnrollmentError(Exception):
    pass


# The peer's handshake answer did not check out (bad signature, key mismatch...).
class HandshakeError(Exception):
    pass


# The peer instance cannot be reached.
class PeerUnavailableError(Exception):
    pass


# A message failed its HMAC check.
class IntegrityError(Exception):
    pass

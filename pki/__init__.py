"""Member 5: instance initialization and certificate handling.

    ensure_certificate(identity) -> cert PEM     enroll or renew if needed (pki.enrollment)
    fetch_and_verify(peer_id) -> peer_rsa_pub    fetch from the CA and verify (pki.verify)
"""

from pki.enrollment import ensure_certificate
from pki.verify import fetch_and_verify

__all__ = ["ensure_certificate", "fetch_and_verify"]

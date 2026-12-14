"""Member 5: fetch a peer certificate from the CA and verify it."""


def fetch_and_verify(peer_id: str):
    """Check CA signature -> validity dates -> subject == peer_id. Return peer RSA pub.

    Raises common.errors.CertError on any failure.
    """
    raise NotImplementedError

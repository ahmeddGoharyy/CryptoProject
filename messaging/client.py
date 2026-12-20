# HTTP calls from one instance to another.

import httpx

from common.errors import PeerUnavailableError

TIMEOUT = 30.0


def _post(url: str, body: dict):
    """POST a JSON body and return (status code, JSON body). A connection failure becomes PeerUnavailableError."""
    try:
        response = httpx.post(url, json=body, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise PeerUnavailableError(f"peer unreachable at {url}: {exc.__class__.__name__}") from None
    try:
        data = response.json()
    except ValueError:
        data = {}
    return response.status_code, data if isinstance(data, dict) else {}


def post_handshake(peer_url: str, body: dict):
    """Send the first handshake message to the peer."""
    return _post(f"{peer_url.rstrip('/')}/handshake", body)


def post_message(peer_url: str, body: dict):
    """Send an encrypted message to the peer."""
    return _post(f"{peer_url.rstrip('/')}/message", body)


def detail(body: dict) -> str:
    value = body.get("detail", "")
    return value if isinstance(value, str) else str(value)

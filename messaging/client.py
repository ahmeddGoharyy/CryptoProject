"""Member 6: outgoing HTTP calls to peers (start handshake, send message).

Each call returns (status_code, json_body). A peer that cannot be reached raises
PeerUnavailableError; the caller decides what each status code means.
"""

import httpx

from common.errors import PeerUnavailableError

TIMEOUT = 30.0  # the responder fetches and verifies our certificate before answering


def _post(url: str, body: dict):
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
    return _post(f"{peer_url.rstrip('/')}/handshake", body)


def post_message(peer_url: str, body: dict):
    return _post(f"{peer_url.rstrip('/')}/message", body)


def detail(body: dict) -> str:
    value = body.get("detail", "")
    return value if isinstance(value, str) else str(value)

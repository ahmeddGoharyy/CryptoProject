# HTTP calls from an instance to the CA. Each returns (status code, JSON body).

import httpx

from common.errors import CAUnavailableError

TIMEOUT = 10.0


def _call(method: str, url: str, **kwargs):
    """Send one request. A connection failure becomes CAUnavailableError."""
    try:
        response = httpx.request(method, url, timeout=TIMEOUT, **kwargs)
    except httpx.HTTPError as exc:
        raise CAUnavailableError(f"CA unreachable at {url}: {exc.__class__.__name__}") from None
    try:
        body = response.json()
    except ValueError:
        body = {}
    return response.status_code, body if isinstance(body, dict) else {}


def detail(body: dict) -> str:
    """The human-readable error text from a CA response."""
    value = body.get("detail", "")
    return value if isinstance(value, str) else str(value)


def enroll(ca_url: str, csr_pem: bytes, token: str):
    """POST /enroll with our CSR and enrollment token."""
    return _call("POST", f"{ca_url}/enroll", json={"csr": csr_pem.decode("ascii"), "token": token})


def renew(ca_url: str, csr_pem: bytes, token: str):
    """POST /renew with a new CSR and our token."""
    return _call("POST", f"{ca_url}/renew", json={"csr": csr_pem.decode("ascii"), "token": token})


def get_certificate(ca_url: str, identity: str):
    """GET /certificate/<identity>: fetch someone's current certificate."""
    return _call("GET", f"{ca_url}/certificate/{identity}")

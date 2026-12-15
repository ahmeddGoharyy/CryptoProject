"""Member 5: HTTP calls to the CA (/enroll, /renew, /certificate/<id>). Bodies are JSON, PEM as text.

Every call returns (status_code, json_body). A CA that cannot be reached raises CAUnavailableError;
mapping the status codes to errors is up to the caller, because it differs per situation.
"""

import httpx

from common.errors import CAUnavailableError

TIMEOUT = 10.0


def _call(method: str, url: str, **kwargs):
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
    value = body.get("detail", "")
    return value if isinstance(value, str) else str(value)


def enroll(ca_url: str, csr_pem: bytes, token: str):
    return _call("POST", f"{ca_url}/enroll", json={"csr": csr_pem.decode("ascii"), "token": token})


def renew(ca_url: str, csr_pem: bytes, token: str):
    return _call("POST", f"{ca_url}/renew", json={"csr": csr_pem.decode("ascii"), "token": token})


def get_certificate(ca_url: str, identity: str):
    return _call("GET", f"{ca_url}/certificate/{identity}")

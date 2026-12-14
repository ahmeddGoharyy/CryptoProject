"""Member 5: HTTP calls to the CA, with failures mapped to the shared error classes.

Connection problems raise CAUnavailableError. Other non-2xx answers raise CARejected, which the
callers turn into EnrollmentError or CertError depending on the situation.
"""

import httpx

from common.errors import CAUnavailableError

TIMEOUT_SECONDS = 10


class CARejected(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT_SECONDS)


def _certificate_from(response) -> bytes:
    if response.is_success:
        try:
            return response.json()["certificate"].encode("ascii")
        except (ValueError, KeyError, AttributeError):
            raise CARejected(response.status_code, "CA answer has no certificate") from None
    try:
        detail = response.json().get("detail", response.reason_phrase)
    except ValueError:
        detail = response.reason_phrase
    raise CARejected(response.status_code, str(detail))


def _call(method: str, url: str, **kwargs):
    try:
        with _client() as client:
            return client.request(method, url, **kwargs)
    except httpx.HTTPError as exc:
        raise CAUnavailableError(f"CA unreachable at {url}: {exc}") from None


def request_certificate(ca_url: str, path: str, csr_pem: bytes, token: str) -> bytes:
    """POST /enroll or /renew. Returns the issued certificate PEM."""
    response = _call("POST", f"{ca_url}{path}", json={"csr": csr_pem.decode("ascii"), "token": token})
    return _certificate_from(response)


def fetch_certificate(ca_url: str, identity: str) -> bytes:
    """GET /certificate/<identity>. Returns the certificate PEM."""
    return _certificate_from(_call("GET", f"{ca_url}/certificate/{identity}"))

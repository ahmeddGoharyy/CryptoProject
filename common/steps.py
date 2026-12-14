"""Crypto step log. Every module reports its cryptographic steps here so the GUI can show them.

The GUI subscribes once and drains events onto its "Crypto steps" panel.
Categories: "KEYGEN", "CERT", "HANDSHAKE", "ENCRYPT", "DECRYPT", "HMAC", "ERROR".
"""


def emit(category: str, title: str, detail: str = "") -> None:
    raise NotImplementedError


def subscribe(callback) -> None:
    raise NotImplementedError

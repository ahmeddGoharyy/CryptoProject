"""Crypto step log. Every module reports its cryptographic steps here so the GUI can show them.

The GUI subscribes once (messaging/main.py: steps.subscribe(hub.step)) and receives every event.
Categories: "KEYGEN", "CERT", "HANDSHAKE", "ENCRYPT", "DECRYPT", "HMAC", "ERROR".
"""

_subscribers = []


def emit(category: str, title: str, detail: str = "") -> None:
    for callback in list(_subscribers):
        callback(category, title, detail)


def subscribe(callback) -> None:
    """callback(category, title, detail)."""
    _subscribers.append(callback)


def unsubscribe(callback) -> None:
    """Remove a callback added with subscribe (used by tests)."""
    if callback in _subscribers:
        _subscribers.remove(callback)

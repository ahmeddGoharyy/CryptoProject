"""Crypto step log. Every module reports its cryptographic steps here so the GUI can show them.

The GUI subscribes once and receives every event.
Categories: "KEYGEN", "CERT", "HANDSHAKE", "ENCRYPT", "DECRYPT", "HMAC", "ERROR".
"""

import threading

_subscribers = []
_lock = threading.Lock()


def emit(category: str, title: str, detail: str = "") -> None:
    with _lock:
        callbacks = list(_subscribers)
    for callback in callbacks:
        callback(category, title, detail)


def subscribe(callback) -> None:
    """callback(category, title, detail), called on the emitting thread."""
    with _lock:
        _subscribers.append(callback)

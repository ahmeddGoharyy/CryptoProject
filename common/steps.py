# Crypto step reporting. Crypto code calls emit(); the instance GUI subscribes and shows each step.

# Functions called for every step, e.g. the GUI's hub.step.
_subscribers = []


def emit(category: str, title: str, detail: str = "") -> None:
    """Report one crypto step, e.g. emit("KEYGEN", "RSA key pair generated", "2048-bit")."""
    for callback in list(_subscribers):
        callback(category, title, detail)


def subscribe(callback) -> None:
    """Start receiving steps."""
    _subscribers.append(callback)


def unsubscribe(callback) -> None:
    """Stop receiving steps."""
    if callback in _subscribers:
        _subscribers.remove(callback)

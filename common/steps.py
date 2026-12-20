# Crypto step reporting. Crypto code calls emit(); the instance GUI subscribes and shows each step.

# Functions called for every step, e.g. the GUI's hub.step.
_subscribers = []


def emit(category: str, title: str, detail: str = "", values: dict = None) -> None:
    """Report one crypto step, e.g. emit("KEYGEN", "RSA key pair generated", "2048-bit").

    values maps a label to the full value (bytes are shown as hex, ints as hex with 0x); the GUI shows each one
    in full with a copy button.
    """
    shown = {label: _display(v) for label, v in (values or {}).items()}
    for callback in list(_subscribers):
        callback(category, title, detail, shown)


def _display(value) -> str:
    """A value as the full text shown in the GUI."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, int) and not isinstance(value, bool):
        return f"0x{value:x}"
    return str(value)


def subscribe(callback) -> None:
    """Start receiving steps."""
    _subscribers.append(callback)


def unsubscribe(callback) -> None:
    """Stop receiving steps."""
    if callback in _subscribers:
        _subscribers.remove(callback)

"""All members: shared helpers in common/ (encoding, step events)."""

import pytest

from common import steps
from common.encoding import b64d, b64e, bytes_to_int, int_to_bytes


def test_base64_round_trip():
    for data in (b"", b"\x00", bytes(range(256))):
        assert b64d(b64e(data)) == data


@pytest.mark.parametrize("bad", ["%%%", "AAA", "A===", "ä", None])
def test_base64_rejects_garbage(bad):
    with pytest.raises(ValueError):
        b64d(bad)


def test_int_bytes_round_trip():
    for n in (0, 1, 255, 256, 2**2048 - 1):
        assert bytes_to_int(int_to_bytes(n)) == n
    assert int_to_bytes(0) == b"\x00"
    assert int_to_bytes(256) == b"\x01\x00"
    with pytest.raises(ValueError):
        int_to_bytes(-1)
    with pytest.raises(ValueError):
        bytes_to_int(b"")


def test_steps_reach_subscribers_until_unsubscribed():
    seen = []
    callback = lambda c, t, d="": seen.append((c, t, d))  # noqa: E731
    steps.subscribe(callback)
    steps.emit("CERT", "checked", "detail")
    steps.unsubscribe(callback)
    steps.emit("CERT", "ignored")
    assert seen == [("CERT", "checked", "detail")]

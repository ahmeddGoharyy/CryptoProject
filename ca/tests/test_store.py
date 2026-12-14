"""Member 4: tests for the issued-certificate store."""

import pytest

from ca import store


def test_save_then_get(tmp_path):
    store.save_certificate("alice", b"CERT-1", tmp_path)
    assert store.get_certificate("alice", tmp_path) == b"CERT-1"
    assert store.has_certificate("alice", tmp_path)


def test_overwrite_keeps_latest(tmp_path):
    store.save_certificate("alice", b"old", tmp_path)
    store.save_certificate("alice", b"new", tmp_path)
    assert store.get_certificate("alice", tmp_path) == b"new"


def test_unknown_identity_raises_keyerror(tmp_path):
    with pytest.raises(KeyError):
        store.get_certificate("bob", tmp_path)
    assert not store.has_certificate("bob", tmp_path)


@pytest.mark.parametrize("bad", ["", "../evil", "a/b", "a\b", ".hidden", "x" * 65, "sp ace"])
def test_unsafe_identities_rejected(tmp_path, bad):
    assert not store.is_valid_identity(bad)
    with pytest.raises(ValueError):
        store.save_certificate(bad, b"x", tmp_path)
    with pytest.raises(KeyError):
        store.get_certificate(bad, tmp_path)

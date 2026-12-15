"""Member 3: SHA-256 tests ("abc", empty string) and HMAC RFC 4231 vectors."""

import pytest

from sha256_hmac.hmac_sha256 import hmac_equal, hmac_sha256
from sha256_hmac.sha256 import H0, K, pad, sha256

h = bytes.fromhex


# ---------- SHA-256 ----------

@pytest.mark.parametrize("msg, digest", [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),  # FIPS 180-2 B.1
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",              # FIPS 180-2 B.2 (2 blocks)
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopq"
     b"klmnopqrlmnopqrsmnopqrstnopqrstu",                                      # NIST 896-bit example
     "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
    (b"The quick brown fox jumps over the lazy dog",
     "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"),
])
def test_sha256_known_vectors(msg, digest):
    assert sha256(msg) == h(digest)


def test_sha256_million_a():
    # FIPS 180-2 B.3: one million repetitions of "a" (15,625 blocks)
    assert sha256(b"a" * 1_000_000) == h("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")


def test_sha256_output_is_32_bytes_and_deterministic():
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
        d = sha256(b"x" * n)
        assert isinstance(d, bytes) and len(d) == 32
        assert sha256(b"x" * n) == d


def test_sha256_accepts_bytearray_and_rejects_str():
    assert sha256(bytearray(b"abc")) == sha256(b"abc")
    with pytest.raises(TypeError):
        sha256("abc")


def test_sha256_avalanche():
    # flipping one input bit changes roughly half of the 256 output bits
    a, b = sha256(b"abc"), sha256(b"abd")
    changed = bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")
    assert 80 < changed < 176


@pytest.mark.parametrize("n, blocks", [(0, 1), (55, 1), (56, 2), (63, 2), (64, 2), (119, 2), (120, 3)])
def test_padding_boundaries(n, blocks):
    p = pad(b"a" * n)
    assert len(p) == 64 * blocks
    assert p[n] == 0x80
    assert int.from_bytes(p[-8:], "big") == n * 8
    assert p[n + 1:-8] == b"\x00" * (len(p) - n - 9)


def test_constants():
    assert len(H0) == 8 and len(K) == 64
    assert H0[0] == 0x6A09E667 and H0[7] == 0x5BE0CD19
    assert K[0] == 0x428A2F98 and K[63] == 0xC67178F2


# ---------- HMAC-SHA256 (RFC 4231) ----------

LONG_KEY = b"\xaa" * 131

@pytest.mark.parametrize("key, data, tag", [
    (b"\x0b" * 20, b"Hi There",                                                   # case 1
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?",                                    # case 2
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (b"\xaa" * 20, b"\xdd" * 50,                                                  # case 3
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1, 26)), b"\xcd" * 50,                                           # case 4
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    (LONG_KEY, b"Test Using Larger Than Block-Size Key - Hash Key First",         # case 6
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    (LONG_KEY, b"This is a test using a larger than block-size key and a larger than block-size data. "
               b"The key needs to be hashed before being used by the HMAC algorithm.",  # case 7
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
])
def test_hmac_rfc4231(key, data, tag):
    assert hmac_sha256(key, data) == h(tag)


def test_hmac_rfc4231_truncated():
    # case 5: output truncated to 128 bits
    tag = hmac_sha256(b"\x0c" * 20, b"Test With Truncation")
    assert tag[:16] == h("a3b6167473100ee06e0c796c2955552b")


def test_hmac_detects_tampering():
    key = b"k" * 32
    tag = hmac_sha256(key, b"iv+ciphertext")
    assert hmac_sha256(key, b"iv+ciphertexu") != tag
    assert hmac_sha256(b"K" + b"k" * 31, b"iv+ciphertext") != tag


def test_hmac_equal():
    t = hmac_sha256(b"key", b"msg")
    assert hmac_equal(t, bytes(t))
    assert not hmac_equal(t, t[:-1] + bytes([t[-1] ^ 1]))
    assert not hmac_equal(t, t[:16])

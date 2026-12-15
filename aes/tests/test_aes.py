"""Member 2: AES tests against NIST FIPS-197 vectors, CBC/CFB round trips."""

import pytest

from aes.aes_core import INV_SBOX, SBOX, decrypt_block, encrypt_block, expand_key
from aes.modes import aes_cbc_decrypt, aes_cbc_encrypt, aes_cfb_decrypt, aes_cfb_encrypt
from aes.padding import pkcs7_pad, pkcs7_unpad

h = bytes.fromhex

# NIST SP 800-38A, appendix F: key, IV and the four plaintext blocks shared by all modes
SP_KEY = h("2b7e151628aed2a6abf7158809cf4f3c")
SP_IV = h("000102030405060708090a0b0c0d0e0f")
SP_PT = h("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")
SP_CBC = h("7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2"
           "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7")
SP_CFB = h("3b3fd92eb72dad20333449f8e83cfb4a" "c8a64537a0b3a93fcde3cdad9f1ce58b"
           "26751f67a3cbb140b1808cf187a4f4df" "c04b05357c5d1c0eeac4c66f9ff7f2e6")


# ---------- core ----------

def test_sbox_known_values():
    assert SBOX[0x00] == 0x63 and SBOX[0x01] == 0x7C and SBOX[0x53] == 0xED and SBOX[0xFF] == 0x16
    assert sorted(SBOX) == list(range(256))
    assert all(INV_SBOX[SBOX[x]] == x for x in range(256))


def test_key_expansion_fips197_a1():
    rk = expand_key(SP_KEY)
    assert len(rk) == 11 and bytes(rk[0]) == SP_KEY
    assert bytes(rk[1]) == h("a0fafe1788542cb123a339392a6c7605")
    assert bytes(rk[10]) == h("d014f9a8c9ee2589e13f0cc8b6630ca6")


@pytest.mark.parametrize("key, pt, ct", [
    ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
     "3925841d02dc09fbdc118597196a0b32"),  # FIPS-197 appendix B
    ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "69c4e0d86a7b0430d8cdb78070b4c55a"),  # FIPS-197 appendix C.1
])
def test_block_fips197(key, pt, ct):
    rk = expand_key(h(key))
    assert encrypt_block(h(pt), rk) == h(ct)
    assert decrypt_block(h(ct), rk) == h(pt)


def test_bad_sizes_rejected():
    with pytest.raises(ValueError):
        expand_key(b"x" * 15)
    with pytest.raises(ValueError):
        encrypt_block(b"x" * 15, expand_key(SP_KEY))


# ---------- padding ----------

def test_pkcs7():
    assert pkcs7_pad(b"") == bytes([16]) * 16
    assert pkcs7_pad(b"A" * 15) == b"A" * 15 + b"\x01"
    assert pkcs7_pad(b"A" * 16) == b"A" * 16 + bytes([16]) * 16
    for n in range(40):
        assert pkcs7_unpad(pkcs7_pad(b"z" * n)) == b"z" * n


@pytest.mark.parametrize("bad", [b"", b"A" * 15, b"A" * 15 + b"\x00", b"A" * 15 + b"\x11", b"A" * 14 + b"\x01\x02"])
def test_pkcs7_rejects_bad_padding(bad):
    with pytest.raises(ValueError):
        pkcs7_unpad(bad)


# ---------- CBC ----------

def test_cbc_sp800_38a():
    iv, ct = aes_cbc_encrypt(SP_KEY, SP_PT, iv=SP_IV)
    assert iv == SP_IV
    assert ct[:64] == SP_CBC and len(ct) == 80  # 4 vector blocks + 1 full padding block
    assert aes_cbc_decrypt(SP_KEY, SP_IV, ct) == SP_PT


def test_cbc_rejects_bad_input():
    for bad in (b"", b"x" * 17):
        with pytest.raises(ValueError):
            aes_cbc_decrypt(SP_KEY, SP_IV, bad)
    with pytest.raises(ValueError):
        aes_cbc_decrypt(SP_KEY, b"short", b"x" * 16)


# ---------- CFB ----------

def test_cfb_sp800_38a():
    iv, ct = aes_cfb_encrypt(SP_KEY, SP_PT, iv=SP_IV)
    assert iv == SP_IV and ct == SP_CFB
    assert aes_cfb_decrypt(SP_KEY, SP_IV, ct) == SP_PT


def test_cfb_partial_block_no_padding():
    _, ct = aes_cfb_encrypt(SP_KEY, SP_PT[:20], iv=SP_IV)
    assert ct == SP_CFB[:20]


# ---------- both modes ----------

@pytest.mark.parametrize("enc, dec", [(aes_cbc_encrypt, aes_cbc_decrypt), (aes_cfb_encrypt, aes_cfb_decrypt)])
def test_round_trip_and_random_iv(enc, dec):
    for n in range(0, 50):
        msg = bytes(range(n))
        iv, ct = enc(SP_KEY, msg)
        assert len(iv) == 16 and dec(SP_KEY, iv, ct) == msg
    msg = "Hello Bob, مرحبا".encode()
    (iv1, ct1), (iv2, ct2) = enc(SP_KEY, msg), enc(SP_KEY, msg)
    assert iv1 != iv2 and ct1 != ct2  # fresh IV every time: same message, different ciphertext

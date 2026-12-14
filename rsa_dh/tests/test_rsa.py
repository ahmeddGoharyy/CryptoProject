"""Test RSA independently of the team's SHA-256 implementation."""

import hashlib
import unittest
from unittest.mock import patch

from rsa_dh import rsa
from rsa_dh.primes import generate_prime, is_probable_prime, mod_exp, mod_inverse


class NumberTheoryTests(unittest.TestCase):
    def test_modular_exponentiation_and_inverse(self):
        self.assertEqual(mod_exp(4, 13, 497), 445)
        self.assertEqual(mod_exp(4, 0, 1), 0)
        self.assertEqual(mod_inverse(-3, 11), 7)
        with self.assertRaises(ValueError):
            mod_inverse(6, 9)

    def test_primality_and_prime_size(self):
        for composite in (-1, 0, 1, 9, 561, 10403):
            self.assertFalse(is_probable_prime(composite))
        self.assertTrue(is_probable_prime(65537))
        self.assertEqual(generate_prime(96).bit_length(), 96)


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public, cls.private = rsa.rsa_generate_keypair()

    def setUp(self):
        reference_hash = patch.object(rsa, "sha256", lambda data: hashlib.sha256(data).digest())
        reference_hash.start()
        self.addCleanup(reference_hash.stop)

    def test_key_format(self):
        n, e = self.public
        self.assertEqual(n.bit_length(), 2048)
        self.assertEqual(e, 65537)
        p, q, d = self.private
        self.assertNotEqual(p, q)
        self.assertEqual(p * q, n)
        self.assertEqual(e * d % ((p - 1) * (q - 1)), 1)

    def test_legacy_key_can_still_sign_and_decrypt(self):
        legacy_key = (self.public[0], self.private[2])
        data = b"existing CA key"
        signature = rsa.rsa_sign(legacy_key, data)
        self.assertTrue(rsa.rsa_verify(self.public, data, signature))
        self.assertEqual(rsa.rsa_decrypt(legacy_key, rsa.rsa_encrypt(self.public, data)), data)

    def test_wrap_and_unwrap_binary_secret(self):
        secret = b"\x00" + bytes(range(31))
        wrapped = rsa.rsa_encrypt(self.public, secret)
        self.assertEqual(len(wrapped), 256)
        self.assertNotEqual(wrapped, rsa.rsa_encrypt(self.public, secret))
        self.assertEqual(rsa.rsa_decrypt(self.private, wrapped), secret)

    def test_oaep_length_and_ciphertext_bounds(self):
        maximum = bytes(190)
        self.assertEqual(rsa.rsa_decrypt(self.private, rsa.rsa_encrypt(self.public, maximum)), maximum)
        with self.assertRaises(ValueError):
            rsa.rsa_encrypt(self.public, bytes(191))
        for bad in (b"", bytes(256), self.public[0].to_bytes(256, "big")):
            with self.assertRaises(ValueError):
                rsa.rsa_decrypt(self.private, bad)

    def test_signature_and_rejections(self):
        data = b"certificate body" * 30
        sig = rsa.rsa_sign(self.private, data)
        self.assertEqual(len(sig), 256)
        self.assertTrue(rsa.rsa_verify(self.public, data, sig))
        self.assertFalse(rsa.rsa_verify(self.public, data + b"!", sig))
        self.assertFalse(rsa.rsa_verify(self.public, data, sig[:-1]))
        self.assertFalse(rsa.rsa_verify(self.public, data, "not signature bytes"))
        self.assertFalse(rsa.rsa_verify(self.public, data, self.public[0].to_bytes(256, "big")))
        self.assertFalse(rsa.rsa_verify(None, data, sig))

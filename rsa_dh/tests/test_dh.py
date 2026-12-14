"""Test Diffie–Hellman and key derivation independently of the team's HMAC."""

import hmac
import unittest
from unittest.mock import patch

from rsa_dh import dh, kdf


class DiffieHellmanTests(unittest.TestCase):
    def test_shared_secret_matches_on_both_sides(self):
        alice_private, alice_public = dh.dh_generate_keypair()
        bob_private, bob_public = dh.dh_generate_keypair()
        alice_secret = dh.dh_shared_secret(alice_private, bob_public)
        bob_secret = dh.dh_shared_secret(bob_private, alice_public)
        self.assertEqual(alice_secret, bob_secret)
        self.assertEqual(len(alice_secret), 256)

        with patch.object(kdf, "hmac_sha256", lambda key, data: hmac.digest(key, data, "sha256")):
            aes_key, hmac_key = kdf.derive_keys(alice_secret)
            self.assertEqual((aes_key, hmac_key), kdf.derive_keys(bob_secret))
        self.assertEqual((len(aes_key), len(hmac_key)), (16, 32))

    def test_known_shared_secret_preserves_leading_zeros(self):
        expected = (2 ** 15).to_bytes(256, "big")
        self.assertEqual(dh.dh_shared_secret(3, 2 ** 5), expected)

    def test_invalid_peer_values(self):
        # p - 2 is within the numeric range but outside the order-q subgroup.
        for public in (0, 1, dh.DH_P - 1, dh.DH_P, dh.DH_P - 2):
            with self.subTest(public=public), self.assertRaises(ValueError):
                dh.dh_shared_secret(2, public)

    def test_kdf_known_output(self):
        with patch.object(kdf, "hmac_sha256", lambda key, data: hmac.digest(key, data, "sha256")):
            aes_key, hmac_key = kdf.derive_keys(bytes(range(32)))
        self.assertEqual(
            (aes_key + hmac_key).hex(),
            "107a32796b29d9c08a95ca7da6e54519f358b8b35eda34a8369081fab62614311d56d6f663f51fa2506585ad689ed7e0",
        )

    def test_kdf_rejects_empty_secret(self):
        with self.assertRaises(ValueError):
            kdf.derive_keys(b"")

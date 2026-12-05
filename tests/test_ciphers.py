"""Unit tests for text utilities and classical ciphers."""

import random
import unittest

from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.utils.text import ALPHABET, normalize_alpha


class TestCiphers(unittest.TestCase):
    def test_caesar_roundtrip(self) -> None:
        cipher = CaesarCipher()
        msg = "Bonjour, laboratoire de securite! Chiffrement de César."
        ct = cipher.encrypt(msg, 7, preserve_layout=True)
        pt = cipher.decrypt(ct, 7, preserve_layout=True)
        self.assertEqual(normalize_alpha(pt), normalize_alpha(msg))
        self.assertIn(",", pt)

    def test_substitution_roundtrip_and_keyword(self) -> None:
        cipher = SubstitutionCipher()
        key = SubstitutionCipher.key_from_passphrase("CRYPTOANALYSE")
        self.assertEqual(len(key), 26)
        self.assertEqual(set(key), set(ALPHABET))

        msg = "Les statistiques du langage permettent de casser la substitution."
        ct = cipher.encrypt(msg, key, preserve_layout=True)
        pt = cipher.decrypt(ct, key, preserve_layout=True)
        self.assertEqual(normalize_alpha(pt), normalize_alpha(msg))

        rand_key = SubstitutionCipher.generate_key(random.Random(123))
        self.assertEqual(set(rand_key), set(ALPHABET))

    def test_vigenere_roundtrip(self) -> None:
        cipher = VigenereCipher()
        msg = "La methode de Kasiski et l indice de coincidence cassent Vigenere."
        ct = cipher.encrypt(msg, "SECURITE", preserve_layout=True)
        pt = cipher.decrypt(ct, "SECURITE", preserve_layout=True)
        self.assertEqual(normalize_alpha(pt), normalize_alpha(msg))

    def test_invalid_keys_raise(self) -> None:
        with self.assertRaises(ValueError):
            SubstitutionCipher().validate_key("ABC")
        with self.assertRaises(ValueError):
            VigenereCipher().validate_key("1234")
        with self.assertRaises(ValueError):
            CaesarCipher().validate_key("XYZ")


if __name__ == "__main__":
    unittest.main()

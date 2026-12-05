"""Unit tests for statistical indicators and cryptanalysis attacks."""

import random
import unittest

from crypto_bench.attacks import (
    CaesarBruteForceAttack,
    CaesarFrequencyAttack,
    SubstitutionHeuristicAttack,
    VigenereHybridAttack,
    VigenereIoCAttack,
    VigenereKasiskiAttack,
)
from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.metrics import char_accuracy
from crypto_bench.stats import (
    detect_language,
    index_of_coincidence,
    kasiski_examination,
    linguistic_score,
    periodic_ioc,
)

FR_TEXT = (
    "La cryptanalyse classique exploite la redondance naturelle des langues ecrites pour "
    "retrouver un message clair sans connaitre la cle secrete. En francais, les lettres E, A, "
    "S, I et T reviennent tres souvent tandis que la methode de Kasiski et l indice de "
    "coincidence mettent en evidence la periode d un chiffrement polyalphabetique."
)

EN_TEXT = (
    "Classical cryptanalysis leverages statistical regularities of natural language such as "
    "letter frequencies, common bigrams, and recurring quadgrams to recover secret keys. "
    "Both Friedman's index of coincidence and Kasiski examination isolate the period of a "
    "Vigenere cipher before solving each column as a simple shift."
)


class TestStatsAndAttacks(unittest.TestCase):
    def test_ioc_monoalphabetic_vs_vigenere(self) -> None:
        sub_ct = SubstitutionCipher().encrypt(
            FR_TEXT, SubstitutionCipher.generate_key(random.Random(7)), preserve_layout=False
        )
        vig_ct = VigenereCipher().encrypt(FR_TEXT, "SECURITE", preserve_layout=False)

        self.assertGreater(index_of_coincidence(sub_ct), 0.062)
        self.assertLess(index_of_coincidence(vig_ct), 0.052)

        p_ioc = periodic_ioc(vig_ct, max_key_length=12)
        self.assertGreater(p_ioc[8], p_ioc[1] + 0.015)

        kasiski = kasiski_examination(vig_ct, max_key_length=12)
        self.assertTrue(len(kasiski.repeated_ngrams) >= 1)

    def test_language_detection_and_scoring(self) -> None:
        lang_fr, _ = detect_language(FR_TEXT)
        lang_en, _ = detect_language(EN_TEXT)
        self.assertEqual(lang_fr, "fr")
        self.assertEqual(lang_en, "en")
        self.assertGreater(linguistic_score(FR_TEXT, "fr"), 65.0)

    def test_caesar_attacks(self) -> None:
        ct = CaesarCipher().encrypt(FR_TEXT, 19)
        bf_res = CaesarBruteForceAttack().run(ct, lang="fr")
        fq_res = CaesarFrequencyAttack().run(ct, lang="fr")
        self.assertEqual(bf_res.recovered_key, 19)
        self.assertEqual(char_accuracy(FR_TEXT, bf_res.recovered_plaintext), 100.0)
        self.assertEqual(fq_res.recovered_key, 19)

    def test_substitution_heuristic_attack(self) -> None:
        key = SubstitutionCipher.generate_key(random.Random(42))
        ct = SubstitutionCipher().encrypt(FR_TEXT, key)
        res = SubstitutionHeuristicAttack(restarts=6, iterations=2600, seed=42).run(ct, lang="fr")
        acc = char_accuracy(FR_TEXT, res.recovered_plaintext)
        self.assertGreaterEqual(acc, 90.0)

    def test_vigenere_attacks(self) -> None:
        ct = VigenereCipher().encrypt(EN_TEXT, "CRYPTO")
        for atk in (VigenereKasiskiAttack(), VigenereIoCAttack(), VigenereHybridAttack()):
            res = atk.run(ct, lang="en")
            acc = char_accuracy(EN_TEXT, res.recovered_plaintext)
            self.assertGreaterEqual(acc, 90.0, msg=f"{atk.name} got {acc}% with key {res.recovered_key}")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the blind classifier, metrics evaluator, and challenge solver."""

import random
import unittest

from crypto_bench.challenge import (
    create_demo_challenge_file,
    load_challenge_items,
    parse_challenge_text,
    solve_challenge_batch,
)
from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.metrics import evaluate_attack, levenshtein_similarity

SAMPLE_FR = (
    "L evaluation experimentale d un banc d essai de cryptanalyse repose sur des mesures "
    "objectives telles que le temps d execution, le taux de reussite exacte et la qualite "
    "linguistique du texte retrouve. Lorsqu un algorithme inconnu est employe sur un message "
    "assez long, l indice de coincidence et les repetitions de n grammes orientent la decision."
)


class TestClassifierAndMetrics(unittest.TestCase):
    def test_blind_classifier_identifies_all_three_families(self) -> None:
        analyzer = BlindCryptanalyzer()

        ct_caesar = CaesarCipher().encrypt(SAMPLE_FR, 11)
        res_c = analyzer.analyze_blind(ct_caesar, lang="auto")
        self.assertEqual(res_c.final_cipher, "caesar")
        self.assertEqual(res_c.detected_language, "fr")
        self.assertEqual(res_c.attack_result.recovered_key, 11)

        sub_key = SubstitutionCipher.generate_key(random.Random(99))
        ct_subst = SubstitutionCipher().encrypt(SAMPLE_FR, sub_key)
        res_s = analyzer.analyze_blind(ct_subst, lang="auto")
        self.assertEqual(res_s.final_cipher, "substitution")
        self.assertGreaterEqual(
            levenshtein_similarity(SAMPLE_FR, res_s.attack_result.recovered_plaintext), 90.0
        )

        ct_vig = VigenereCipher().encrypt(SAMPLE_FR, "RESEAU")
        res_v = analyzer.analyze_blind(ct_vig, lang="auto")
        self.assertEqual(res_v.final_cipher, "vigenere")
        self.assertEqual(res_v.attack_result.recovered_key, "RESEAU")

        eval_rec = evaluate_attack(SAMPLE_FR, "vigenere", "RESEAU", res_v.attack_result)
        self.assertTrue(eval_rec.success)
        self.assertEqual(eval_rec.char_accuracy_pct, 100.0)

    def test_short_word_caesar_detection(self) -> None:
        analyzer = BlindCryptanalyzer()
        res = analyzer.analyze_blind("erqmrxu", lang="auto")
        self.assertEqual(res.final_cipher, "caesar")
        self.assertEqual(res.attack_result.recovered_key, 3)
        self.assertEqual(res.attack_result.recovered_plaintext, "bonjour")

    def test_short_vigenere_with_punctuation_and_nospace_multiple_guard(self) -> None:
        batch = solve_challenge_batch(
            [{"id": "SHORT-VIG", "ciphertext": "Dzrlzyt, ui ufmu pr GXWK", "lang": "auto"}]
        )
        self.assertEqual(batch[0]["final_cipher"], "vigenere")
        self.assertEqual(batch[0]["detected_language"], "fr")
        self.assertEqual(batch[0]["recovered_key"], "CLE")
        self.assertEqual(batch[0]["recovered_plaintext"], "Bonjour, je suis en EMSI")
        self.assertEqual(batch[0]["quality_status"], "MODÉRÉ")

        ct_nospace = VigenereCipher().encrypt(
            "La methode de Kasiski combinee a l indice de coincidence retrouve rapidement la longueur de cle utilisee.",
            "CRYPTO",
            preserve_layout=False,
        )
        res_nospace = BlindCryptanalyzer().analyze_blind(ct_nospace, lang="auto")
        self.assertEqual(res_nospace.final_cipher, "vigenere")
        self.assertEqual(res_nospace.attack_result.recovered_key, "CRYPTO")

    def test_challenge_demo_batch_with_punctuation(self) -> None:
        demo_path = create_demo_challenge_file("data/challenge_demo.json")
        items = load_challenge_items(demo_path)
        self.assertEqual(len(items), 7)
        results = solve_challenge_batch(items)
        self.assertEqual(len(results), 7)
        for r in results:
            self.assertGreaterEqual(r["linguistic_score"], 65.0)
        # Verify punctuation preservation and stream-indexed Vigenere recovery
        self.assertIn(":", results[0]["recovered_plaintext"])
        self.assertIn("'", results[0]["recovered_plaintext"])
        self.assertEqual(results[6]["final_cipher"], "vigenere")
        self.assertEqual(results[6]["recovered_key"], "FLUX")
        self.assertEqual(results[6]["indexing_mode"], "full_stream_with_punctuation")

    def test_ascii_caesar_and_challenge_parser(self) -> None:
        raw_plain = "L'analyse cryptographique : virgules, deux-points et ponctuation ! Simple test."
        ascii_ct = "".join(
            chr((ord(ch) - 32 + 5) % 95 + 32) if 32 <= ord(ch) <= 126 else ch
            for ch in raw_plain
        )
        res = BlindCryptanalyzer().analyze_blind(ascii_ct, lang="auto")
        self.assertEqual(res.final_cipher, "caesar")
        self.assertEqual(res.attack_result.recovered_key, "ASCII+5")
        self.assertEqual(res.attack_result.recovered_plaintext, raw_plain)

        # Multi-line block parsing + ID prefix stripping + short edge case
        parsed = parse_challenge_text(
            "CHAL-01: " + CaesarCipher().encrypt(SAMPLE_FR, 4) + "\n\n---\n\n??!",
            split_mode="auto",
        )
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["id"], "CHAL-01")
        batch = solve_challenge_batch(parsed)
        self.assertEqual(batch[0]["final_cipher"], "caesar")
        self.assertEqual(batch[0]["recovered_key"], 4)
        self.assertEqual(batch[1]["quality_status"], "INCERTAIN")


if __name__ == "__main__":
    unittest.main()

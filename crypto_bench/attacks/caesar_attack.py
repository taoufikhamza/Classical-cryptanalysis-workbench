"""Caesar cryptanalysis attacks: Brute Force + Linguistic Ranking vs Direct Frequency."""

from __future__ import annotations

import time
from typing import Any

from crypto_bench.ciphers.caesar import CaesarCipher
from crypto_bench.stats.indicators import (
    chi_squared_statistic,
    letter_counts,
    linguistic_score,
    ngram_log_likelihood,
)
from crypto_bench.stats.language_models import get_language_profile
from crypto_bench.utils.text import ALPHABET, ALPHABET_SIZE, normalize_alpha

from .base import AttackResult, CryptanalysisAttack


class CaesarBruteForceAttack(CryptanalysisAttack):
    """Exhaustively test all 26 shifts and rank plaintexts by linguistic score."""

    name = "caesar_brute_force"
    cipher_family = "caesar"

    def __init__(self) -> None:
        self._cipher = CaesarCipher()

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        candidates: list[dict[str, Any]] = []

        for shift in range(ALPHABET_SIZE):
            candidate_text = self._cipher.decrypt(
                ciphertext, shift, preserve_layout=preserve_layout
            )
            l_score = linguistic_score(candidate_text, lang)
            chi2 = chi_squared_statistic(candidate_text, lang)
            ll = ngram_log_likelihood(candidate_text, lang)
            candidates.append(
                {
                    "key": shift,
                    "key_letter": ALPHABET[shift],
                    "plaintext": candidate_text,
                    "linguistic_score": l_score,
                    "chi2": round(chi2, 3),
                    "ngram_ll": round(ll, 4),
                }
            )

        candidates.sort(key=lambda item: (item["linguistic_score"], -item["chi2"]), reverse=True)
        best = candidates[0]
        runner_up = candidates[1]
        margin = round(best["linguistic_score"] - runner_up["linguistic_score"], 2)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AttackResult(
            attack_name=self.name,
            cipher_family=self.cipher_family,
            language=lang,
            recovered_key=best["key"],
            recovered_plaintext=best["plaintext"],
            linguistic_score=best["linguistic_score"],
            elapsed_ms=elapsed_ms,
            candidates=candidates[:5],
            diagnostics={
                "tested_shifts": ALPHABET_SIZE,
                "score_margin": margin,
                "best_chi2": best["chi2"],
            },
        )


class CaesarFrequencyAttack(CryptanalysisAttack):
    """Direct monogram frequency attack (maps the dominant ciphertext letter to 'E')."""

    name = "caesar_frequency"
    cipher_family = "caesar"

    def __init__(self) -> None:
        self._cipher = CaesarCipher()

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        alpha = normalize_alpha(ciphertext)
        counts = letter_counts(alpha)
        profile = get_language_profile(lang)

        # Most frequent expected letter in both FR and EN is 'E' (index 4)
        target_idx = max(range(ALPHABET_SIZE), key=lambda i: profile.monogram_probs[i])

        if sum(counts) == 0:
            shift = 0
            top_cipher_idx = 0
        else:
            top_cipher_idx = max(range(ALPHABET_SIZE), key=lambda i: counts[i])
            shift = (top_cipher_idx - target_idx) % ALPHABET_SIZE

        plaintext = self._cipher.decrypt(ciphertext, shift, preserve_layout=preserve_layout)
        l_score = linguistic_score(plaintext, lang)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AttackResult(
            attack_name=self.name,
            cipher_family=self.cipher_family,
            language=lang,
            recovered_key=shift,
            recovered_plaintext=plaintext,
            linguistic_score=l_score,
            elapsed_ms=elapsed_ms,
            candidates=[
                {
                    "key": shift,
                    "key_letter": ALPHABET[shift],
                    "plaintext": plaintext,
                    "linguistic_score": l_score,
                }
            ],
            diagnostics={
                "dominant_cipher_letter": ALPHABET[top_cipher_idx],
                "mapped_to": ALPHABET[target_idx],
            },
        )

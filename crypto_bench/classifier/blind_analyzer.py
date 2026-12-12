"""Blind cipher family classifier and adaptive attack selector."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from crypto_bench.attacks.base import AttackResult
from crypto_bench.attacks.caesar_attack import CaesarBruteForceAttack, try_caesar_ascii_attack
from crypto_bench.attacks.substitution_attack import SubstitutionHeuristicAttack
from crypto_bench.attacks.vigenere_attack import VigenereHybridAttack
from crypto_bench.stats.indicators import (
    index_of_coincidence,
    kasiski_examination,
    periodic_ioc,
    word_hit_rate,
)
from crypto_bench.stats.language_models import THEORETICAL_IOC
from crypto_bench.utils.text import normalize_alpha


@dataclass
class ClassificationDecision:
    """Statistical classification verdict prior to or after full attack verification."""

    predicted_cipher: str
    confidence: float
    global_ioc: float
    best_periodic_ioc: float
    best_period: int
    ioc_gain: float
    kasiski_repeats: int
    caesar_best_score: float
    caesar_margin: float
    reasoning: list[str] = field(default_factory=list)


@dataclass
class BlindAnalysisResult:
    """End-to-end result for an unknown ciphertext (language + cipher + plaintext)."""

    detected_language: str
    statistical_prediction: ClassificationDecision
    final_cipher: str
    selected_attack: str
    attack_result: AttackResult
    alternative_results: list[dict[str, Any]] = field(default_factory=list)
    total_elapsed_ms: float = 0.0


class BlindCryptanalyzer:
    """Adaptive workbench that diagnoses ciphertext properties and selects the right attack."""

    def __init__(self) -> None:
        self._caesar = CaesarBruteForceAttack()
        self._substitution = SubstitutionHeuristicAttack(restarts=6, iterations=2600, seed=42)
        self._vigenere = VigenereHybridAttack()

    def classify_statistical(
        self, ciphertext: str, lang: str = "fr"
    ) -> ClassificationDecision:
        """Classify cipher family using purely observed statistical indicators."""
        alpha = normalize_alpha(ciphertext)
        n = len(alpha)
        global_ioc = index_of_coincidence(alpha)
        # Ensure at least ~8 chars per column while covering Vigenere keys up to L=16
        max_period_check = min(16, max(2, n // 8))
        p_ioc = periodic_ioc(alpha, max_key_length=max_period_check)
        kasiski = kasiski_examination(alpha, max_key_length=16)

        # Best periodic IoC for periods L >= 2
        periodic_only = {k: v for k, v in p_ioc.items() if k >= 2}
        if periodic_only:
            best_period = max(periodic_only, key=lambda k: periodic_only[k])
            best_p_ioc = periodic_only[best_period]
        else:
            best_period = 1
            best_p_ioc = global_ioc

        ioc_gain = best_p_ioc - global_ioc
        target_ioc = THEORETICAL_IOC.get(lang, 0.072)

        # Quick Caesar check (O(26 * N), < 1 ms)
        caesar_res = self._caesar.run(ciphertext, lang=lang)
        caesar_score = caesar_res.linguistic_score
        caesar_margin = float(caesar_res.diagnostics.get("score_margin", 0.0))

        reasons: list[str] = []
        if n < 50:
            reasons.append(
                f"Attention : message très court ({n} lettres < 50) — forte variance statistique."
            )

        # Rule 1: Strong Caesar linguistic signature (or lexicon match on ultra-short input)
        caesar_word_hit = word_hit_rate(caesar_res.recovered_plaintext, lang) or 0.0
        if (caesar_score >= 60.0 and caesar_margin >= 10.0) or (
            n < 35 and caesar_word_hit >= 0.5 and caesar_score >= 42.0
        ):
            reasons.append(
                f"Score linguistique César très élevé ({caesar_score:.1f}/100, "
                f"marge +{caesar_margin:.1f} vs 2e décalage)."
            )
            reasons.append(f"IoC global mesuré = {global_ioc:.4f} (attendu {lang.upper()}: {target_ioc:.4f}).")
            conf = min(0.99, 0.70 + (caesar_score - 60.0) / 100.0 + caesar_margin / 100.0)
            return ClassificationDecision(
                predicted_cipher="caesar",
                confidence=round(conf, 3),
                global_ioc=round(global_ioc, 5),
                best_periodic_ioc=round(best_p_ioc, 5),
                best_period=best_period,
                ioc_gain=round(ioc_gain, 5),
                kasiski_repeats=len(kasiski.repeated_ngrams),
                caesar_best_score=caesar_score,
                caesar_margin=caesar_margin,
                reasoning=reasons,
            )

        # Rule 2: Distinguish Monoalphabetic Substitution vs Polyalphabetic Vigenere
        # Monoalphabetic preserves global IoC (~0.062-0.080) regardless of periodic slicing.
        # Vigenere (L >= 2) flattens global IoC (~0.0385-0.056) and restores it at period L.
        mono_score = 0.0
        vig_score = 0.0

        if global_ioc >= 0.058:
            mono_score += 2.5 + (global_ioc - 0.058) * 55.0
            reasons.append(
                f"IoC global élevé ({global_ioc:.4f} >= 0.058) : conservation statistique monoalphabétique."
            )
        else:
            vig_score += 2.5 + (0.058 - global_ioc) * 55.0
            reasons.append(
                f"IoC global abaissé ({global_ioc:.4f} < 0.058) : profil polyalphabétique."
            )

        # Periodic IoC jump is meaningful polyalphabetic evidence only when global IoC is depressed
        if global_ioc < 0.060 and ioc_gain >= 0.011 and best_p_ioc >= 0.054:
            vig_score += 2.4 + ioc_gain * 45.0
            reasons.append(
                f"Pic d'IoC périodique net à L={best_period} ({best_p_ioc:.4f}, gain +{ioc_gain:.4f})."
            )
        else:
            mono_score += 1.4
            reasons.append(
                f"Pas de saut bas→haut caractéristique de Vigenère (IoC global={global_ioc:.4f}, L={best_period}→{best_p_ioc:.4f})."
            )

        if global_ioc < 0.060 and len(kasiski.repeated_ngrams) >= 2 and ioc_gain >= 0.006:
            vig_score += 0.9
            reasons.append(
                f"Test de Kasiski positif ({len(kasiski.repeated_ngrams)} n-grammes répétés)."
            )

        if caesar_score >= 52.0 and caesar_margin >= 6.0 and global_ioc >= 0.053:
            predicted = "caesar"
            conf = 0.65
            reasons.append("Candidat César plausible malgré texte court/bruité.")
        elif vig_score > mono_score:
            predicted = "vigenere"
            margin = vig_score - mono_score
            conf = min(0.98, 0.55 + margin / 6.0)
        else:
            predicted = "substitution"
            margin = mono_score - vig_score
            conf = min(0.98, 0.55 + margin / 6.0)

        return ClassificationDecision(
            predicted_cipher=predicted,
            confidence=round(conf, 3),
            global_ioc=round(global_ioc, 5),
            best_periodic_ioc=round(best_p_ioc, 5),
            best_period=best_period,
            ioc_gain=round(ioc_gain, 5),
            kasiski_repeats=len(kasiski.repeated_ngrams),
            caesar_best_score=caesar_score,
            caesar_margin=caesar_margin,
            reasoning=reasons,
        )

    def _run_attack_for_family(
        self, cipher_family: str, ciphertext: str, lang: str, preserve_layout: bool
    ) -> AttackResult:
        if cipher_family == "caesar":
            return self._caesar.run(ciphertext, lang=lang, preserve_layout=preserve_layout)
        if cipher_family == "vigenere":
            return self._vigenere.run(ciphertext, lang=lang, preserve_layout=preserve_layout)
        return self._substitution.run(ciphertext, lang=lang, preserve_layout=preserve_layout)

    def analyze_blind(
        self,
        ciphertext: str,
        lang: str = "auto",
        preserve_layout: bool = True,
        verify_ambiguous: bool = True,
    ) -> BlindAnalysisResult:
        """Identify language & cipher family, select optimal attack, and decrypt ciphertext."""
        t0 = time.perf_counter()
        target_langs = ["fr", "en"] if lang == "auto" else [lang.lower()]

        best_overall: BlindAnalysisResult | None = None
        best_rank_score = -1.0

        for candidate_lang in target_langs:
            decision = self.classify_statistical(ciphertext, lang=candidate_lang)
            primary_res = self._run_attack_for_family(
                decision.predicted_cipher, ciphertext, candidate_lang, preserve_layout
            )

            alternatives: list[dict[str, Any]] = [
                {
                    "cipher_family": decision.predicted_cipher,
                    "attack_name": primary_res.attack_name,
                    "linguistic_score": primary_res.linguistic_score,
                    "recovered_key": primary_res.recovered_key,
                }
            ]
            chosen_cipher = decision.predicted_cipher
            chosen_result = primary_res

            # Verification safeguard when statistical confidence is moderate or language is auto
            alpha_len = len(normalize_alpha(ciphertext))
            primary_word_hit = word_hit_rate(primary_res.recovered_plaintext, candidate_lang) or 0.0
            should_verify = verify_ambiguous and (
                decision.confidence < 0.85 or primary_res.linguistic_score < 62.0
            )
            if should_verify and not (
                alpha_len < 35 and chosen_cipher == "caesar" and primary_word_hit >= 0.5
            ):
                other_families = [
                    fam for fam in ("caesar", "vigenere", "substitution") if fam != decision.predicted_cipher
                ]
                for fam in other_families:
                    # On ultra-short texts (< 35 chars), 26! substitution is underdetermined and overfits noise
                    if fam == "substitution" and alpha_len < 35:
                        continue
                    alt_res = self._run_attack_for_family(
                        fam, ciphertext, candidate_lang, preserve_layout
                    )
                    alternatives.append(
                        {
                            "cipher_family": fam,
                            "attack_name": alt_res.attack_name,
                            "linguistic_score": alt_res.linguistic_score,
                            "recovered_key": alt_res.recovered_key,
                        }
                    )
                    # Require a clear linguistic margin to override statistical prior
                    if alt_res.linguistic_score > chosen_result.linguistic_score + 6.0:
                        chosen_cipher = fam
                        chosen_result = alt_res

            # Check printable-ASCII Caesar when ciphertext contains shifted symbols or missing spaces
            sym_count = sum(1 for ch in ciphertext if ch in "%&$#@*+/<=>^_`{|}~\\")
            has_ascii_anomaly = sym_count >= 3 or (
                len(ciphertext) >= 20 and ciphertext.count(" ") == 0 and sym_count >= 1
            )
            if chosen_result.linguistic_score < 62.0 or has_ascii_anomaly:
                ascii_res = try_caesar_ascii_attack(ciphertext, lang=candidate_lang)
                if ascii_res is not None and (
                    ascii_res.linguistic_score > chosen_result.linguistic_score + 6.0
                    or (has_ascii_anomaly and ascii_res.linguistic_score >= 68.0)
                ):
                    chosen_cipher = "caesar"
                    chosen_result = ascii_res
                    alternatives.append(
                        {
                            "cipher_family": "caesar",
                            "attack_name": ascii_res.attack_name,
                            "linguistic_score": ascii_res.linguistic_score,
                            "recovered_key": ascii_res.recovered_key,
                        }
                    )

            candidate_bundle = BlindAnalysisResult(
                detected_language=candidate_lang,
                statistical_prediction=decision,
                final_cipher=chosen_cipher,
                selected_attack=chosen_result.attack_name,
                attack_result=chosen_result,
                alternative_results=alternatives,
            )
            chosen_word_hit = word_hit_rate(chosen_result.recovered_plaintext, candidate_lang) or 0.0
            rank_score = chosen_result.linguistic_score + (
                25.0 if (alpha_len < 35 and chosen_word_hit >= 0.5) else 0.0
            )
            if best_overall is None or rank_score > best_rank_score:
                best_overall = candidate_bundle
                best_rank_score = rank_score

        assert best_overall is not None
        best_overall.total_elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return best_overall

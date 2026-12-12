"""Monoalphabetic substitution cryptanalysis: Pure Frequency vs N-gram Simulated Annealing."""

from __future__ import annotations

import math
import random
import time
from typing import Any

from crypto_bench.ciphers.substitution import SubstitutionCipher
from crypto_bench.stats.indicators import (
    elision_validity_score,
    letter_counts,
    linguistic_score,
    ngram_log_likelihood,
    word_hit_rate,
)
from crypto_bench.stats.language_models import get_language_profile
from crypto_bench.utils.text import ALPHABET, ALPHABET_SIZE, apply_letter_transform, normalize_alpha

from .base import AttackResult, CryptanalysisAttack


def _frequency_initial_inv_map(alpha: str, lang: str) -> list[int]:
    """Return cipher_idx -> plain_idx mapping by matching sorted monogram frequencies."""
    profile = get_language_profile(lang)
    counts = letter_counts(alpha)
    cipher_order = sorted(range(ALPHABET_SIZE), key=lambda i: counts[i], reverse=True)
    lang_order = sorted(
        range(ALPHABET_SIZE), key=lambda i: profile.monogram_probs[i], reverse=True
    )
    inv_map = [0] * ALPHABET_SIZE
    for c_idx, p_idx in zip(cipher_order, lang_order):
        inv_map[c_idx] = p_idx
    return inv_map


def _inv_map_to_key(inv_map: list[int]) -> str:
    """Convert cipher_idx -> plain_idx list into standard 26-char encryption key (plain -> cipher)."""
    enc = [""] * ALPHABET_SIZE
    for c_idx, p_idx in enumerate(inv_map):
        enc[p_idx] = ALPHABET[c_idx]
    return "".join(enc)


def _decode_with_inv_map(alpha: str, inv_map: list[int]) -> str:
    trans = "".join(ALPHABET[p_idx] for p_idx in inv_map)
    return alpha.translate(str.maketrans(ALPHABET, trans))


class SubstitutionFrequencyAttack(CryptanalysisAttack):
    """Pure 1-to-1 monogram frequency ranking attack (baseline)."""

    name = "substitution_frequency"
    cipher_family = "substitution"

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        alpha = normalize_alpha(ciphertext)

        if not alpha:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return AttackResult(
                attack_name=self.name,
                cipher_family=self.cipher_family,
                language=lang,
                recovered_key=ALPHABET,
                recovered_plaintext=ciphertext,
                linguistic_score=0.0,
                elapsed_ms=elapsed_ms,
            )

        inv_map = _frequency_initial_inv_map(alpha, lang)
        key = _inv_map_to_key(inv_map)
        plain_alpha = _decode_with_inv_map(alpha, inv_map)
        plaintext = apply_letter_transform(ciphertext, plain_alpha) if preserve_layout else plain_alpha
        l_score = linguistic_score(plaintext, lang)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AttackResult(
            attack_name=self.name,
            cipher_family=self.cipher_family,
            language=lang,
            recovered_key=key,
            recovered_plaintext=plaintext,
            linguistic_score=l_score,
            elapsed_ms=elapsed_ms,
            candidates=[
                {
                    "key": key,
                    "linguistic_score": l_score,
                    "plaintext": plaintext[:120],
                }
            ],
            diagnostics={"method": "monogram_rank_matching"},
        )


class SubstitutionHeuristicAttack(CryptanalysisAttack):
    """Multi-restart Simulated Annealing + Hill Climbing guided by Quadrigram & Bigram models."""

    name = "substitution_heuristic"
    cipher_family = "substitution"

    def __init__(
        self,
        restarts: int = 6,
        iterations: int = 2400,
        seed: int = 42,
    ) -> None:
        self.restarts = restarts
        self.iterations = iterations
        self.seed = seed
        self._cipher = SubstitutionCipher()

    def _score_fast(
        self,
        ct_indices: list[int],
        inv_map: list[int],
        quad: tuple[float, ...],
        bi: tuple[float, ...],
    ) -> float:
        n = len(ct_indices)
        if n < 2:
            return -1000.0
        if n < 4:
            total_bi = 0.0
            prev = inv_map[ct_indices[0]]
            for i in range(1, n):
                cur = inv_map[ct_indices[i]]
                total_bi += bi[prev * 26 + cur]
                prev = cur
            return total_bi

        p0 = inv_map[ct_indices[0]]
        p1 = inv_map[ct_indices[1]]
        p2 = inv_map[ct_indices[2]]
        idx = p0 * 676 + p1 * 26 + p2
        total = 0.0
        for i in range(3, n):
            p = inv_map[ct_indices[i]]
            idx = (idx % 17576) * 26 + p
            total += quad[idx]
        return total

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        restarts = int(kwargs.get("restarts", self.restarts))
        iterations = int(kwargs.get("iterations", self.iterations))
        seed = int(kwargs.get("seed", self.seed))

        alpha = normalize_alpha(ciphertext)
        if len(alpha) < 4:
            return SubstitutionFrequencyAttack().run(ciphertext, lang=lang, **kwargs)

        profile = get_language_profile(lang)
        quad = profile.quadgram_logp
        bi = profile.bigram_logp

        # Cap inner optimization window at 1100 chars for speed, then evaluate full text at end
        opt_alpha = alpha[:1100]
        ct_indices = [ord(ch) - 65 for ch in opt_alpha]
        freq_inv_map = _frequency_initial_inv_map(alpha, lang)

        # Active letters present in ciphertext (swap prioritization boosts convergence)
        counts = letter_counts(alpha)
        present_letters = [i for i in range(ALPHABET_SIZE) if counts[i] > 0]
        if len(present_letters) < 2:
            present_letters = list(range(ALPHABET_SIZE))

        rng = random.Random(seed)
        global_best_score = -float("inf")
        global_best_map = list(freq_inv_map)
        best_convergence: list[dict[str, float]] = []

        # Temperature scaled roughly to text length for smooth cooling
        t_start = max(5.0, 0.045 * len(ct_indices))
        t_end = 0.12

        for restart in range(restarts):
            if restart == 0:
                cur_map = list(freq_inv_map)
            elif restart < 3:
                # Perturb frequency initialization with a few local swaps
                cur_map = list(freq_inv_map)
                for _ in range(4 + restart * 2):
                    a, b = rng.sample(present_letters, 2)
                    cur_map[a], cur_map[b] = cur_map[b], cur_map[a]
            else:
                cur_map = list(range(ALPHABET_SIZE))
                rng.shuffle(cur_map)

            cur_score = self._score_fast(ct_indices, cur_map, quad, bi)
            local_best_score = cur_score
            local_best_map = list(cur_map)
            trace: list[dict[str, float]] = []

            for step in range(iterations):
                frac = step / max(iterations - 1, 1)
                temp = t_start * ((t_end / t_start) ** frac)

                if step % 5 != 0 and len(present_letters) >= 2:
                    a, b = rng.sample(present_letters, 2)
                else:
                    a, b = rng.sample(range(ALPHABET_SIZE), 2)

                cur_map[a], cur_map[b] = cur_map[b], cur_map[a]
                new_score = self._score_fast(ct_indices, cur_map, quad, bi)
                delta = new_score - cur_score

                if delta >= 0 or (temp > 0 and rng.random() < math.exp(max(-50.0, delta / temp))):
                    cur_score = new_score
                    if cur_score > local_best_score:
                        local_best_score = cur_score
                        local_best_map = list(cur_map)
                else:
                    cur_map[a], cur_map[b] = cur_map[b], cur_map[a]

                if restart == 0 or step % 150 == 0:
                    if step % 150 == 0:
                        trace.append({"step": step, "score": round(local_best_score, 2)})

            # Deterministic 2-opt hill climbing polish on local best
            cur_map = list(local_best_map)
            improved = True
            polish_passes = 0
            while improved and polish_passes < 3:
                improved = False
                polish_passes += 1
                for i_idx in range(len(present_letters)):
                    a = present_letters[i_idx]
                    for j_idx in range(i_idx + 1, len(present_letters)):
                        b = present_letters[j_idx]
                        cur_map[a], cur_map[b] = cur_map[b], cur_map[a]
                        cand_score = self._score_fast(ct_indices, cur_map, quad, bi)
                        if cand_score > local_best_score + 1e-6:
                            local_best_score = cand_score
                            local_best_map = list(cur_map)
                            improved = True
                        else:
                            cur_map[a], cur_map[b] = cur_map[b], cur_map[a]

            if local_best_score > global_best_score:
                global_best_score = local_best_score
                global_best_map = list(local_best_map)
                if trace:
                    best_convergence = trace

        # Rare-letter lexical polish when spaces are present (resolves low-frequency swaps like J/X or X/Y)
        low_freq_letters = [i for i in present_letters if counts[i] <= 6]
        if len(low_freq_letters) >= 2 and " " in ciphertext:
            polish_ct = ciphertext[: min(len(ciphertext), 1100)]
            cur_key = _inv_map_to_key(global_best_map)
            cur_plain = self._cipher.decrypt(polish_ct, cur_key, preserve_layout=preserve_layout)
            best_polish = (
                ngram_log_likelihood(cur_plain, lang)
                + 2.0 * (word_hit_rate(cur_plain, lang) or 0.0)
                + 1.5 * (elision_validity_score(cur_plain, lang) or 0.0)
            )
            for i_idx in range(len(low_freq_letters)):
                a = low_freq_letters[i_idx]
                for j_idx in range(i_idx + 1, len(low_freq_letters)):
                    b = low_freq_letters[j_idx]
                    global_best_map[a], global_best_map[b] = global_best_map[b], global_best_map[a]
                    trial_key = _inv_map_to_key(global_best_map)
                    trial_plain = self._cipher.decrypt(polish_ct, trial_key, preserve_layout=preserve_layout)
                    trial_polish = (
                        ngram_log_likelihood(trial_plain, lang)
                        + 2.0 * (word_hit_rate(trial_plain, lang) or 0.0)
                        + 1.5 * (elision_validity_score(trial_plain, lang) or 0.0)
                    )
                    if trial_polish > best_polish + 1e-4:
                        best_polish = trial_polish
                    else:
                        global_best_map[a], global_best_map[b] = global_best_map[b], global_best_map[a]

        best_key = _inv_map_to_key(global_best_map)
        plaintext = self._cipher.decrypt(ciphertext, best_key, preserve_layout=preserve_layout)
        l_score = linguistic_score(plaintext, lang)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AttackResult(
            attack_name=self.name,
            cipher_family=self.cipher_family,
            language=lang,
            recovered_key=best_key,
            recovered_plaintext=plaintext,
            linguistic_score=l_score,
            elapsed_ms=elapsed_ms,
            candidates=[
                {
                    "key": best_key,
                    "linguistic_score": l_score,
                    "quadgram_raw": round(global_best_score, 2),
                }
            ],
            diagnostics={
                "restarts": restarts,
                "iterations_per_restart": iterations,
                "convergence": best_convergence,
            },
        )

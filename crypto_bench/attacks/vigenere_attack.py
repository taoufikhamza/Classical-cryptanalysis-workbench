"""Vigenere cryptanalysis attacks: Kasiski, IoC, and Hybrid (Kasiski + IoC + Column + N-gram)."""

from __future__ import annotations

import time
from typing import Any

from crypto_bench.ciphers.vigenere import VigenereCipher
from crypto_bench.stats.indicators import (
    chi_squared_statistic,
    index_of_coincidence,
    kasiski_examination,
    linguistic_score,
    ngram_log_likelihood,
    periodic_ioc,
)
from crypto_bench.stats.language_models import get_language_profile
from crypto_bench.utils.text import ALPHABET, ALPHABET_SIZE, normalize_alpha

from .base import AttackResult, CryptanalysisAttack


def _solve_columns_for_length(
    alpha: str,
    key_len: int,
    lang: str,
    refine_with_quadgrams: bool = True,
) -> str:
    """Recover Vigenere key of length key_len using column-wise Chi2 + optional joint refinement."""
    if key_len <= 0:
        return "A"

    col_top_shifts: list[list[int]] = []
    chosen_shifts: list[int] = []
    base = ord("A")

    for offset in range(key_len):
        column = alpha[offset::key_len]
        if not column:
            col_top_shifts.append([0])
            chosen_shifts.append(0)
            continue

        scored_shifts: list[tuple[float, int]] = []
        for shift in range(ALPHABET_SIZE):
            shifted = "".join(
                chr((ord(ch) - base - shift) % ALPHABET_SIZE + base) for ch in column
            )
            chi2 = chi_squared_statistic(shifted, lang)
            scored_shifts.append((chi2, shift))
        scored_shifts.sort(key=lambda item: item[0])
        # When columns are short (< 35 chars), Chi2 ranking has higher variance so inspect more shifts
        top_k = ALPHABET_SIZE if (len(alpha) / key_len) < 35 else 6
        col_top_shifts.append([s for _, s in scored_shifts[:top_k]])
        chosen_shifts.append(scored_shifts[0][1])

    if refine_with_quadgrams and len(alpha) >= 16 and key_len >= 2:
        cipher = VigenereCipher()
        # Coordinate descent over top candidate shifts per column on global n-gram log-likelihood
        sample = alpha[: min(len(alpha), 500)]
        cur_key = "".join(ALPHABET[s] for s in chosen_shifts)
        best_ll = ngram_log_likelihood(cipher.decrypt(sample, cur_key, preserve_layout=False), lang)

        for _pass in range(2):
            changed = False
            for col_idx in range(key_len):
                best_col_shift = chosen_shifts[col_idx]
                for cand_shift in col_top_shifts[col_idx]:
                    if cand_shift == chosen_shifts[col_idx]:
                        continue
                    trial = list(chosen_shifts)
                    trial[col_idx] = cand_shift
                    trial_key = "".join(ALPHABET[s] for s in trial)
                    dec = cipher.decrypt(sample, trial_key, preserve_layout=False)
                    ll = ngram_log_likelihood(dec, lang)
                    if ll > best_ll + 1e-4:
                        best_ll = ll
                        best_col_shift = cand_shift
                        changed = True
                chosen_shifts[col_idx] = best_col_shift
            if not changed:
                break

    return "".join(ALPHABET[s] for s in chosen_shifts)


def _rank_key_lengths_ioc(alpha: str, lang: str, max_key_len: int) -> list[tuple[int, float]]:
    """Rank candidate key lengths by closeness to target language IoC with fundamental-period bias."""
    ioc_map = periodic_ioc(alpha, max_key_length=max_key_len)
    target_ioc = get_language_profile(lang).theoretical_ioc
    # Score rewards high IoC near language IoC; slight penalty on large periods to prefer minimal period
    ranked: list[tuple[int, float]] = []
    for length, val in ioc_map.items():
        dist_penalty = abs(val - target_ioc)
        # Penalize tiny periods only if their IoC is far below target; prefer smaller divisor when plateaued
        score = val - 0.35 * dist_penalty - 0.0012 * (length - 1)
        ranked.append((length, score))
    ranked.sort(key=lambda item: item[1], reverse=True)
    return ranked


def _evaluate_candidate_lengths(
    ciphertext: str,
    alpha: str,
    candidate_lengths: list[int],
    lang: str,
    preserve_layout: bool,
    refine_with_quadgrams: bool = True,
) -> list[dict[str, Any]]:
    cipher = VigenereCipher()
    candidates: list[dict[str, Any]] = []
    seen: set[int] = set()
    for length in candidate_lengths:
        if length < 1 or length in seen or length > max(1, len(alpha) // 2):
            continue
        seen.add(length)
        key = _solve_columns_for_length(
            alpha, length, lang, refine_with_quadgrams=refine_with_quadgrams
        )
        plaintext = cipher.decrypt(ciphertext, key, preserve_layout=preserve_layout)
        l_score = linguistic_score(plaintext, lang)
        ll = ngram_log_likelihood(plaintext, lang)
        candidates.append(
            {
                "key_length": length,
                "key": key,
                "plaintext": plaintext,
                "linguistic_score": l_score,
                "ngram_ll": round(ll, 4),
            }
        )
    # Prefer higher linguistic score; break ties in favor of shorter fundamental period
    candidates.sort(
        key=lambda item: (round(item["linguistic_score"], 1), -item["key_length"]),
        reverse=True,
    )
    return candidates


class VigenereKasiskiAttack(CryptanalysisAttack):
    """Vigenere attack relying on Kasiski repeated n-gram examination + column Chi2."""

    name = "vigenere_kasiski"
    cipher_family = "vigenere"

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        max_key_len = int(kwargs.get("max_key_length", 18))
        alpha = normalize_alpha(ciphertext)

        if len(alpha) < 4:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return AttackResult(
                attack_name=self.name,
                cipher_family=self.cipher_family,
                language=lang,
                recovered_key="A",
                recovered_plaintext=ciphertext,
                linguistic_score=0.0,
                elapsed_ms=elapsed_ms,
            )

        kasiski = kasiski_examination(alpha, max_key_length=max_key_len)
        top_lengths = [c.key_length for c in kasiski.candidates[:4]]
        if not top_lengths:
            # Pure Kasiski found no repeated trigrams -> fallback to length 1..3 check
            top_lengths = [1, 2, 3]

        candidates = _evaluate_candidate_lengths(
            ciphertext,
            alpha,
            top_lengths,
            lang,
            preserve_layout=preserve_layout,
            refine_with_quadgrams=False,
        )
        best = candidates[0]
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
                "kasiski_found_repeats": len(kasiski.repeated_ngrams),
                "kasiski_top_lengths": [
                    {"length": c.key_length, "score": c.score}
                    for c in kasiski.candidates[:6]
                ],
                "fallback_used": len(kasiski.candidates) == 0,
            },
        )


class VigenereIoCAttack(CryptanalysisAttack):
    """Vigenere attack relying on Friedman / Periodic IoC + column frequency analysis."""

    name = "vigenere_ioc"
    cipher_family = "vigenere"

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        max_key_len = int(kwargs.get("max_key_length", 18))
        alpha = normalize_alpha(ciphertext)

        if len(alpha) < 4:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return AttackResult(
                attack_name=self.name,
                cipher_family=self.cipher_family,
                language=lang,
                recovered_key="A",
                recovered_plaintext=ciphertext,
                linguistic_score=0.0,
                elapsed_ms=elapsed_ms,
            )

        ioc_curve = periodic_ioc(alpha, max_key_length=max_key_len)
        ranked = _rank_key_lengths_ioc(alpha, lang, max_key_len)
        top_lengths = [length for length, _ in ranked[:4]]

        candidates = _evaluate_candidate_lengths(
            ciphertext,
            alpha,
            top_lengths,
            lang,
            preserve_layout=preserve_layout,
            refine_with_quadgrams=False,
        )
        best = candidates[0]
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
                "periodic_ioc": {str(k): round(v, 5) for k, v in ioc_curve.items()},
                "ioc_top_lengths": [length for length, _ in ranked[:5]],
            },
        )


def _decrypt_vigenere_full_stream(ciphertext: str, key: str) -> str:
    """Decrypt Vigenere where key index advances on every character (including spaces & punctuation)."""
    shifts = [ord(ch) - ord("A") for ch in key]
    klen = len(shifts)
    out: list[str] = []
    for idx, ch in enumerate(ciphertext):
        shift = shifts[idx % klen]
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - shift) % ALPHABET_SIZE + 65))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - shift) % ALPHABET_SIZE + 97))
        else:
            out.append(ch)
    return "".join(out)


def _solve_stream_indexed_vigenere(
    ciphertext: str, lang: str, max_key_len: int
) -> dict[str, Any] | None:
    """Recover Vigenere key when encryption incremented key index across non-alpha chars too."""
    if len(ciphertext) < 20 or len(ciphertext) == len(normalize_alpha(ciphertext)):
        return None
    upper_ct = ciphertext.upper()
    upper_len = min(max_key_len, max(2, len(upper_ct) // 4))
    best_cand: dict[str, Any] | None = None
    base = ord("A")

    # Rank periods using column IoC over raw character positions
    period_scores: list[tuple[float, int]] = []
    for period in range(2, upper_len + 1):
        col_iocs = []
        for offset in range(period):
            col = "".join(ch for ch in upper_ct[offset::period] if "A" <= ch <= "Z")
            if len(col) >= 3:
                col_iocs.append(index_of_coincidence(col))
        if col_iocs:
            period_scores.append((sum(col_iocs) / len(col_iocs) - 0.001 * period, period))
    period_scores.sort(reverse=True)

    for _, period in period_scores[:4]:
        chosen_shifts: list[int] = []
        col_top_shifts: list[list[int]] = []
        for offset in range(period):
            col = "".join(ch for ch in upper_ct[offset::period] if "A" <= ch <= "Z")
            if not col:
                chosen_shifts.append(0)
                col_top_shifts.append([0])
                continue
            scored = []
            for shift in range(ALPHABET_SIZE):
                shifted = "".join(
                    chr((ord(ch) - base - shift) % ALPHABET_SIZE + base) for ch in col
                )
                scored.append((chi_squared_statistic(shifted, lang), shift))
            scored.sort(key=lambda item: item[0])
            col_top_shifts.append([s for _, s in scored[:3]])
            chosen_shifts.append(scored[0][1])

        # Coordinate refinement on decrypted sample
        sample_ct = ciphertext[: min(len(ciphertext), 500)]
        cur_key = "".join(ALPHABET[s] for s in chosen_shifts)
        best_ll = ngram_log_likelihood(_decrypt_vigenere_full_stream(sample_ct, cur_key), lang)
        for col_idx in range(period):
            for cand_shift in col_top_shifts[col_idx]:
                if cand_shift == chosen_shifts[col_idx]:
                    continue
                trial = list(chosen_shifts)
                trial[col_idx] = cand_shift
                trial_key = "".join(ALPHABET[s] for s in trial)
                ll = ngram_log_likelihood(_decrypt_vigenere_full_stream(sample_ct, trial_key), lang)
                if ll > best_ll + 1e-4:
                    best_ll = ll
                    chosen_shifts[col_idx] = cand_shift

        final_key = "".join(ALPHABET[s] for s in chosen_shifts)
        plain = _decrypt_vigenere_full_stream(ciphertext, final_key)
        l_score = linguistic_score(plain, lang)
        if best_cand is None or l_score > best_cand["linguistic_score"]:
            best_cand = {
                "key": final_key,
                "key_length": period,
                "plaintext": plain,
                "linguistic_score": l_score,
            }
    return best_cand


class VigenereHybridAttack(CryptanalysisAttack):
    """Combined Kasiski + Periodic IoC + Column Chi2 + Global N-gram coordinate refinement."""

    name = "vigenere_hybrid"
    cipher_family = "vigenere"

    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        t0 = time.perf_counter()
        preserve_layout = kwargs.get("preserve_layout", True)
        max_key_len = int(kwargs.get("max_key_length", 18))
        alpha = normalize_alpha(ciphertext)

        if len(alpha) < 4:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return AttackResult(
                attack_name=self.name,
                cipher_family=self.cipher_family,
                language=lang,
                recovered_key="A",
                recovered_plaintext=ciphertext,
                linguistic_score=0.0,
                elapsed_ms=elapsed_ms,
            )

        ioc_curve = periodic_ioc(alpha, max_key_length=max_key_len)
        ioc_ranked = _rank_key_lengths_ioc(alpha, lang, max_key_len)
        kasiski = kasiski_examination(alpha, max_key_length=max_key_len)

        candidate_lengths: list[int] = []
        for length, _ in ioc_ranked[:5]:
            candidate_lengths.append(length)
        for kc in kasiski.candidates[:4]:
            if kc.key_length not in candidate_lengths:
                candidate_lengths.append(kc.key_length)

        # Ensure small divisors of the top IoC length are also checked (avoids 2L multiple trap)
        if candidate_lengths:
            primary = candidate_lengths[0]
            for div in range(2, primary // 2 + 1):
                if primary % div == 0 and div not in candidate_lengths:
                    candidate_lengths.append(div)

        candidates = _evaluate_candidate_lengths(
            ciphertext,
            alpha,
            candidate_lengths,
            lang,
            preserve_layout=preserve_layout,
            refine_with_quadgrams=True,
        )

        # Collapse exact periodic key repetitions (e.g., "KEYKEY" -> "KEY")
        for cand in candidates:
            key = cand["key"]
            for period in range(1, len(key) // 2 + 1):
                if len(key) % period == 0 and key == key[:period] * (len(key) // period):
                    cand["key"] = key[:period]
                    cand["key_length"] = period
                    break

        best = candidates[0]
        indexing_mode = "letters_only"
        # Fallback: if text has spaces/punctuation and standard Vigenere scored weakly, check full-stream indexing
        if best["linguistic_score"] < 65.0 and len(alpha) < len(ciphertext):
            stream_cand = _solve_stream_indexed_vigenere(ciphertext, lang, max_key_len)
            if (
                stream_cand is not None
                and stream_cand["linguistic_score"] >= 65.0
                and stream_cand["linguistic_score"] > best["linguistic_score"] + 10.0
            ):
                best = stream_cand
                indexing_mode = "full_stream_with_punctuation"

        best_key = best["key"]
        base = ord("A")
        columns_diag: list[dict[str, Any]] = []
        for offset, k_ch in enumerate(best_key):
            if indexing_mode == "full_stream_with_punctuation":
                col = "".join(ch for ch in ciphertext.upper()[offset :: len(best_key)] if "A" <= ch <= "Z")
            else:
                col = alpha[offset :: len(best_key)]
            shift = ord(k_ch) - base
            shifted_col = "".join(
                chr((ord(ch) - base - shift) % ALPHABET_SIZE + base) for ch in col
            )
            columns_diag.append(
                {
                    "column": offset + 1,
                    "key_letter": k_ch,
                    "shift": shift,
                    "length": len(col),
                    "column_ioc": round(index_of_coincidence(col), 4) if len(col) >= 2 else 0.0,
                    "decrypted_chi2": round(chi_squared_statistic(shifted_col, lang), 2) if col else 0.0,
                }
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return AttackResult(
            attack_name=self.name,
            cipher_family=self.cipher_family,
            language=lang,
            recovered_key=best_key,
            recovered_plaintext=best["plaintext"],
            linguistic_score=best["linguistic_score"],
            elapsed_ms=elapsed_ms,
            candidates=candidates[:5],
            diagnostics={
                "indexing_mode": indexing_mode,
                "periodic_ioc": {str(k): round(v, 5) for k, v in ioc_curve.items()},
                "kasiski_top_lengths": [
                    {"length": c.key_length, "score": c.score}
                    for c in kasiski.candidates[:5]
                ],
                "evaluated_lengths": candidate_lengths,
                "columns": columns_diag,
            },
        )

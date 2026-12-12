"""Cryptanalytic statistical indicators (IoC, Kasiski, Chi-squared, N-gram scoring)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from crypto_bench.utils.text import ALPHABET, ALPHABET_SIZE, normalize_alpha, strip_accents

from .language_models import get_language_profile


@dataclass(frozen=True)
class KasiskiCandidate:
    """Candidate key length derived from Kasiski repeated n-gram distances."""

    key_length: int
    score: int
    supporting_distances: int


@dataclass(frozen=True)
class KasiskiReport:
    """Full Kasiski examination output."""

    repeated_ngrams: dict[str, list[int]]
    distances: list[int]
    candidates: list[KasiskiCandidate]


def letter_counts(text: str) -> list[int]:
    """Return 26-element list of A-Z counts for normalized text."""
    alpha = normalize_alpha(text)
    counts = [0] * ALPHABET_SIZE
    for ch in alpha:
        counts[ord(ch) - 65] += 1
    return counts


def monogram_distribution(text: str) -> dict[str, float]:
    """Return relative letter frequencies A-Z in [0.0, 1.0]."""
    counts = letter_counts(text)
    total = sum(counts)
    if total == 0:
        return {ch: 0.0 for ch in ALPHABET}
    return {ALPHABET[i]: counts[i] / total for i in range(ALPHABET_SIZE)}


def index_of_coincidence(text: str) -> float:
    """Compute Friedman's Index of Coincidence: sum(n_i * (n_i - 1)) / (N * (N - 1))."""
    counts = letter_counts(text)
    n = sum(counts)
    if n < 2:
        return 0.0
    numerator = sum(c * (c - 1) for c in counts)
    return numerator / (n * (n - 1))


def shannon_entropy(text: str) -> float:
    """Compute first-order Shannon entropy H(X) in bits/symbol over A-Z."""
    counts = letter_counts(text)
    n = sum(counts)
    if n == 0:
        return 0.0
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def periodic_ioc(text: str, max_key_length: int = 20) -> dict[int, float]:
    """Compute average column IoC for candidate Vigenere key lengths 1..max_key_length."""
    alpha = normalize_alpha(text)
    n = len(alpha)
    if n < 4:
        return {1: 0.0}
    upper = min(max_key_length, max(1, n // 2))
    results: dict[int, float] = {}
    for period in range(1, upper + 1):
        col_iocs = []
        for offset in range(period):
            col = alpha[offset::period]
            if len(col) >= 2:
                col_iocs.append(index_of_coincidence(col))
        results[period] = sum(col_iocs) / len(col_iocs) if col_iocs else 0.0
    return results


def kasiski_examination(
    text: str,
    min_ngram: int = 3,
    max_ngram: int = 5,
    max_key_length: int = 20,
) -> KasiskiReport:
    """Identify repeated n-grams, compute spacings, and rank divisor key lengths."""
    alpha = normalize_alpha(text)
    repeated: dict[str, list[int]] = {}
    distances: list[int] = []
    factor_scores: Counter[int] = Counter()

    for size in range(min_ngram, max_ngram + 1):
        positions: dict[str, list[int]] = {}
        for i in range(len(alpha) - size + 1):
            sub = alpha[i : i + size]
            positions.setdefault(sub, []).append(i)
        weight = size - min_ngram + 1
        for sub, pos_list in positions.items():
            if len(pos_list) >= 2:
                repeated[sub] = pos_list
                for idx in range(len(pos_list) - 1):
                    dist = pos_list[idx + 1] - pos_list[idx]
                    if dist >= 2:
                        distances.append(dist)
                        for factor in range(2, min(max_key_length, dist) + 1):
                            if dist % factor == 0:
                                factor_scores[factor] += weight

    candidates = [
        KasiskiCandidate(
            key_length=k,
            score=score,
            supporting_distances=sum(1 for d in distances if d % k == 0),
        )
        for k, score in factor_scores.most_common()
    ]
    return KasiskiReport(
        repeated_ngrams=repeated,
        distances=distances,
        candidates=candidates,
    )


def chi_squared_statistic(text: str, lang: str = "fr") -> float:
    """Compute Pearson's Chi-squared statistic against expected language frequencies."""
    profile = get_language_profile(lang)
    counts = letter_counts(text)
    total = sum(counts)
    if total == 0:
        return float("inf")
    chi2 = 0.0
    for i in range(ALPHABET_SIZE):
        expected = profile.monogram_probs[i] * total
        diff = counts[i] - expected
        chi2 += (diff * diff) / max(expected, 1e-9)
    return chi2


def cosine_similarity_freq(text: str, lang: str = "fr") -> float:
    """Compute cosine similarity in [0, 1] between text letter vector and language profile."""
    profile = get_language_profile(lang)
    counts = letter_counts(text)
    total = sum(counts)
    if total == 0:
        return 0.0
    obs = [c / total for c in counts]
    exp = profile.monogram_probs
    dot = sum(a * b for a, b in zip(obs, exp))
    norm_obs = math.sqrt(sum(a * a for a in obs))
    norm_exp = math.sqrt(sum(b * b for b in exp))
    if norm_obs == 0.0 or norm_exp == 0.0:
        return 0.0
    return dot / (norm_obs * norm_exp)


def ngram_log_likelihood(text: str, lang: str = "fr") -> float:
    """Compute average per-character n-gram log-likelihood using fast flat tables."""
    alpha = normalize_alpha(text)
    n = len(alpha)
    if n == 0:
        return -15.0

    profile = get_language_profile(lang)
    indices = [ord(ch) - 65 for ch in alpha]

    if n < 2:
        return math.log(max(profile.monogram_probs[indices[0]], 1e-6))
    if n < 3:
        bi = profile.bigram_logp
        return sum(bi[indices[i] * 26 + indices[i + 1]] for i in range(n - 1)) / (n - 1)
    if n < 4:
        tri = profile.trigram_logp
        return (
            sum(
                tri[indices[i] * 676 + indices[i + 1] * 26 + indices[i + 2]]
                for i in range(n - 2)
            )
            / (n - 2)
        )

    quad = profile.quadgram_logp
    total = 0.0
    idx = indices[0] * 676 + indices[1] * 26 + indices[2]
    for i in range(3, n):
        idx = (idx % 17576) * 26 + indices[i]
        total += quad[idx]
    return total / (n - 3)


def score_indices_quadgram(indices: list[int], lang: str = "fr") -> float:
    """Fast raw sum of quadrigram (or trigram/bigram) log-probs on integer A-Z indices."""
    n = len(indices)
    if n < 2:
        return -15.0
    profile = get_language_profile(lang)
    if n < 4:
        bi = profile.bigram_logp
        return sum(bi[indices[i] * 26 + indices[i + 1]] for i in range(n - 1))
    quad = profile.quadgram_logp
    total = 0.0
    idx = indices[0] * 676 + indices[1] * 26 + indices[2]
    for i in range(3, n):
        idx = (idx % 17576) * 26 + indices[i]
        total += quad[idx]
    return total


_FR_ELISION_PREFIXES = frozenset(
    {"L", "D", "C", "S", "N", "J", "M", "T", "QU", "JUSQU", "LORSQU", "PUISQU", "QUELQU"}
)
_EN_ELISION_SUFFIXES = frozenset({"S", "T", "D", "M", "RE", "VE", "LL"})


def elision_validity_score(text: str, lang: str = "fr") -> float | None:
    """Evaluate validity of apostrophe elisions/contractions when apostrophes are present."""
    cleaned = strip_accents(text).upper()
    pairs = re.findall(r"\b([A-Z]+)'([A-Z]+)\b", cleaned)
    if not pairs:
        return None
    if lang == "fr":
        valid = sum(1 for left, _ in pairs if left in _FR_ELISION_PREFIXES)
    else:
        valid = sum(
            1 for left, right in pairs if right in _EN_ELISION_SUFFIXES or left == "O"
        )
    return valid / len(pairs)


def word_hit_rate(text: str, lang: str = "fr") -> float | None:
    """Return fraction of recognized common words if whitespace tokens exist, else None."""
    cleaned = strip_accents(text).upper()
    tokens = re.findall(r"[A-Z]+", cleaned)
    if not tokens:
        return None
    lexicon = get_language_profile(lang).common_words
    hits = sum(1 for tok in tokens if tok in lexicon)
    if len(tokens) < 3:
        return (hits / len(tokens)) if hits > 0 else None
    return hits / len(tokens)


def linguistic_score(text: str, lang: str = "fr") -> float:
    """Compute normalized linguistic plausibility score in [0.0, 100.0].

    Combines n-gram log-likelihood, cosine similarity of letter frequencies,
    Chi-squared fit, and common-word hit rate when spaces are available.
    """
    alpha = normalize_alpha(text)
    if len(alpha) < 4:
        return 0.0

    profile = get_language_profile(lang)
    avg_ll = ngram_log_likelihood(alpha, lang)

    # Normalize log-likelihood into [0, 1] using profile floor & ceiling
    span = max(profile.quadgram_ceiling - profile.quadgram_floor, 1e-6)
    ll_norm = max(0.0, min(1.0, (avg_ll - profile.quadgram_floor) / span))

    cos_sim = cosine_similarity_freq(alpha, lang)
    chi2 = chi_squared_statistic(alpha, lang)
    # Scale Chi-squared relative to message length so longer valid texts aren't penalized
    chi2_per_char = chi2 / max(len(alpha), 1)
    chi2_score = math.exp(-1.5 * chi2_per_char)

    base = 0.58 * ll_norm + 0.24 * cos_sim + 0.18 * chi2_score
    word_rate = word_hit_rate(text, lang)
    elision_rate = elision_validity_score(text, lang)
    if word_rate is not None:
        # Typical prose hits ~35%-55% of tokens in top function-word lexicon
        word_norm = min(1.0, word_rate / 0.35)
        score = 0.78 * base + 0.22 * word_norm
    else:
        score = base
    if elision_rate is not None:
        # Reward valid French/English apostrophe structure, penalize impossible elisions
        score = 0.90 * score + 0.10 * elision_rate

    return round(max(0.0, min(100.0, score * 100.0)), 2)


def detect_language(text: str) -> tuple[str, dict[str, float]]:
    """Detect whether plaintext is French ('fr') or English ('en')."""
    scores = {
        "fr": linguistic_score(text, "fr"),
        "en": linguistic_score(text, "en"),
    }
    best_lang = "fr" if scores["fr"] >= scores["en"] else "en"
    return best_lang, scores

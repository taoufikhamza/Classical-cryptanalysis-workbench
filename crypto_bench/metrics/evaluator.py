"""Common evaluation metrics for comparing cryptanalysis attacks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from crypto_bench.attacks.base import AttackResult
from crypto_bench.utils.text import ALPHABET, normalize_alpha, strip_accents


def char_accuracy(expected: str, recovered: str) -> float:
    """Percentage of matching A-Z characters at aligned positions."""
    a = normalize_alpha(expected)
    b = normalize_alpha(recovered)
    if not a:
        return 100.0 if not b else 0.0
    n = min(len(a), len(b))
    matches = sum(1 for i in range(n) if a[i] == b[i])
    return round(100.0 * matches / len(a), 2)


def word_accuracy(expected: str, recovered: str) -> float:
    """Percentage of matching whitespace-delimited words (case/accent-insensitive)."""
    w_exp = strip_accents(expected).upper().split()
    w_rec = strip_accents(recovered).upper().split()
    if not w_exp:
        return char_accuracy(expected, recovered)
    n = min(len(w_exp), len(w_rec))
    matches = sum(1 for i in range(n) if w_exp[i] == w_rec[i])
    return round(100.0 * matches / len(w_exp), 2)


def levenshtein_similarity(expected: str, recovered: str, max_len: int = 800) -> float:
    """Normalized Levenshtein similarity in [0.0, 100.0] on normalized A-Z text."""
    a = normalize_alpha(expected)[:max_len]
    b = normalize_alpha(recovered)[:max_len]
    if not a and not b:
        return 100.0
    if not a or not b:
        return 0.0
    if a == b:
        return 100.0

    # Space-optimized Wagner-Fischer
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    dist = prev[-1]
    return round(100.0 * (1.0 - dist / max(len(a), len(b))), 2)


def key_recovery_metrics(
    cipher_family: str,
    true_key: Any,
    recovered_key: Any,
    plaintext: str = "",
) -> dict[str, Any]:
    """Compute cipher-specific key recovery accuracy metrics."""
    if cipher_family == "caesar":
        try:
            exact = int(true_key) % 26 == int(recovered_key) % 26
        except (TypeError, ValueError):
            exact = False
        return {
            "exact_key_match": exact,
            "key_accuracy_pct": 100.0 if exact else 0.0,
            "key_length_match": True,
        }

    if cipher_family == "vigenere":
        t_key = normalize_alpha(str(true_key))
        r_key = normalize_alpha(str(recovered_key))
        exact = t_key == r_key
        len_match = len(t_key) == len(r_key)
        if len_match and t_key:
            acc = 100.0 * sum(1 for a, b in zip(t_key, r_key) if a == b) / len(t_key)
        else:
            acc = 0.0
        return {
            "exact_key_match": exact,
            "key_accuracy_pct": round(acc, 2),
            "key_length_match": len_match,
        }

    if cipher_family == "substitution":
        t_key = normalize_alpha(str(true_key))
        r_key = normalize_alpha(str(recovered_key))
        if len(t_key) != 26 or len(r_key) != 26:
            return {
                "exact_key_match": False,
                "key_accuracy_pct": 0.0,
                "observed_key_accuracy_pct": 0.0,
                "key_length_match": False,
            }
        full_matches = sum(1 for a, b in zip(t_key, r_key) if a == b)
        observed_chars = set(normalize_alpha(plaintext)) if plaintext else set(ALPHABET)
        if observed_chars:
            obs_matches = sum(
                1 for idx, ch in enumerate(ALPHABET) if ch in observed_chars and t_key[idx] == r_key[idx]
            )
            obs_acc = 100.0 * obs_matches / len(observed_chars)
        else:
            obs_acc = 100.0 * full_matches / 26.0
        return {
            "exact_key_match": full_matches == 26,
            "key_accuracy_pct": round(100.0 * full_matches / 26.0, 2),
            "observed_key_accuracy_pct": round(obs_acc, 2),
            "key_length_match": True,
        }

    return {
        "exact_key_match": False,
        "key_accuracy_pct": 0.0,
        "key_length_match": False,
    }


@dataclass
class EvaluationRecord:
    """Standardized benchmark record comparing attack output to ground truth."""

    cipher_family: str
    attack_name: str
    language: str
    text_length: int
    key_info: str
    elapsed_ms: float
    char_accuracy_pct: float
    word_accuracy_pct: float
    edit_similarity_pct: float
    linguistic_score: float
    exact_key_match: bool
    key_accuracy_pct: float
    success: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "cipher_family": self.cipher_family,
            "attack_name": self.attack_name,
            "language": self.language,
            "text_length": self.text_length,
            "key_info": self.key_info,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "char_accuracy_pct": self.char_accuracy_pct,
            "word_accuracy_pct": self.word_accuracy_pct,
            "edit_similarity_pct": self.edit_similarity_pct,
            "linguistic_score": self.linguistic_score,
            "exact_key_match": self.exact_key_match,
            "key_accuracy_pct": self.key_accuracy_pct,
            "success": self.success,
        }


def evaluate_attack(
    plaintext: str,
    true_cipher: str,
    true_key: Any,
    result: AttackResult,
) -> EvaluationRecord:
    """Compute all evaluation metrics for an attack against ground truth."""
    c_acc = char_accuracy(plaintext, result.recovered_plaintext)
    w_acc = word_accuracy(plaintext, result.recovered_plaintext)
    ed_sim = levenshtein_similarity(plaintext, result.recovered_plaintext)
    k_metrics = key_recovery_metrics(true_cipher, true_key, result.recovered_key, plaintext)

    # An attack is considered successful if exact key was found OR >= 90% of plaintext recovered cleanly
    success = bool(k_metrics["exact_key_match"] or c_acc >= 90.0)

    return EvaluationRecord(
        cipher_family=true_cipher,
        attack_name=result.attack_name,
        language=result.language,
        text_length=len(normalize_alpha(plaintext)),
        key_info=str(true_key),
        elapsed_ms=result.elapsed_ms,
        char_accuracy_pct=c_acc,
        word_accuracy_pct=w_acc,
        edit_similarity_pct=ed_sim,
        linguistic_score=result.linguistic_score,
        exact_key_match=bool(k_metrics["exact_key_match"]),
        key_accuracy_pct=float(k_metrics["key_accuracy_pct"]),
        success=success,
    )

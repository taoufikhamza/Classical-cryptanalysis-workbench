"""Automated experimental benchmark runner for the cryptanalysis workbench."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pandas as pd

from crypto_bench.attacks import (
    CaesarBruteForceAttack,
    CaesarFrequencyAttack,
    SubstitutionFrequencyAttack,
    SubstitutionHeuristicAttack,
    VigenereHybridAttack,
    VigenereIoCAttack,
    VigenereKasiskiAttack,
)
from crypto_bench.ciphers import SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.corpus import generate_encrypted_dataset
from crypto_bench.metrics import evaluate_attack
from crypto_bench.stats import periodic_ioc
from crypto_bench.utils.text import normalize_alpha


def run_full_benchmark(
    output_dir: str | Path = "data/results",
    lengths: tuple[int, ...] = (50, 100, 200, 500, 1000, 2000),
    vigenere_key_lengths: tuple[int, ...] = (3, 5, 8, 12),
    seed: int = 2026,
    generate_plots: bool = True,
) -> dict[str, Any]:
    """Execute the full comparative benchmark suite and export CSV, JSON, and PNG plots."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    dataset = generate_encrypted_dataset(
        lengths=lengths,
        languages=("fr", "en"),
        vigenere_key_lengths=vigenere_key_lengths,
        seed=seed,
    )

    caesar_attacks = [CaesarBruteForceAttack(), CaesarFrequencyAttack()]
    subst_attacks = [
        SubstitutionFrequencyAttack(),
        SubstitutionHeuristicAttack(restarts=5, iterations=2200, seed=seed),
    ]
    vig_attacks = [VigenereKasiskiAttack(), VigenereIoCAttack(), VigenereHybridAttack()]

    records: list[dict[str, Any]] = []
    classifier = BlindCryptanalyzer()
    clf_records: list[dict[str, Any]] = []

    for item in dataset:
        fam = item["cipher_family"]
        lang = item["language"]
        plaintext = item["plaintext"]
        ciphertext = item["ciphertext"]
        true_key = item["true_key"]
        key_len = item["key_length"]

        if fam == "caesar":
            targets = caesar_attacks
        elif fam == "substitution":
            targets = subst_attacks
        else:
            targets = vig_attacks

        for attack in targets:
            res = attack.run(ciphertext, lang=lang, preserve_layout=True)
            rec = evaluate_attack(plaintext, fam, true_key, res).to_dict()
            rec["sample_id"] = item["sample_id"]
            rec["key_length"] = key_len
            records.append(rec)

        # Evaluate blind classification on balanced subset (all caesar, all subst, and vig L=5 & L=8)
        if fam in ("caesar", "substitution") or key_len in (5, 8):
            stat_dec = classifier.classify_statistical(ciphertext, lang=lang)
            blind_res = classifier.analyze_blind(
                ciphertext, lang=lang, preserve_layout=True, verify_ambiguous=True
            )
            blind_eval = evaluate_attack(plaintext, fam, true_key, blind_res.attack_result)
            clf_records.append(
                {
                    "id": item["id"],
                    "language": lang,
                    "text_length": item["text_length"],
                    "key_length": key_len,
                    "true_cipher": fam,
                    "statistical_pred": stat_dec.predicted_cipher,
                    "statistical_correct": stat_dec.predicted_cipher == fam,
                    "final_pred": blind_res.final_cipher,
                    "final_correct": blind_res.final_cipher == fam,
                    "global_ioc": stat_dec.global_ioc,
                    "best_periodic_ioc": stat_dec.best_periodic_ioc,
                    "ioc_gain": stat_dec.ioc_gain,
                    "kasiski_repeats": stat_dec.kasiski_repeats,
                    "caesar_best_score": stat_dec.caesar_best_score,
                    "char_accuracy_pct": blind_eval.char_accuracy_pct,
                    "linguistic_score": blind_eval.linguistic_score,
                    "elapsed_ms": blind_res.total_elapsed_ms,
                    "reasoning": " | ".join(stat_dec.reasoning),
                }
            )

    df = pd.DataFrame(records)
    clf_df = pd.DataFrame(clf_records)

    df.to_csv(out_path / "benchmark_records.csv", index=False)
    clf_df.to_csv(out_path / "classifier_records.csv", index=False)

    # Aggregated summaries for JSON & Dashboard
    summary_by_attack = (
        df.groupby(["cipher_family", "attack_name"], as_index=False)
        .agg(
            runs=("success", "count"),
            success_rate_pct=("success", lambda s: round(100.0 * s.mean(), 2)),
            exact_key_rate_pct=("exact_key_match", lambda s: round(100.0 * s.mean(), 2)),
            mean_char_acc_pct=("char_accuracy_pct", lambda s: round(float(s.mean()), 2)),
            mean_word_acc_pct=("word_accuracy_pct", lambda s: round(float(s.mean()), 2)),
            mean_linguistic_score=("linguistic_score", lambda s: round(float(s.mean()), 2)),
            mean_time_ms=("elapsed_ms", lambda s: round(float(s.mean()), 3)),
        )
        .to_dict(orient="records")
    )

    by_length = (
        df.groupby(["attack_name", "text_length"], as_index=False)
        .agg(
            success_rate_pct=("success", lambda s: round(100.0 * s.mean(), 2)),
            mean_char_acc_pct=("char_accuracy_pct", lambda s: round(float(s.mean()), 2)),
            mean_linguistic_score=("linguistic_score", lambda s: round(float(s.mean()), 2)),
            mean_time_ms=("elapsed_ms", lambda s: round(float(s.mean()), 3)),
        )
        .to_dict(orient="records")
    )

    vig_df = df[df["cipher_family"] == "vigenere"]
    vigenere_by_key_len = (
        vig_df.groupby(["attack_name", "text_length", "key_length"], as_index=False)
        .agg(
            success_rate_pct=("success", lambda s: round(100.0 * s.mean(), 2)),
            exact_key_rate_pct=("exact_key_match", lambda s: round(100.0 * s.mean(), 2)),
            mean_char_acc_pct=("char_accuracy_pct", lambda s: round(float(s.mean()), 2)),
        )
        .to_dict(orient="records")
    )

    # Confusion matrix (3x3) for both pure statistical and verified final classification
    families = ["caesar", "substitution", "vigenere"]
    stat_cm = {
        t: {p: int(((clf_df["true_cipher"] == t) & (clf_df["statistical_pred"] == p)).sum()) for p in families}
        for t in families
    }
    final_cm = {
        t: {p: int(((clf_df["true_cipher"] == t) & (clf_df["final_pred"] == p)).sum()) for p in families}
        for t in families
    }
    clf_by_length = (
        clf_df.groupby("text_length", as_index=False)
        .agg(
            statistical_acc_pct=("statistical_correct", lambda s: round(100.0 * s.mean(), 2)),
            final_acc_pct=("final_correct", lambda s: round(100.0 * s.mean(), 2)),
            mean_char_acc_pct=("char_accuracy_pct", lambda s: round(float(s.mean()), 2)),
        )
        .to_dict(orient="records")
    )

    # Extract concrete failure analysis records (EF12)
    all_attack_failures = df[~df["success"]].sort_values(by=["text_length", "char_accuracy_pct"])
    all_clf_errors = clf_df[~clf_df["statistical_correct"] | ~clf_df["final_correct"]]
    all_attack_failures.to_csv(out_path / "failures_analysis.csv", index=False)
    all_clf_errors.to_csv(out_path / "classifier_errors.csv", index=False)

    stat_failures = clf_df[~clf_df["statistical_correct"]].head(8).to_dict(orient="records")
    attack_failures = (
        df[(~df["success"]) & (df["attack_name"].isin(["caesar_brute_force", "substitution_heuristic", "vigenere_hybrid"]))]
        .sort_values(by=["text_length", "char_accuracy_pct"])
        .head(10)
        .to_dict(orient="records")
    )

    # Acceptance check against Cahier des Charges criteria (CA02-CA05, ENF03)
    caesar_50 = float(df[(df["attack_name"] == "caesar_brute_force") & (df["text_length"] >= 50)]["success"].mean() * 100.0)
    vig_500 = float(df[(df["attack_name"] == "vigenere_hybrid") & (df["text_length"] >= 500)]["success"].mean() * 100.0)
    sub_500 = float(df[(df["attack_name"] == "substitution_heuristic") & (df["text_length"] >= 500)]["success"].mean() * 100.0)
    clf_stat_100 = float(clf_df[clf_df["text_length"] >= 100]["statistical_correct"].mean() * 100.0)
    clf_final_100 = float(clf_df[clf_df["text_length"] >= 100]["final_correct"].mean() * 100.0)
    mean_t_caesar = float(df[df["attack_name"] == "caesar_brute_force"]["elapsed_ms"].mean())
    mean_t_vig = float(df[df["attack_name"] == "vigenere_hybrid"]["elapsed_ms"].mean())
    mean_t_sub = float(df[df["attack_name"] == "substitution_heuristic"]["elapsed_ms"].mean())

    acceptance_check = {
        "CA02_caesar_ge_95_from_50": {"value_pct": round(caesar_50, 2), "target_pct": 95.0, "passed": caesar_50 >= 95.0},
        "CA03_vigenere_ge_90_from_500": {"value_pct": round(vig_500, 2), "target_pct": 90.0, "passed": vig_500 >= 90.0},
        "CA04_substitution_ge_80_from_500": {"value_pct": round(sub_500, 2), "target_pct": 80.0, "passed": sub_500 >= 80.0},
        "CA05_classifier_stat_ge_90_from_100": {"value_pct": round(clf_stat_100, 2), "target_pct": 90.0, "passed": clf_stat_100 >= 90.0},
        "CA05_classifier_final_ge_90_from_100": {"value_pct": round(clf_final_100, 2), "target_pct": 90.0, "passed": clf_final_100 >= 90.0},
        "ENF03_caesar_lt_50ms": {"value_ms": round(mean_t_caesar, 2), "target_ms": 50.0, "passed": mean_t_caesar < 50.0},
        "ENF03_vigenere_lt_250ms": {"value_ms": round(mean_t_vig, 2), "target_ms": 250.0, "passed": mean_t_vig < 250.0},
        "ENF03_substitution_lt_2000ms": {"value_ms": round(mean_t_sub, 2), "target_ms": 2000.0, "passed": mean_t_sub < 2000.0},
    }

    # Illustrative diagnostic curves (periodic IoC on Vigenere L=7 vs Substitution + Annealing trace)
    sample_fr = next(d for d in dataset if d["language"] == "fr" and d["text_length"] == 500)
    rng = random.Random(seed)
    vig7_ct = VigenereCipher().encrypt(sample_fr["plaintext"], "SECURIT", preserve_layout=False)
    sub_ct = SubstitutionCipher().encrypt(
        sample_fr["plaintext"], SubstitutionCipher.generate_key(rng), preserve_layout=False
    )
    ioc_vig7 = periodic_ioc(vig7_ct, max_key_length=16)
    ioc_sub = periodic_ioc(sub_ct, max_key_length=16)
    sub_demo_res = SubstitutionHeuristicAttack(restarts=4, iterations=2200, seed=seed).run(
        sub_ct, lang="fr"
    )

    summary: dict[str, Any] = {
        "metadata": {
            "total_ciphertexts": len(dataset),
            "total_attack_runs": len(records),
            "total_blind_runs": len(clf_records),
            "lengths": list(lengths),
            "vigenere_key_lengths": list(vigenere_key_lengths),
            "seed": seed,
            "statistical_classifier_accuracy_pct": round(
                100.0 * float(clf_df["statistical_correct"].mean()), 2
            ),
            "final_classifier_accuracy_pct": round(
                100.0 * float(clf_df["final_correct"].mean()), 2
            ),
        },
        "summary_by_attack": summary_by_attack,
        "acceptance_check": acceptance_check,
        "by_length": by_length,
        "vigenere_by_key_len": vigenere_by_key_len,
        "classifier": {
            "statistical_confusion_matrix": stat_cm,
            "final_confusion_matrix": final_cm,
            "by_length": clf_by_length,
            "statistical_failures": stat_failures,
        },
        "attack_failures": attack_failures,
        "diagnostics_demo": {
            "periodic_ioc_vigenere_L7": {str(k): round(v, 5) for k, v in ioc_vig7.items()},
            "periodic_ioc_substitution": {str(k): round(v, 5) for k, v in ioc_sub.items()},
            "annealing_convergence": sub_demo_res.diagnostics.get("convergence", []),
        },
    }

    with open(out_path / "benchmark_summary.json", "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)

    if generate_plots:
        from .plots import generate_all_plots

        plot_files = generate_all_plots(df, clf_df, summary, out_path / "plots")
        summary["metadata"]["plots"] = [str(p) for p in plot_files]

    return summary

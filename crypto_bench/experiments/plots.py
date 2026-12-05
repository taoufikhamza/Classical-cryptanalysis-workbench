"""Matplotlib visualization generator for benchmark and diagnostic reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

_ATTACK_LABELS: dict[str, str] = {
    "caesar_brute_force": "César — Brute Force + Linguistique",
    "caesar_frequency": "César — Fréquence directe ('E')",
    "substitution_frequency": "Substitution — Fréquence simple",
    "substitution_heuristic": "Substitution — Recuit Simulé (4-grammes)",
    "vigenere_kasiski": "Vigenère — Kasiski",
    "vigenere_ioc": "Vigenère — IoC Périodique",
    "vigenere_hybrid": "Vigenère — Hybride (Kasiski + IoC + 4-gr)",
}

# Cohesive academic/Okabe-Ito-inspired palette (high contrast, colorblind-safe)
_ATTACK_COLORS: dict[str, str] = {
    "caesar_brute_force": "#059669",
    "caesar_frequency": "#34d399",
    "substitution_frequency": "#d97706",
    "substitution_heuristic": "#dc2626",
    "vigenere_kasiski": "#7c3aed",
    "vigenere_ioc": "#0284c7",
    "vigenere_hybrid": "#1e40af",
}


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#ffffff",
            "axes.edgecolor": "#94a3b8",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.axisbelow": True,
            "axes.grid": True,
            "grid.color": "#e2e8f0",
            "grid.linestyle": "-",
            "grid.linewidth": 0.6,
            "grid.alpha": 0.9,
            "font.size": 10,
            "axes.titlesize": 11.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "axes.labelcolor": "#1e293b",
            "text.color": "#0f172a",
        }
    )


def generate_all_plots(
    df: pd.DataFrame,
    clf_df: pd.DataFrame,
    summary: dict[str, Any],
    plots_dir: str | Path,
) -> list[Path]:
    """Generate 6 publication-ready PNG figures from benchmark outputs."""
    _configure_style()
    out_dir = Path(plots_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    # 1. Impact of message length on Character Accuracy & Success Rate
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.4))
    grouped_len = df.groupby(["attack_name", "text_length"], as_index=False).agg(
        char_acc=("char_accuracy_pct", "mean"),
        success_rate=("success", lambda s: 100.0 * s.mean()),
    )
    for atk, sub in grouped_len.groupby("attack_name"):
        sub = sub.sort_values("text_length")
        label = _ATTACK_LABELS.get(atk, atk)
        color = _ATTACK_COLORS.get(atk, "#475569")
        ax1.plot(sub["text_length"], sub["char_acc"], marker="o", markersize=5.5, linewidth=2.1, label=label, color=color)
        ax2.plot(sub["text_length"], sub["success_rate"], marker="s", markersize=5.5, linewidth=2.1, label=label, color=color)

    ax1.set_title("Précision caractères (%) selon la taille du texte")
    ax1.set_xlabel("Taille du message (caractères alphabétiques)")
    ax1.set_ylabel("Précision caractères (%)")
    ax1.set_ylim(-4, 105)
    ax1.set_xscale("log")
    ax1.set_xticks(sorted(df["text_length"].unique()))
    ax1.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())

    ax2.set_title("Taux de réussite (%) selon la taille du texte")
    ax2.set_xlabel("Taille du message (caractères alphabétiques)")
    ax2.set_ylabel("Taux de réussite (%)")
    ax2.set_ylim(-4, 105)
    ax2.set_xscale("log")
    ax2.set_xticks(sorted(df["text_length"].unique()))
    ax2.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())

    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="lower center",
        ncol=2,
        bbox_to_anchor=(0.5, -0.02),
        frameon=True,
        facecolor="#f8fafc",
        edgecolor="#cbd5e1",
    )
    fig.suptitle("Impact de la longueur du cryptogramme sur les attaques classiques", fontsize=13.5, fontweight="bold")
    fig.tight_layout(rect=[0, 0.14, 1, 0.94])
    p1 = out_dir / "01_impact_taille_reussite.png"
    fig.savefig(p1, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p1)

    # 2. Execution time vs message length (log-log)
    fig, ax = plt.subplots(figsize=(10, 5.4))
    time_len = df.groupby(["attack_name", "text_length"], as_index=False)["elapsed_ms"].mean()
    for atk, sub in time_len.groupby("attack_name"):
        sub = sub.sort_values("text_length")
        ax.plot(
            sub["text_length"],
            sub["elapsed_ms"],
            marker="o",
            markersize=5.5,
            linewidth=2.1,
            label=_ATTACK_LABELS.get(atk, atk),
            color=_ATTACK_COLORS.get(atk, "#475569"),
        )
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(sorted(df["text_length"].unique()))
    ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax.set_title("Temps d'exécution moyen (ms) selon la taille du message")
    ax.set_xlabel("Taille du message (caractères)")
    ax.set_ylabel("Temps d'exécution (ms, échelle log)")
    ax.legend(loc="upper left", fontsize=8.5, frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1")
    fig.tight_layout()
    p2 = out_dir / "02_temps_execution.png"
    fig.savefig(p2, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p2)

    # 3. Synthesis bar chart by attack (N >= 200)
    op_df = df[df["text_length"] >= 200]
    synth = op_df.groupby("attack_name", as_index=False).agg(
        char_acc=("char_accuracy_pct", "mean"),
        ling_score=("linguistic_score", "mean"),
        success_rate=("success", lambda s: 100.0 * s.mean()),
    )
    order = [a for a in _ATTACK_LABELS if a in set(synth["attack_name"])]
    synth["attack_name"] = pd.Categorical(synth["attack_name"], categories=order, ordered=True)
    synth = synth.sort_values("attack_name")

    x = np.arange(len(synth))
    width = 0.25
    fig, ax = plt.subplots(figsize=(12, 5.6))
    ax.bar(x - width, synth["success_rate"], width, label="Taux de réussite (%)", color="#1e40af")
    ax.bar(x, synth["char_acc"], width, label="Précision caractères (%)", color="#059669")
    ax.bar(x + width, synth["ling_score"], width, label="Score linguistique (/100)", color="#d97706")
    ax.set_xticks(x)
    ax.set_xticklabels([_ATTACK_LABELS[a].replace(" — ", "\n") for a in synth["attack_name"]], fontsize=8.5)
    ax.set_ylim(0, 114)
    ax.set_ylabel("Score / Pourcentage")
    ax.set_title("Comparaison globale des attaques (régime opérationnel N ≥ 200 caractères)", pad=32)
    ax.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=3,
        frameon=True,
        facecolor="#f8fafc",
        edgecolor="#cbd5e1",
    )
    for bars in ax.containers:
        ax.bar_label(bars, fmt="%.0f", padding=2, fontsize=7.5)
    fig.tight_layout()
    p3 = out_dir / "03_comparaison_attaques_synthese.png"
    fig.savefig(p3, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p3)

    # 4. Vigenere Heatmap: Message length x Key length (gridlines off for crisp cells)
    vig_df = df[df["cipher_family"] == "vigenere"]
    vig_attacks = ["vigenere_kasiski", "vigenere_ioc", "vigenere_hybrid"]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8), sharey=True)
    for ax, atk in zip(axes, vig_attacks):
        sub = vig_df[vig_df["attack_name"] == atk]
        piv = sub.pivot_table(
            index="key_length",
            columns="text_length",
            values="char_accuracy_pct",
            aggfunc="mean",
        )
        ax.grid(False)
        im = ax.imshow(piv.values, cmap="Blues", vmin=0, vmax=100, aspect="auto")
        ax.set_xticks(range(len(piv.columns)))
        ax.set_xticklabels(piv.columns)
        ax.set_yticks(range(len(piv.index)))
        ax.set_yticklabels([f"L={k}" for k in piv.index])
        ax.set_xticks(np.arange(-0.5, len(piv.columns), 1), minor=True)
        ax.set_yticks(np.arange(-0.5, len(piv.index), 1), minor=True)
        ax.grid(which="minor", color="#ffffff", linestyle="-", linewidth=1.6)
        ax.tick_params(which="minor", bottom=False, left=False)
        ax.set_xlabel("Taille message N")
        ax.set_title(_ATTACK_LABELS[atk].replace("Vigenère — ", "Vigenère : "))
        for i in range(piv.shape[0]):
            for j in range(piv.shape[1]):
                val = piv.values[i, j]
                txt_color = "white" if val > 55 else "#0f172a"
                ax.text(j, i, f"{val:.0f}%", ha="center", va="center", color=txt_color, fontsize=8.5, fontweight="bold")
    axes[0].set_ylabel("Longueur de clé L")
    fig.colorbar(im, ax=axes.ravel().tolist(), shrink=0.85, label="Précision caractères (%)")
    fig.suptitle("Vigenère : Impact combiné de la taille du texte (N) et de la longueur de clé (L)", fontsize=13, fontweight="bold")
    p4 = out_dir / "04_vigenere_heatmap_N_vs_L.png"
    fig.savefig(p4, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p4)

    # 5. Blind Classifier Confusion Matrix + Accuracy vs N
    families = ["caesar", "substitution", "vigenere"]
    fam_names = ["César", "Substitution", "Vigenère"]
    cm_dict = summary["classifier"]["statistical_confusion_matrix"]
    cm_mat = np.array([[cm_dict[t][p] for p in families] for t in families], dtype=float)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))
    ax1.grid(False)
    ax1.imshow(cm_mat, cmap="Blues", aspect="auto")
    ax1.set_xticks(range(3))
    ax1.set_xticklabels(fam_names)
    ax1.set_yticks(range(3))
    ax1.set_yticklabels(fam_names)
    ax1.set_xticks(np.arange(-0.5, 3, 1), minor=True)
    ax1.set_yticks(np.arange(-0.5, 3, 1), minor=True)
    ax1.grid(which="minor", color="#ffffff", linestyle="-", linewidth=2)
    ax1.tick_params(which="minor", bottom=False, left=False)
    ax1.set_xlabel("Famille prédite (indicateurs statistiques)")
    ax1.set_ylabel("Famille réelle")
    ax1.set_title("Matrice de confusion — Classificateur statistique")
    for i in range(3):
        row_sum = max(cm_mat[i].sum(), 1)
        for j in range(3):
            cnt = int(cm_mat[i, j])
            pct = 100.0 * cnt / row_sum
            txt_color = "white" if cnt > cm_mat.max() * 0.5 else "#0f172a"
            ax1.text(j, i, f"{cnt}\n({pct:.0f}%)", ha="center", va="center", color=txt_color, fontweight="bold")

    clf_len = pd.DataFrame(summary["classifier"]["by_length"]).sort_values("text_length")
    ax2.plot(
        clf_len["text_length"],
        clf_len["statistical_acc_pct"],
        marker="o",
        linewidth=2.2,
        color="#1e40af",
        label="Classificateur statistique pur (IoC + Kasiski)",
    )
    ax2.plot(
        clf_len["text_length"],
        clf_len["final_acc_pct"],
        marker="s",
        linewidth=2.2,
        color="#059669",
        label="Pipeline complet avec vérification linguistique",
    )
    ax2.set_xscale("log")
    ax2.set_xticks(clf_len["text_length"])
    ax2.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax2.set_ylim(45, 105)
    ax2.set_xlabel("Taille du message (caractères)")
    ax2.set_ylabel("Taux d'identification correcte (%)")
    ax2.set_title("Précision d'identification aveugle selon la taille")
    ax2.legend(loc="lower right", fontsize=8.5, frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1")

    fig.tight_layout()
    p5 = out_dir / "05_classificateur_aveugle.png"
    fig.savefig(p5, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p5)

    # 6. Diagnostic curves: Periodic IoC (Vigenere L=7 vs Substitution) + Annealing Convergence
    diag = summary["diagnostics_demo"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 4.8))

    periods = [int(k) for k in diag["periodic_ioc_vigenere_L7"].keys()]
    vig_vals = list(diag["periodic_ioc_vigenere_L7"].values())
    sub_vals = list(diag["periodic_ioc_substitution"].values())
    ax1.plot(periods, vig_vals, marker="o", linewidth=2.2, color="#1e40af", label="Vigenère (clé L=7)")
    ax1.plot(periods, sub_vals, marker="s", linewidth=2.0, color="#dc2626", linestyle="--", label="Substitution monoalphabétique")
    ax1.axhline(0.0778, color="#059669", linestyle=":", linewidth=1.6, label="IoC théorique Français (0.0778)")
    ax1.axhline(0.0385, color="#64748b", linestyle=":", linewidth=1.6, label="IoC aléatoire uniforme (0.0385)")
    ax1.set_xticks(periods)
    ax1.set_xlabel("Longueur de clé candidate L")
    ax1.set_ylabel("Indice de Coïncidence moyen")
    ax1.set_title("Signature périodique de l'IoC (N=500, FR)")
    ax1.legend(fontsize=8, frameon=True, facecolor="#f8fafc", edgecolor="#cbd5e1")

    conv = diag["annealing_convergence"]
    if conv:
        steps = [c["step"] for c in conv]
        scores = [c["score"] for c in conv]
        ax2.plot(steps, scores, marker="o", markersize=4, linewidth=2.2, color="#059669")
        ax2.set_xlabel("Itération du recuit simulé")
        ax2.set_ylabel("Score log-vraisemblance 4-grammes")
        ax2.set_title("Convergence du recuit simulé (Substitution)")

    fig.tight_layout()
    p6 = out_dir / "06_diagnostics_ioc_et_recuit.png"
    fig.savefig(p6, dpi=220, bbox_inches="tight")
    plt.close(fig)
    generated.append(p6)

    return generated

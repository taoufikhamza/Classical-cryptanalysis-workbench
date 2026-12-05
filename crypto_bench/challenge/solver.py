"""Challenge mode solver for unknown ciphertexts (unannounced cipher & language)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.stats import kasiski_examination, periodic_ioc
from crypto_bench.utils.text import normalize_alpha


def load_challenge_items(input_path: str | Path) -> list[dict[str, Any]]:
    """Load unknown ciphertexts from a JSON file, TXT file, or directory of TXT files."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Fichier ou dossier challenge introuvable: {path}")

    if path.is_dir():
        items = []
        for txt_file in sorted(path.glob("*.txt")):
            content = txt_file.read_text(encoding="utf-8").strip()
            if content:
                items.append({"id": txt_file.stem, "ciphertext": content, "lang": "auto"})
        return items

    if path.suffix.lower() == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and "challenges" in raw:
            raw = raw["challenges"]
        items = []
        for idx, entry in enumerate(raw, start=1):
            if isinstance(entry, str):
                items.append({"id": f"CHAL-{idx:02d}", "ciphertext": entry, "lang": "auto"})
            elif isinstance(entry, dict):
                items.append(
                    {
                        "id": entry.get("id", f"CHAL-{idx:02d}"),
                        "ciphertext": entry["ciphertext"],
                        "lang": entry.get("lang", "auto"),
                    }
                )
        return items

    # Plain text file: one challenge per non-empty line, or whole file if single block
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [
        {"id": f"CHAL-{idx:02d}", "ciphertext": line, "lang": "auto"}
        for idx, line in enumerate(lines, start=1)
    ]


def solve_challenge_batch(
    items: list[dict[str, Any]],
    output_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Run blind cryptanalysis on a batch of unknown ciphertexts."""
    analyzer = BlindCryptanalyzer()
    results: list[dict[str, Any]] = []

    for idx, item in enumerate(items, start=1):
        cid = str(item.get("id", f"CHAL-{idx:02d}"))
        ct = str(item["ciphertext"])
        lang = str(item.get("lang", "auto"))

        res = analyzer.analyze_blind(ct, lang=lang, preserve_layout=True, verify_ambiguous=True)
        stat = res.statistical_prediction
        alpha_len = len(normalize_alpha(ct))
        p_ioc = periodic_ioc(ct, max_key_length=min(16, max(2, alpha_len // 3)))
        kasiski = kasiski_examination(ct, max_key_length=16)

        record = {
            "id": cid,
            "alpha_length": alpha_len,
            "detected_language": res.detected_language,
            "statistical_prediction": stat.predicted_cipher,
            "final_cipher": res.final_cipher,
            "confidence": stat.confidence,
            "selected_attack": res.selected_attack,
            "recovered_key": res.attack_result.recovered_key,
            "linguistic_score": res.attack_result.linguistic_score,
            "global_ioc": stat.global_ioc,
            "best_period": stat.best_period,
            "best_periodic_ioc": stat.best_periodic_ioc,
            "kasiski_top": [
                {"length": c.key_length, "score": c.score} for c in kasiski.candidates[:3]
            ],
            "periodic_ioc": {str(k): round(v, 5) for k, v in p_ioc.items()},
            "elapsed_ms": res.total_elapsed_ms,
            "reasoning": stat.reasoning,
            "ciphertext_preview": ct[:120] + ("..." if len(ct) > 120 else ""),
            "recovered_plaintext": res.attack_result.recovered_plaintext,
        }
        results.append(record)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    return results


def create_demo_challenge_file(target_path: str | Path = "data/challenge_demo.json") -> Path:
    """Generate a curated realistic demo challenge set (no labels stored in challenge payload)."""
    caesar = CaesarCipher()
    subst = SubstitutionCipher()
    vig = VigenereCipher()

    plaintexts = [
        (
            "CHAL-01",
            caesar.encrypt(
                "La cryptanalyse repose sur l observation patiente des frequences, des repetitions "
                "et des regularites naturelles propres a chaque langue ecrite. Meme un message court "
                "laisse entrevoir sa structure lorsque l espace des cles reste limite a vingt six "
                "decalages possibles.",
                17,
            ),
        ),
        (
            "CHAL-02",
            vig.encrypt(
                "Dans les protocoles historiques, le chiffrement polyalphabetique a longtemps donne "
                "l illusion d une securite absolue car chaque lettre claire pouvait prendre plusieurs "
                "formes differentes selon sa position dans la phrase. Pourtant, des que le texte "
                "depasse quelques centaines de caracteres, les methodes de Kasiski et de Friedman "
                "retrouvent rapidement la periode cachee et reduisent le probleme a une serie de "
                "decalages elementaires.",
                "CLES",
            ),
        ),
        (
            "CHAL-03",
            subst.encrypt(
                "Lorsque la bijection appliquee a l alphabet reste constante tout au long du message, "
                "l indice de coincidence demeure identique a celui de la langue d origine. Une attaque "
                "par simple classement frequentiel echoue souvent sur les lettres intermediaires, mais "
                "le recuit simule guide par un modele de quadrigrammes parvient a reconstruire "
                "integralement la table de substitution en quelques fractions de seconde.",
                SubstitutionCipher.key_from_passphrase("CRYPTOGRAPHIE"),
            ),
        ),
        (
            "CHAL-04",
            vig.encrypt(
                "Information security relies on rigorous mathematical foundations as well as careful "
                "engineering. Whenever a repeating keyword transforms consecutive blocks of plaintext, "
                "the overall index of coincidence falls toward the random baseline, while columns spaced "
                "by the true period recover the characteristic distribution of ordinary English prose.",
                "SECURITE",
            ),
        ),
        (
            "CHAL-05",
            subst.encrypt(
                "Modern benchmarking frameworks evaluate every algorithm under identical conditions, "
                "measuring execution latency, key recovery rate, character accuracy, and sensitivity "
                "to message length so that strengths and failure modes become completely transparent.",
                SubstitutionCipher.key_from_passphrase("BENCHMARK"),
            ),
        ),
        (
            "CHAL-06",
            # Stripped spaces/punctuation challenge (pure A-Z)
            caesar.encrypt(
                normalize_alpha(
                    "Ce dernier cryptogramme ne contient aucun espace ni ponctuation afin de verifier "
                    "que les indicateurs statistiques et les modeles de n grammes fonctionnent meme "
                    "sans decoupage lexical prealable."
                ),
                9,
                preserve_layout=False,
            ),
        ),
    ]

    payload = {
        "description": "Jeu de cryptogrammes inconnus de démonstration — Cryptanalyse classique",
        "challenges": [{"id": cid, "ciphertext": ct, "lang": "auto"} for cid, ct in plaintexts],
    }
    path = Path(target_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path

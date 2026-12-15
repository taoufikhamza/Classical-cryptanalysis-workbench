"""Challenge mode solver for unknown ciphertexts (unannounced cipher, language & layout)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.stats import kasiski_examination, periodic_ioc, shannon_entropy, word_hit_rate
from crypto_bench.utils.text import count_punctuation, normalize_alpha

_ID_PREFIX_RE = re.compile(
    r"^\s*(?:(?:\[)?(?:CHAL|MSG|TEST|CIPHER|MESSAGE)[-_ ]?\d+(?:\])?|(?:\d{1,3})[.)])\s*[:\-]\s*(.+)$",
    re.IGNORECASE,
)


def _extract_entry_ciphertext(entry: dict[str, Any]) -> str:
    for key in ("ciphertext", "text", "cipher", "message", "cryptogram", "contenu", "content"):
        if key in entry and entry[key] is not None:
            return str(entry[key])
    raise KeyError("Objet JSON sans champ 'ciphertext' (ou 'text'/'message').")


def _strip_optional_id_prefix(block: str, fallback_id: str) -> tuple[str, str]:
    """Extract explicit 'CHAL-01: ...' prefix if present on first line without touching text colons."""
    lines = block.splitlines()
    if not lines:
        return fallback_id, block
    m = re.match(
        r"^\s*(?:(?:\[)?((?:CHAL|MSG|TEST|CIPHER|MESSAGE)[-_ ]?\d+)(?:\])?|(\d{1,3})[.)])\s*[:\-]\s*(.*)$",
        lines[0],
        re.IGNORECASE,
    )
    if not m:
        return fallback_id, block
    cid = m.group(1) or f"CHAL-{int(m.group(2)):02d}"
    first_rest = m.group(3).strip()
    remaining = "\n".join([first_rest] + lines[1:]).strip() if first_rest else "\n".join(lines[1:]).strip()
    return cid.upper().replace(" ", "-"), remaining


def parse_challenge_text(raw_text: str, split_mode: str = "auto") -> list[dict[str, Any]]:
    """Parse raw pasted or file text (JSON or plain text) into structured challenge items."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    # 1. Try JSON payload first
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            raw = json.loads(stripped)
            if isinstance(raw, dict):
                if "challenges" in raw and isinstance(raw["challenges"], list):
                    raw = raw["challenges"]
                else:
                    raw = [raw]
            if isinstance(raw, list):
                items: list[dict[str, Any]] = []
                for idx, entry in enumerate(raw, start=1):
                    if isinstance(entry, str):
                        items.append({"id": f"CHAL-{idx:02d}", "ciphertext": entry, "lang": "auto"})
                    elif isinstance(entry, dict):
                        items.append(
                            {
                                "id": str(entry.get("id", f"CHAL-{idx:02d}")),
                                "ciphertext": _extract_entry_ciphertext(entry),
                                "lang": str(entry.get("lang", "auto")),
                            }
                        )
                return items
        except json.JSONDecodeError:
            pass

    # 2. Plain text modes
    mode = split_mode.lower().strip()
    if mode == "single":
        cid, ct = _strip_optional_id_prefix(stripped, "CHAL-01")
        return [{"id": cid, "ciphertext": ct, "lang": "auto"}]

    if mode == "blocks" or (mode == "auto" and (re.search(r"(?m)^\s*(?:---|===)+\s*$", stripped) or "\n\n" in re.sub(r"\r\n?", "\n", stripped))):
        normalized = re.sub(r"\r\n?", "\n", stripped)
        if re.search(r"(?m)^\s*(?:---|===)+\s*$", normalized):
            raw_blocks = re.split(r"(?m)^\s*(?:---|===)+\s*$", normalized)
        else:
            raw_blocks = re.split(r"\n\s*\n+", normalized)
        items = []
        for idx, blk in enumerate((b.strip() for b in raw_blocks if b.strip()), start=1):
            cid, ct = _strip_optional_id_prefix(blk, f"CHAL-{idx:02d}")
            if ct:
                items.append({"id": cid, "ciphertext": ct, "lang": "auto"})
        if items:
            return items

    # Line-by-line mode (default when no blank-line blocks / separators)
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    items = []
    for idx, line in enumerate(lines, start=1):
        cid, ct = _strip_optional_id_prefix(line, f"CHAL-{idx:02d}")
        if ct:
            items.append({"id": cid, "ciphertext": ct, "lang": "auto"})
    return items


def load_challenge_items(
    input_path: str | Path, split_mode: str = "auto"
) -> list[dict[str, Any]]:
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

    content = path.read_text(encoding="utf-8")
    return parse_challenge_text(content, split_mode=split_mode)


def _quality_status(score: float, alpha_len: int, word_hit: float | None = None) -> str:
    if alpha_len < 12 or score < 52.0:
        return "INCERTAIN"
    if alpha_len < 25:
        if (score >= 70.0 and word_hit is not None and word_hit >= 0.5) or (
            score >= 60.0 and word_hit is not None and word_hit >= 0.6
        ):
            return "MODÉRÉ"
        return "INCERTAIN"
    if alpha_len < 50 or score < 70.0:
        return "MODÉRÉ"
    return "FIABLE"


def solve_challenge_batch(
    items: list[dict[str, Any]],
    output_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Run blind cryptanalysis on a batch of unknown ciphertexts."""
    analyzer = BlindCryptanalyzer()
    results: list[dict[str, Any]] = []

    for idx, item in enumerate(items, start=1):
        cid = str(item.get("id", f"CHAL-{idx:02d}"))
        ct = str(item.get("ciphertext", ""))
        lang = str(item.get("lang", "auto"))

        alpha_len = len(normalize_alpha(ct))
        punct_map = count_punctuation(ct)
        punct_total = sum(punct_map.values())

        if alpha_len < 4:
            results.append(
                {
                    "id": cid,
                    "alpha_length": alpha_len,
                    "punctuation_total": punct_total,
                    "punctuation_counts": punct_map,
                    "detected_language": "—",
                    "statistical_prediction": "indetermine",
                    "final_cipher": "indetermine",
                    "confidence": 0.0,
                    "quality_status": "INCERTAIN",
                    "selected_attack": "none",
                    "indexing_mode": "n/a",
                    "recovered_key": "—",
                    "linguistic_score": 0.0,
                    "global_ioc": 0.0,
                    "shannon_entropy": 0.0,
                    "best_period": 1,
                    "best_periodic_ioc": 0.0,
                    "kasiski_top": [],
                    "periodic_ioc": {},
                    "alternative_hypotheses": [],
                    "elapsed_ms": 0.0,
                    "reasoning": ["Texte insuffisant (< 4 caractères alphabétiques)."],
                    "ciphertext_preview": ct[:120],
                    "recovered_plaintext": ct,
                }
            )
            continue

        res = analyzer.analyze_blind(ct, lang=lang, preserve_layout=True, verify_ambiguous=True)
        stat = res.statistical_prediction
        p_ioc = periodic_ioc(ct, max_key_length=min(16, max(2, alpha_len // 3)))
        kasiski = kasiski_examination(ct, max_key_length=16)
        score = res.attack_result.linguistic_score

        alts = sorted(
            res.alternative_results,
            key=lambda a: float(a.get("linguistic_score", 0.0)),
            reverse=True,
        )

        record = {
            "id": cid,
            "alpha_length": alpha_len,
            "punctuation_total": punct_total,
            "punctuation_counts": punct_map,
            "detected_language": res.detected_language,
            "statistical_prediction": stat.predicted_cipher,
            "final_cipher": res.final_cipher,
            "confidence": stat.confidence,
            "quality_status": _quality_status(
                score,
                alpha_len,
                word_hit_rate(res.attack_result.recovered_plaintext, res.detected_language),
            ),
            "selected_attack": res.selected_attack,
            "indexing_mode": res.attack_result.diagnostics.get("indexing_mode", "letters_only"),
            "recovered_key": res.attack_result.recovered_key,
            "linguistic_score": score,
            "global_ioc": stat.global_ioc,
            "shannon_entropy": shannon_entropy(ct),
            "best_period": stat.best_period,
            "best_periodic_ioc": stat.best_periodic_ioc,
            "kasiski_top": [
                {"length": c.key_length, "score": c.score} for c in kasiski.candidates[:3]
            ],
            "periodic_ioc": {str(k): round(v, 5) for k, v in p_ioc.items()},
            "alternative_hypotheses": alts[:4],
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


def _encrypt_vigenere_full_stream(plaintext: str, key: str) -> str:
    """Encrypt Vigenere advancing key index on every character while preserving punctuation."""
    shifts = [ord(ch) - ord("A") for ch in key.upper()]
    klen = len(shifts)
    out: list[str] = []
    for idx, ch in enumerate(plaintext):
        shift = shifts[idx % klen]
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def create_demo_challenge_file(target_path: str | Path = "data/challenge_demo.json") -> Path:
    """Generate a curated demo challenge set with rich punctuation, apostrophes, colons, and stripped text."""
    caesar = CaesarCipher()
    subst = SubstitutionCipher()
    vig = VigenereCipher()

    plaintexts = [
        (
            "CHAL-01",
            caesar.encrypt(
                "La cryptanalyse repose sur trois piliers : l'observation patiente des fréquences, "
                "l'analyse des répétitions et l'exploitation des régularités naturelles de la langue. "
                "Même un message bref laisse entrevoir sa structure lorsque l'espace des clés reste "
                "limité à vingt-six décalages !",
                17,
            ),
        ),
        (
            "CHAL-02",
            vig.encrypt(
                "Dans l'histoire des protocoles, le chiffrement polyalphabétique a longtemps donné "
                "l'illusion d'une sécurité absolue : une même lettre claire pouvait prendre plusieurs "
                "formes différentes selon sa position. Pourtant, dès que le texte dépasse quelques "
                "centaines de caractères, les méthodes de Kasiski et de Friedman retrouvent la "
                "période cachée et résolvent le message colonne par colonne.",
                "CLES",
            ),
        ),
        (
            "CHAL-03",
            subst.encrypt(
                "Lorsque la bijection appliquée à l'alphabet reste constante tout au long du message, "
                "l'indice de coïncidence demeure identique à celui du français naturel ; en revanche, "
                "une simple attaque par rang fréquentiel échoue souvent sur les lettres moyennes. "
                "Grâce aux quadrigrammes et à la gestion des élisions (l', d', qu'), le recuit "
                "simulé reconstruit la table exacte en moins d'une seconde !",
                SubstitutionCipher.key_from_passphrase("CRYPTOGRAPHIE"),
            ),
        ),
        (
            "CHAL-04",
            vig.encrypt(
                "Information security relies on two pillars: rigorous mathematical foundations and "
                "careful engineering. Whenever a repeating keyword transforms consecutive blocks of "
                "plaintext, the overall index of coincidence falls toward the random baseline; "
                "meanwhile, columns spaced by the true period preserve ordinary English statistics.",
                "SECURITE",
            ),
        ),
        (
            "CHAL-05",
            subst.encrypt(
                "Modern benchmarking frameworks evaluate every algorithm under identical conditions: "
                "execution latency, key recovery rate, character accuracy, and sensitivity to "
                "message length. Isn't it essential to verify both normal prose and heavily "
                "punctuated inputs (commas, colons, apostrophes, and quotes)?",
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
        (
            "CHAL-07",
            # Stream-indexed Vigenere (key index advances across spaces, commas, colons, apostrophes)
            _encrypt_vigenere_full_stream(
                "Attention : dans ce septieme message, l'indice de la cle avance aussi sur les "
                "espaces, les virgules et les deux-points ! Une attaque classique par lettres "
                "seules echouerait, mais le mode flux complet retrouve la cle exacte.",
                "FLUX",
            ),
        ),
    ]

    payload = {
        "description": "Jeu de cryptogrammes inconnus de démonstration — Ponctuation variée, apostrophes, deux-points et flux continu",
        "challenges": [{"id": cid, "ciphertext": ct, "lang": "auto"} for cid, ct in plaintexts],
    }
    path = Path(target_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path

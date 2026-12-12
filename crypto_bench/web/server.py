"""Lightweight HTTP server + JSON API for the Cryptanalysis Workbench UI."""

from __future__ import annotations

import json
import mimetypes
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from crypto_bench.attacks import (
    CaesarBruteForceAttack,
    CaesarFrequencyAttack,
    SubstitutionFrequencyAttack,
    SubstitutionHeuristicAttack,
    VigenereHybridAttack,
    VigenereIoCAttack,
    VigenereKasiskiAttack,
)
from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.challenge import (
    create_demo_challenge_file,
    load_challenge_items,
    parse_challenge_text,
    solve_challenge_batch,
)
from crypto_bench.experiments import run_full_benchmark
from crypto_bench.stats import (
    EN_MONOGRAM_PCT,
    FR_MONOGRAM_PCT,
    chi_squared_statistic,
    index_of_coincidence,
    kasiski_examination,
    monogram_distribution,
    periodic_ioc,
    shannon_entropy,
)
from crypto_bench.utils.text import ALPHABET, normalize_alpha

STATIC_DIR = Path(__file__).parent / "static"
RESULTS_DIR = Path("data/results")
CHALLENGE_DEMO_PATH = Path("data/challenge_demo.json")


class WorkbenchHandler(BaseHTTPRequestHandler):
    """REST API + static file server for the interactive workbench."""

    server_version = "CryptoBench/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request logs in CLI unless debugging
        pass

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, file_path: Path) -> None:
        if not file_path.exists() or not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Fichier introuvable")
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path == "/" or path == "/index.html":
            self._send_file(STATIC_DIR / "index.html")
            return

        if path.startswith("/static/"):
            rel = path[len("/static/") :]
            target = (STATIC_DIR / rel).resolve()
            if STATIC_DIR.resolve() in target.parents or target == STATIC_DIR.resolve():
                self._send_file(target)
                return
            self.send_error(HTTPStatus.FORBIDDEN)
            return

        if path.startswith("/plots/"):
            rel = Path(path[len("/plots/") :]).name
            target = RESULTS_DIR / "plots" / rel
            self._send_file(target)
            return

        if path == "/api/summary":
            summary_file = RESULTS_DIR / "benchmark_summary.json"
            if not summary_file.exists():
                self._send_json({"available": False, "message": "Aucun benchmark exécuté."})
                return
            data = json.loads(summary_file.read_text(encoding="utf-8"))
            data["available"] = True
            self._send_json(data)
            return

        if path == "/api/challenge/demo":
            if not CHALLENGE_DEMO_PATH.exists():
                create_demo_challenge_file(CHALLENGE_DEMO_PATH)
            items = load_challenge_items(CHALLENGE_DEMO_PATH)
            self._send_json({"challenges": items})
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": f"JSON invalide: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/encrypt":
            try:
                cipher_name = str(body.get("cipher", "caesar")).lower()
                text = str(body.get("text", ""))
                key = body.get("key")
                preserve_layout = bool(body.get("preserve_layout", True))

                if cipher_name == "caesar":
                    c = CaesarCipher()
                    used_key = c.validate_key(key) if key not in (None, "") else c.generate_key()
                    ct = c.encrypt(text, used_key, preserve_layout=preserve_layout)
                elif cipher_name == "substitution":
                    c = SubstitutionCipher()
                    if key in (None, ""):
                        used_key = c.generate_key()
                    elif isinstance(key, str) and len(normalize_alpha(key)) != 26:
                        used_key = c.key_from_passphrase(key)
                    else:
                        used_key = c.validate_key(key)
                    ct = c.encrypt(text, used_key, preserve_layout=preserve_layout)
                elif cipher_name == "vigenere":
                    c = VigenereCipher()
                    used_key = c.validate_key(key) if key not in (None, "") else c.generate_key(6)
                    ct = c.encrypt(text, used_key, preserve_layout=preserve_layout)
                else:
                    self._send_json({"error": f"Algorithme inconnu: {cipher_name}"}, status=400)
                    return

                self._send_json(
                    {
                        "cipher": cipher_name,
                        "key": used_key,
                        "ciphertext": ct,
                        "alpha_length": len(normalize_alpha(ct)),
                    }
                )
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/analyze":
            try:
                ciphertext = str(body.get("ciphertext", ""))
                lang = str(body.get("lang", "auto")).lower()
                compare_all = bool(body.get("compare_all", False))
                preserve_layout = bool(body.get("preserve_layout", True))

                if len(normalize_alpha(ciphertext)) < 4:
                    self._send_json(
                        {"error": "Veuillez saisir au moins 4 caractères alphabétiques."},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                analyzer = BlindCryptanalyzer()
                blind = analyzer.analyze_blind(
                    ciphertext, lang=lang, preserve_layout=preserve_layout, verify_ambiguous=True
                )
                stat = blind.statistical_prediction
                alpha_len = len(normalize_alpha(ciphertext))
                p_ioc = periodic_ioc(ciphertext, max_key_length=min(16, max(2, alpha_len // 2)))
                kasiski = kasiski_examination(ciphertext, max_key_length=16)
                obs_freq = monogram_distribution(ciphertext)

                target_ref = FR_MONOGRAM_PCT if blind.detected_language == "fr" else EN_MONOGRAM_PCT
                ref_freq = {k: round(v / 100.0, 5) for k, v in target_ref.items()}

                comparison: list[dict[str, Any]] = []
                if compare_all:
                    used_lang = blind.detected_language
                    for atk in (
                        CaesarBruteForceAttack(),
                        CaesarFrequencyAttack(),
                        SubstitutionFrequencyAttack(),
                        SubstitutionHeuristicAttack(restarts=4, iterations=2000, seed=42),
                        VigenereKasiskiAttack(),
                        VigenereIoCAttack(),
                        VigenereHybridAttack(),
                    ):
                        r = atk.run(ciphertext, lang=used_lang, preserve_layout=preserve_layout)
                        comparison.append(
                            {
                                "attack_name": r.attack_name,
                                "cipher_family": r.cipher_family,
                                "recovered_key": r.recovered_key,
                                "linguistic_score": r.linguistic_score,
                                "elapsed_ms": round(r.elapsed_ms, 3),
                                "preview": r.recovered_plaintext[:180],
                            }
                        )

                self._send_json(
                    {
                        "alpha_length": alpha_len,
                        "detected_language": blind.detected_language,
                        "final_cipher": blind.final_cipher,
                        "selected_attack": blind.selected_attack,
                        "total_elapsed_ms": blind.total_elapsed_ms,
                        "statistical": {
                            "predicted_cipher": stat.predicted_cipher,
                            "confidence": stat.confidence,
                            "global_ioc": round(index_of_coincidence(ciphertext), 5),
                            "shannon_entropy": shannon_entropy(ciphertext),
                            "plain_shannon_entropy": shannon_entropy(
                                blind.attack_result.recovered_plaintext
                            ),
                            "ciphertext_chi2": round(
                                chi_squared_statistic(ciphertext, blind.detected_language), 2
                            ),
                            "plaintext_chi2": round(
                                chi_squared_statistic(
                                    blind.attack_result.recovered_plaintext,
                                    blind.detected_language,
                                ),
                                2,
                            ),
                            "best_periodic_ioc": stat.best_periodic_ioc,
                            "best_period": stat.best_period,
                            "ioc_gain": stat.ioc_gain,
                            "kasiski_repeats": stat.kasiski_repeats,
                            "reasoning": stat.reasoning,
                        },
                        "attack_result": {
                            "recovered_key": blind.attack_result.recovered_key,
                            "recovered_plaintext": blind.attack_result.recovered_plaintext,
                            "linguistic_score": blind.attack_result.linguistic_score,
                            "elapsed_ms": round(blind.attack_result.elapsed_ms, 3),
                            "candidates": blind.attack_result.candidates[:5],
                            "diagnostics": blind.attack_result.diagnostics,
                        },
                        "charts": {
                            "alphabet": list(ALPHABET),
                            "observed_freq": [round(obs_freq[ch], 5) for ch in ALPHABET],
                            "reference_freq": [ref_freq[ch] for ch in ALPHABET],
                            "periodic_ioc": {str(k): round(v, 5) for k, v in p_ioc.items()},
                            "kasiski_candidates": [
                                {"length": c.key_length, "score": c.score}
                                for c in kasiski.candidates[:6]
                            ],
                        },
                        "alternative_results": blind.alternative_results,
                        "comparison": comparison,
                    }
                )
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if path == "/api/challenge/solve":
            try:
                raw_text = body.get("raw_text")
                split_mode = str(body.get("split_mode", "auto"))
                items = body.get("challenges")
                if isinstance(raw_text, str) and raw_text.strip():
                    items = parse_challenge_text(raw_text, split_mode=split_mode)
                elif not items:
                    if not CHALLENGE_DEMO_PATH.exists():
                        create_demo_challenge_file(CHALLENGE_DEMO_PATH)
                    items = load_challenge_items(CHALLENGE_DEMO_PATH)
                results = solve_challenge_batch(items)
                summary = {
                    "total": len(results),
                    "fiable": sum(1 for r in results if r.get("quality_status") == "FIABLE"),
                    "modere": sum(1 for r in results if r.get("quality_status") == "MODÉRÉ"),
                    "incertain": sum(1 for r in results if r.get("quality_status") == "INCERTAIN"),
                    "mean_score": round(
                        sum(float(r.get("linguistic_score", 0.0)) for r in results) / max(len(results), 1),
                        2,
                    ),
                    "total_elapsed_ms": round(
                        sum(float(r.get("elapsed_ms", 0.0)) for r in results), 2
                    ),
                }
                self._send_json({"results": results, "summary": summary})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/benchmark/run":
            try:
                summary = run_full_benchmark(output_dir=RESULTS_DIR, generate_plots=True)
                summary["available"] = True
                self._send_json(summary)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self.send_error(HTTPStatus.NOT_FOUND)


def start_web_server(host: str = "127.0.0.1", port: int = 8050, open_browser: bool = True) -> None:
    """Start the local Cryptanalysis Workbench web dashboard."""
    server = ThreadingHTTPServer((host, port), WorkbenchHandler)
    url = f"http://{host}:{port}"
    print(f"Banc d'essai Web démarré sur {url} (Ctrl+C pour arrêter)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur Web.")
    finally:
        server.server_close()

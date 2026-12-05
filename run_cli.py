"""Command-line entry point for the Classical Cryptanalysis Workbench."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from crypto_bench.challenge import (
    create_demo_challenge_file,
    load_challenge_items,
    solve_challenge_batch,
)
from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.classifier import BlindCryptanalyzer
from crypto_bench.experiments import run_full_benchmark
from crypto_bench.web import start_web_server

console = Console()


def cmd_benchmark(args: argparse.Namespace) -> None:
    console.print(
        Panel.fit(
            "[bold cyan]Banc d'essai expérimental — Exécution complète[/bold cyan]\n"
            "César, Substitution monoalphabétique & Vigenère (FR / EN)",
            border_style="cyan",
        )
    )
    lengths = tuple(int(x) for x in args.lengths.split(","))
    summary = run_full_benchmark(
        output_dir=args.output,
        lengths=lengths,
        generate_plots=not args.no_plots,
    )

    table = Table(title="Synthèse comparative par attaque", show_lines=True)
    table.add_column("Chiffrement", style="bold")
    table.add_column("Attaque")
    table.add_column("Réussite %", justify="right", style="green")
    table.add_column("Clé exacte %", justify="right")
    table.add_column("Précision car. %", justify="right", style="cyan")
    table.add_column("Score ling.", justify="right")
    table.add_column("Temps moy (ms)", justify="right", style="yellow")

    for row in summary["summary_by_attack"]:
        table.add_row(
            row["cipher_family"].upper(),
            row["attack_name"],
            f"{row['success_rate_pct']:.1f}%",
            f"{row['exact_key_rate_pct']:.1f}%",
            f"{row['mean_char_acc_pct']:.1f}%",
            f"{row['mean_linguistic_score']:.1f}",
            f"{row['mean_time_ms']:.2f}",
        )
    console.print(table)

    meta = summary["metadata"]
    console.print(
        f"\n[bold green]Benchmark terminé :[/bold green] {meta['total_attack_runs']} exécutions | "
        f"Classificateur stat : [cyan]{meta['statistical_classifier_accuracy_pct']}%[/cyan] | "
        f"Pipeline complet : [green]{meta['final_classifier_accuracy_pct']}%[/green]"
    )
    console.print(f"Résultats exportés dans [bold]{Path(args.output).resolve()}[/bold]")


def cmd_challenge(args: argparse.Namespace) -> None:
    input_path = Path(args.input)
    if not input_path.exists() and str(args.input) == "data/challenge_demo.json":
        create_demo_challenge_file(input_path)

    items = load_challenge_items(input_path)
    results = solve_challenge_batch(items, output_path=args.output)

    table = Table(title=f"Résultats Challenge ({len(results)} cryptogrammes)", show_lines=True)
    table.add_column("ID", style="bold cyan")
    table.add_column("Langue", justify="center")
    table.add_column("Algo détecté", style="magenta")
    table.add_column("IoC", justify="right")
    table.add_column("Clé retrouvée", style="yellow")
    table.add_column("Score", justify="right", style="green")
    table.add_column("Temps (ms)", justify="right")
    table.add_column("Extrait déchiffré")

    for r in results:
        table.add_row(
            r["id"],
            r["detected_language"].upper(),
            r["final_cipher"].upper(),
            f"{r['global_ioc']:.4f}",
            str(r["recovered_key"]),
            f"{r['linguistic_score']:.1f}",
            f"{r['elapsed_ms']:.1f}",
            r["recovered_plaintext"][:55] + "...",
        )
    console.print(table)
    if args.output:
        console.print(f"Rapport challenge sauvegardé : [bold]{args.output}[/bold]")


def cmd_analyze(args: argparse.Namespace) -> None:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    if not text:
        raise SystemExit("Veuillez fournir --text ou --file.")

    analyzer = BlindCryptanalyzer()
    res = analyzer.analyze_blind(text, lang=args.lang, preserve_layout=True)
    stat = res.statistical_prediction

    console.print(
        Panel(
            f"[bold]Famille détectée :[/bold] [cyan]{res.final_cipher.upper()}[/cyan] "
            f"(confiance stat: {stat.confidence:.0%})\n"
            f"[bold]Langue détectée :[/bold] {res.detected_language.upper()}\n"
            f"[bold]Attaque appliquée :[/bold] {res.selected_attack}\n"
            f"[bold]Clé retrouvée :[/bold] [yellow]{res.attack_result.recovered_key}[/yellow]\n"
            f"[bold]Score linguistique :[/bold] [green]{res.attack_result.linguistic_score}/100[/green] "
            f"| [bold]IoC :[/bold] {stat.global_ioc:.4f} | [bold]Temps :[/bold] {res.total_elapsed_ms:.2f} ms\n\n"
            f"[bold]Justification :[/bold]\n- " + "\n- ".join(stat.reasoning) + "\n\n"
            f"[bold]Texte déchiffré :[/bold]\n{res.attack_result.recovered_plaintext}",
            title="Analyse Cryptanalytique Aveugle",
            border_style="green",
        )
    )


def cmd_encrypt(args: argparse.Namespace) -> None:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    if not text:
        raise SystemExit("Veuillez fournir --text ou --file.")

    if args.cipher == "caesar":
        cipher = CaesarCipher()
        key = cipher.validate_key(args.key) if args.key else cipher.generate_key()
    elif args.cipher == "substitution":
        cipher = SubstitutionCipher()
        if not args.key:
            key = cipher.generate_key()
        elif len(args.key) < 26:
            key = cipher.key_from_passphrase(args.key)
        else:
            key = cipher.validate_key(args.key)
    else:
        cipher = VigenereCipher()
        key = cipher.validate_key(args.key) if args.key else cipher.generate_key(6)

    ct = cipher.encrypt(text, key, preserve_layout=not args.strip_layout)
    console.print(f"[bold]Algorithme :[/bold] {args.cipher} | [bold]Clé :[/bold] {key}")
    console.print(Panel(ct, title="Cryptogramme généré", border_style="cyan"))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Banc d'essai de cryptanalyse classique — César, Substitution & Vigenère"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bench = sub.add_parser("benchmark", help="Exécuter le banc d'essai expérimental complet")
    p_bench.add_argument("--output", default="data/results", help="Dossier de sortie")
    p_bench.add_argument("--lengths", default="50,100,200,500,1000,2000")
    p_bench.add_argument("--no-plots", action="store_true")
    p_bench.set_defaults(func=cmd_benchmark)

    p_chal = sub.add_parser("challenge", help="Résoudre un lot de cryptogrammes inconnus")
    p_chal.add_argument("--input", default="data/challenge_demo.json")
    p_chal.add_argument("--output", default="data/results/challenge_results.json")
    p_chal.set_defaults(func=cmd_challenge)

    p_an = sub.add_parser("analyze", help="Analyser un cryptogramme inconnu")
    p_an.add_argument("--text", default="")
    p_an.add_argument("--file", default="")
    p_an.add_argument("--lang", default="auto", choices=["auto", "fr", "en"])
    p_an.set_defaults(func=cmd_analyze)

    p_enc = sub.add_parser("encrypt", help="Chiffrer un message de test")
    p_enc.add_argument("--cipher", required=True, choices=["caesar", "substitution", "vigenere"])
    p_enc.add_argument("--key", default="")
    p_enc.add_argument("--text", default="")
    p_enc.add_argument("--file", default="")
    p_enc.add_argument("--strip-layout", action="store_true")
    p_enc.set_defaults(func=cmd_encrypt)

    p_web = sub.add_parser("web", help="Lancer l'interface Web interactive")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=8050)
    p_web.add_argument("--no-browser", action="store_true")
    p_web.set_defaults(
        func=lambda a: start_web_server(host=a.host, port=a.port, open_browser=not a.no_browser)
    )

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

# Classical Cryptanalysis Workbench

Banc d'essai expérimental de cryptanalyse classique pour l'implémentation, la comparaison quantitative et la sélection adaptative d'attaques sur trois familles de chiffrements : **César**, **Substitution monoalphabétique** et **Vigenère** (support **Français** et **Anglais**).

---

## 1. Fonctionnalités principales

- **Chiffrements classiques (`crypto_bench/ciphers/`)** :
  - **César** (`A–Z` et détection automatique de la variante imprimable **ASCII-95**), **Substitution monoalphabétique** (permutation aléatoire ou dérivée d'un mot-clé) et **Vigenère** (`A–Z` standard et variante **flux complet** indexée sur espaces/ponctuation).
  - Normalisation des accents/ligatures et préservation complète de la casse, des espaces et de la ponctuation (`, : ; ' ? ! -`, guillemets).
- **Modèles linguistiques et indicateurs (`crypto_bench/stats/`)** :
  - Profils FR et EN (monogrammes, tables logarithmiques lissées de bigrammes, trigrammes et quadrigrammes, lexique courant et validité des élisions `l'`, `d'`, `qu'`, etc.).
  - Corpus de calibration strictement disjoint du corpus d'évaluation afin d'éviter toute fuite de données.
  - Indicateurs calculés : Indice de Coïncidence global (`IoC`), `IoC` périodique par colonnes, examen de Kasiski, statistique du $\chi^2$, similarité cosinus, entropie de Shannon $H(X)$ et score linguistique normalisé sur `[0, 100]`.
- **Sept techniques d'attaque comparables (`crypto_bench/attacks/`)** :
  - *César* : Force brute classée linguistiquement (`caesar_brute_force`, avec support ASCII-95) vs analyse fréquentielle directe (`caesar_frequency`).
  - *Substitution* : alignement fréquentiel simple (`substitution_frequency`) vs recuit simulé multi-départs avec polissage 2-opt, lexical et des élisions (`substitution_heuristic`).
  - *Vigenère* : Kasiski seul (`vigenere_kasiski`), IoC périodique seul (`vigenere_ioc`) et méthode hybride Kasiski + IoC + colonnes $\chi^2$ avec recherche combinatoire sur clés courtes, régularisation anti-surapprentissage et raffinement par quadrigrammes (`vigenere_hybrid`).
- **Classificateur aveugle adaptatif (`crypto_bench/classifier/`)** :
  - Identifie automatiquement la langue (FR/EN) et la famille d'un cryptogramme inconnu, puis vérifie les hypothèses concurrentes.
  - Garde-fous pour messages courts : avertissement sous `50` lettres, blocage du sur-apprentissage monoalphabétique sous `35` lettres et exposition des hypothèses alternatives.
- **Évaluation expérimentale et graphiques (`crypto_bench/experiments/` & `notebooks/`)** :
  - Protocole reproductible (`seed = 2026`) sur des textes de longueur $N \in \{50, 100, 200, 500, 1000, 2000\}$ et clés Vigenère $L \in \{3, 5, 8, 12\}$.
  - Exports automatisés (`benchmark_records.csv`, `classifier_records.csv`, `failures_analysis.csv`, `classifier_errors.csv`, `benchmark_summary.json` avec vérification `acceptance_check`), 6 figures PNG (220 DPI) et notebook Jupyter reproductible (`notebooks/analyse_experimentale.ipynb`).
- **Mode Challenge et double interface (`crypto_bench/challenge/` & `crypto_bench/web/`)** :
  - Parseur multi-formats (JSON flexible, blocs multi-lignes séparés par `---` ou ligne vide, préfixes `CHAL-01:`, texte unique), comptage de ponctuation, badges de fiabilité (`FIABLE`, `MODÉRÉ`, `INCERTAIN`), hypothèses alternatives et exports JSON/CSV.
  - Double interface : ligne de commande (`run_cli.py`) et plateforme Web locale 100 % hors-ligne (`run_web.py`).

---

## 2. Installation et démarrage rapide

### Prérequis
- Python 3.10+ (testé sous Python 3.13)
- Dépendances listées dans `requirements.txt` (`numpy`, `pandas`, `matplotlib`, `rich`)

### Installation
```bash
git clone https://github.com/taoufikhamza/Classical-cryptanalysis-workbench.git
cd Classical-cryptanalysis-workbench
pip install -r requirements.txt
```

### Lancer l'interface Web
- **Sous Windows (1 clic) :** double-cliquez sur `Lancer_Plateforme.bat`.
- **En ligne de commande :**
```bash
py run_web.py
```
L'interface s'ouvre sur `http://127.0.0.1:8050` avec :
1. **Écran d'accueil** et accès direct aux 5 modules.
2. **Analyseur Aveugle** : diagnostic complet, graphiques interactifs Canvas 2D (fréquences et IoC périodique), décomposition par colonnes Vigenère, trajectoire du recuit simulé, hypothèses alternatives et comparatif des 7 attaques.
3. **Atelier Chiffrement** : génération de cas de test avec compteur de lettres en temps réel (seuil d'unicité), sécurité anti-résultat périmé et transfert direct vers l'Analyseur Aveugle.
4. **Benchmark & Limites** : consultation des métriques, matrice de confusion, seuils critiques, cas d'échec et zoom plein écran sur les 6 figures PNG.
5. **Challenge Final** : résolution en lot multi-formats de cryptogrammes inconnus (avec ponctuation et flux continu) et export JSON / CSV.
6. **Méthodologie** : schémas d'architecture SVG, formules de référence et protocole expérimental.

---

## 3. Utilisation en ligne de commande (CLI)

```bash
# Exécuter la suite de tests unitaires (14 tests)
py -m unittest discover -s tests -v

# Analyser un cryptogramme inconnu en mode aveugle
py run_cli.py analyze --text "Votre cryptogramme..." --lang auto

# Chiffrer un message de test
py run_cli.py encrypt --cipher vigenere --key CLES --text "Votre message clair..."

# Résoudre un lot de cryptogrammes inconnus (Challenge)
py run_cli.py challenge --input data/challenge_demo.json --output data/results/challenge_results.json

# Relancer le banc d'essai complet (CSV, JSON et 6 graphiques PNG)
py run_cli.py benchmark

# Démarrer le serveur Web sur un port personnalisé
py run_cli.py web --port 8060
```

---

## 4. Résultats expérimentaux observés

Campagne complète exécutée sur **162 cryptogrammes** (**432 exécutions d'attaques**, FR & EN, $N \in \{50..2000\}$, réussite définie par $\ge 95\,\%$ de précision des caractères) :

| Chiffrement | Attaque | Taux de réussite | Clé exacte | Précision caractères | Score linguistique | Temps moyen |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **César** | `caesar_brute_force` | 100,0 % | 100,0 % | 100,0 % | 83,78 / 100 | 46,48 ms |
| **César** | `caesar_frequency` | 85,19 % | 85,19 % | 85,19 % | 73,63 / 100 | 1,79 ms |
| **Substitution** | `substitution_frequency` | 0,0 % | 0,0 % | 30,51 % | 56,33 / 100 | 1,68 ms |
| **Substitution** | `substitution_heuristic` | 70,37 % | 11,11 % | 82,39 % | 80,97 / 100 | 1 169,22 ms |
| **Vigenère** | `vigenere_hybrid` | 86,11 % | 86,11 % | 92,44 % | 82,51 / 100 | 347,39 ms |
| **Vigenère** | `vigenere_ioc` | 81,48 % | 81,48 % | 91,79 % | 80,44 / 100 | 55,76 ms |
| **Vigenère** | `vigenere_kasiski` | 60,19 % | 60,19 % | 70,42 % | 63,35 / 100 | 42,04 ms |

- **Classificateur aveugle (108 cas équilibrés) :** **98,15 %** en classification statistique pure (IoC + Kasiski) et **100,0 %** après vérification linguistique (**100,0 %** dès $N \ge 100$).
- **Seuils et limites observées :** en dessous de 50 caractères, la variance statistique dégrade l'estimation sur Substitution et Vigenère à clé longue ($L \ge 12$), tandis que l'approche hybride Vigenère atteint **100,0 %** dès $N \ge 200$ et la Substitution heuristique atteint **100,0 %** dès $N \ge 500$.
- **Challenge de démonstration (7 cryptogrammes variés FR/EN avec ponctuation et flux continu) :** **7/7** résolus correctement (`80,5` à `91,2 / 100`).

![Impact de la taille du texte](data/results/plots/01_impact_taille_reussite.png)

![Classificateur aveugle](data/results/plots/05_classificateur_aveugle.png)

---

## 5. Structure du dépôt

```text
Classical-cryptanalysis-workbench/
├── Lancer_Plateforme.bat          # Lanceur Windows 1-clic
├── requirements.txt               # Dépendances Python
├── run_cli.py                     # Point d'entrée CLI
├── run_web.py                     # Point d'entrée serveur Web
├── crypto_bench/
│   ├── ciphers/                   # César, Substitution, Vigenère
│   ├── stats/                     # Modèles FR/EN (1-4 grammes) et indicateurs
│   ├── attacks/                   # 7 techniques de cryptanalyse (+ ASCII-95 & flux complet)
│   ├── classifier/                # Classificateur aveugle adaptatif
│   ├── metrics/                   # Métriques d'évaluation communes
│   ├── corpus/                    # Corpus d'évaluation et générateur
│   ├── experiments/               # Runner de benchmark et graphiques matplotlib
│   ├── challenge/                 # Solveur batch multi-formats pour lots inconnus
│   ├── utils/                     # Normalisation, ponctuation et utilitaires texte
│   └── web/                       # Serveur HTTP et interface statique hors-ligne
├── data/
│   ├── challenge_demo.json        # Lot de 7 cryptogrammes inconnus de démonstration
│   └── results/                   # Exports CSV/JSON (dont échecs) et 6 graphiques PNG
├── notebooks/
│   └── analyse_experimentale.ipynb # Notebook d'analyse reproductible
└── tests/                         # Suite de 14 tests unitaires (unittest)
```

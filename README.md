# Classical Cryptanalysis Workbench

Banc d'essai expérimental de cryptanalyse classique pour l'implémentation, la comparaison quantitative et la sélection adaptative d'attaques sur trois familles de chiffrements : **César**, **Substitution monoalphabétique** et **Vigenère** (support **Français** et **Anglais**).

---

## 1. Fonctionnalités principales

- **Chiffrements classiques (`crypto_bench/ciphers/`)** : César, Substitution monoalphabétique (clé aléatoire ou dérivée d'un mot-clé) et Vigenère, avec normalisation des accents et préservation optionnelle de la casse et de la ponctuation.
- **Modèles linguistiques et indicateurs (`crypto_bench/stats/`)** :
  - Profils FR et EN (monogrammes, tables logarithmiques lissées de bigrammes, trigrammes et quadrigrammes, lexique courant).
  - Corpus de calibration strictement disjoint du corpus d'évaluation afin d'éviter toute fuite de données.
  - Indicateurs calculés : Indice de Coïncidence global (`IoC`), `IoC` périodique par colonnes, examen de Kasiski, statistique du $\chi^2$, similarité cosinus, entropie de Shannon $H(X)$ et score linguistique normalisé sur `[0, 100]`.
- **Sept techniques d'attaque comparables (`crypto_bench/attacks/`)** :
  - *César* : Brute Force avec classement linguistique (`caesar_brute_force`) vs analyse fréquentielle directe (`caesar_frequency`).
  - *Substitution* : alignement fréquentiel simple (`substitution_frequency`) vs recuit simulé multi-départs avec polissage 2-opt et lexical guidé par quadrigrammes (`substitution_heuristic`).
  - *Vigenère* : Kasiski seul (`vigenere_kasiski`), IoC périodique seul (`vigenere_ioc`) et méthode hybride Kasiski + IoC + colonnes $\chi^2$ + raffinement joint par quadrigrammes (`vigenere_hybrid`).
- **Classificateur aveugle adaptatif (`crypto_bench/classifier/`)** : identifie automatiquement la langue et la famille d'un cryptogramme inconnu à partir de ses propriétés statistiques, puis sélectionne l'attaque adaptée.
- **Évaluation expérimentale et graphiques (`crypto_bench/experiments/`)** : protocole reproductible (`seed = 2026`) sur des textes de longueur $N \in \{50, 100, 200, 500, 1000, 2000\}$ et clés Vigenère $L \in \{3, 5, 8, 12\}$, avec export CSV, JSON et 6 figures PNG (220 DPI).
- **Mode Challenge et double interface** : solveur en lot (`.json`, `.txt`, dossier ou saisie directe), interface en ligne de commande (`run_cli.py`) et plateforme Web locale 100 % hors-ligne (`run_web.py`).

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
2. **Analyseur Aveugle** : diagnostic complet, graphiques interactifs (fréquences et IoC périodique), décomposition par colonnes Vigenère, trajectoire du recuit simulé et comparatif des 7 attaques.
3. **Atelier Chiffrement** : génération de cas de test avec indicateur de longueur en temps réel et envoi direct vers l'Analyseur Aveugle.
4. **Benchmark & Limites** : consultation des métriques, matrice de confusion, seuils critiques et cas d'échec.
5. **Challenge Final** : résolution en lot de cryptogrammes inconnus et export JSON / CSV.
6. **Méthodologie** : schémas d'architecture, formules de référence et protocole expérimental.

---

## 3. Utilisation en ligne de commande (CLI)

```bash
# Exécuter la suite de tests unitaires (12 tests)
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

Campagne complète exécutée sur **162 cryptogrammes** (**432 exécutions d'attaques**, FR & EN, $N \in \{50..2000\}$) :

| Chiffrement | Attaque | Taux de réussite | Clé exacte | Précision caractères | Score linguistique |
| --- | --- | ---: | ---: | ---: | ---: |
| **César** | `caesar_brute_force` | 100,0 % | 100,0 % | 100,0 % | 83,6 / 100 |
| **César** | `caesar_frequency` | 85,2 % | 85,2 % | 85,2 % | 73,4 / 100 |
| **Substitution** | `substitution_frequency` | 0,0 % | 0,0 % | 30,5 % | 56,3 / 100 |
| **Substitution** | `substitution_heuristic` | 74,1 % | 11,1 % | 86,3 % | 82,4 / 100 |
| **Vigenère** | `vigenere_hybrid` | 84,3 % | 83,3 % | 91,1 % | 81,6 / 100 |
| **Vigenère** | `vigenere_ioc` | 83,3 % | 81,5 % | 91,8 % | 80,2 / 100 |
| **Vigenère** | `vigenere_kasiski` | 60,2 % | 60,2 % | 70,4 % | 63,2 / 100 |

- **Classificateur aveugle (108 cas équilibrés) :** **98,15 %** en classification statistique pure (IoC + Kasiski) et **99,07 %** avec vérification linguistique (**100 %** dès $N \ge 100$).
- **Seuils et limites observées :** en dessous de 50 caractères (et particulièrement sous la distance d'unicité), la variance statistique dégrade l'estimation sur Substitution et Vigenère à clé longue ($L \ge 12$), tandis que l'approche hybride atteint **100 %** sur Vigenère dès $N \ge 200$.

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
│   ├── attacks/                   # 7 techniques de cryptanalyse
│   ├── classifier/                # Classificateur aveugle adaptatif
│   ├── metrics/                   # Métriques d'évaluation communes
│   ├── corpus/                    # Corpus d'évaluation et générateur
│   ├── experiments/               # Runner de benchmark et graphiques matplotlib
│   ├── challenge/                 # Solveur batch pour lots inconnus
│   ├── utils/                     # Normalisation et utilitaires texte
│   └── web/                       # Serveur HTTP et interface statique hors-ligne
├── data/
│   ├── challenge_demo.json        # Lot de 6 cryptogrammes inconnus de démonstration
│   └── results/                   # Exports CSV, JSON et 6 graphiques PNG
└── tests/                         # Suite de 12 tests unitaires (unittest)
```

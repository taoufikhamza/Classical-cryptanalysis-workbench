"""Statistical language models (French & English) for classical cryptanalysis.

Provides standard monogram frequencies, theoretical Indices of Coincidence,
common-word lexicons, and dense fast-lookup bigram/trigram/quadrigram
log-probability tables built from a dedicated calibration corpus (strictly
disjoint from the evaluation benchmark corpus).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from functools import lru_cache

from crypto_bench.utils.text import ALPHABET, ALPHABET_SIZE, normalize_alpha

# Standard published relative letter frequencies (percentages summing to ~100)
FR_MONOGRAM_PCT: dict[str, float] = {
    "A": 7.636, "B": 0.901, "C": 3.260, "D": 3.669, "E": 14.715,
    "F": 1.066, "G": 0.866, "H": 0.737, "I": 7.529, "J": 0.613,
    "K": 0.049, "L": 5.456, "M": 2.968, "N": 7.095, "O": 5.796,
    "P": 2.521, "Q": 1.362, "R": 6.693, "S": 7.948, "T": 7.244,
    "U": 6.311, "V": 1.838, "W": 0.074, "X": 0.427, "Y": 0.128,
    "Z": 0.326,
}

EN_MONOGRAM_PCT: dict[str, float] = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
    "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153,
    "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
    "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
    "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
    "Z": 0.074,
}

THEORETICAL_IOC: dict[str, float] = {
    "fr": 0.0778,
    "en": 0.0667,
    "random": 1.0 / ALPHABET_SIZE,
}

# Frequent function & structural words (uppercase, accent-stripped) for readability scoring
FR_COMMON_WORDS: frozenset[str] = frozenset({
    "LE", "LA", "LES", "DE", "DES", "DU", "UN", "UNE", "ET", "EN", "EST",
    "QUE", "QUI", "DANS", "POUR", "PAS", "SUR", "PAR", "PLUS", "AVEC", "SONT",
    "IL", "ELLE", "ILS", "ELLES", "NOUS", "VOUS", "JE", "TU", "ON", "CE", "CETTE",
    "CES", "SE", "SA", "SON", "SES", "AU", "AUX", "NE", "OU", "MAIS", "COMME",
    "TOUT", "TOUS", "TOUTE", "BIEN", "TRES", "FAIT", "FAIRE", "ETRE", "AVOIR",
    "PEUT", "SON", "MEME", "AINSI", "DONC", "ENTRE", "SOUS", "SANS", "VERS",
    "APRES", "AVANT", "LORS", "CELA", "PEU", "SI", "A", "Y", "L", "D", "N", "S", "C", "QU",
    "SYSTEME", "SECURITE", "CHIFFREMENT", "CLE", "MESSAGE", "TEXTE", "ANALYSE",
    "DONNEES", "TEMPS", "GRANDE", "GRAND", "PETIT", "PETITE", "MONDE", "HISTOIRE",
    "SCIENCE", "METHODE", "PRINCIPE", "VALEUR", "NOMBRE", "FORME", "ORDRE",
    "BONJOUR", "BONSOIR", "SALUT", "MERCI", "EXEMPLE", "PROJET", "COURS", "SECRET",
    "SECRETE", "CHIFFRE", "CODE", "TEST", "DEMONSTRATION", "ALGORITHME", "PLATEFORME",
    "BIJECTION", "EXACTEMENT", "EXPLOITABLE", "EXPERIENCE", "LONGUEUR",
    "SUIS", "ES", "SOMMES", "ETES", "AI", "AS", "ONT", "MON", "MA", "MES",
    "TON", "TA", "TES", "NOS", "VOS", "LEUR", "LEURS", "OUI", "NON", "ICI",
    "CAR", "NI", "OR", "QUAND", "COMMENT", "POURQUOI", "VOICI", "VOILA", "CECI",
})

EN_COMMON_WORDS: frozenset[str] = frozenset({
    "THE", "BE", "TO", "OF", "AND", "A", "IN", "THAT", "HAVE", "I", "IT", "FOR",
    "NOT", "ON", "WITH", "HE", "AS", "YOU", "DO", "AT", "THIS", "BUT", "HIS",
    "BY", "FROM", "THEY", "WE", "SAY", "HER", "SHE", "OR", "AN", "WILL", "MY",
    "ONE", "ALL", "WOULD", "THERE", "THEIR", "WHAT", "SO", "UP", "OUT", "IF",
    "ABOUT", "WHO", "GET", "WHICH", "GO", "ME", "WHEN", "MAKE", "CAN", "LIKE",
    "TIME", "NO", "JUST", "HIM", "KNOW", "TAKE", "INTO", "YOUR", "GOOD", "SOME",
    "COULD", "THEM", "SEE", "OTHER", "THAN", "THEN", "NOW", "LOOK", "ONLY",
    "COME", "ITS", "OVER", "THINK", "ALSO", "BACK", "AFTER", "USE", "TWO",
    "HOW", "OUR", "WORK", "FIRST", "WELL", "WAY", "EVEN", "NEW", "WANT",
    "BECAUSE", "ANY", "THESE", "GIVE", "MOST", "ARE", "WAS", "WERE", "IS", "HAS",
    "AM", "YES", "HERE", "WHERE", "WHY", "HELLO", "THANKS", "PLEASE",
    "SECURITY", "CIPHER", "KEY", "MESSAGE", "TEXT", "ANALYSIS", "DATA", "SYSTEM",
    "HELLO", "WORLD", "SECRET", "PROJECT", "EXAMPLE", "TEST", "ALGORITHM", "DEMO",
})

# High-frequency French & English bigrams (weighted priors combined with calibration prose)
_FR_TOP_BIGRAMS: dict[str, float] = {
    "ES": 3.3, "DE": 2.9, "LE": 2.7, "EN": 2.6, "RE": 2.4, "NT": 2.3,
    "ON": 2.2, "ER": 2.0, "TE": 1.9, "EL": 1.8, "AN": 1.8, "SE": 1.7,
    "ET": 1.7, "LA": 1.6, "AI": 1.6, "IT": 1.5, "ME": 1.5, "OU": 1.5,
    "EM": 1.4, "IE": 1.4, "UR": 1.4, "IS": 1.3, "QU": 1.3, "NE": 1.3,
    "UE": 1.2, "CE": 1.2, "TI": 1.2, "AR": 1.1, "RA": 1.1, "ST": 1.1,
}

_EN_TOP_BIGRAMS: dict[str, float] = {
    "TH": 3.5, "HE": 3.1, "IN": 2.4, "ER": 2.1, "AN": 2.0, "RE": 1.9,
    "ON": 1.8, "AT": 1.5, "EN": 1.5, "ND": 1.4, "TI": 1.4, "ES": 1.4,
    "OR": 1.3, "TE": 1.3, "OF": 1.2, "ED": 1.2, "IS": 1.2, "IT": 1.1,
    "AL": 1.1, "AR": 1.1, "ST": 1.1, "TO": 1.1, "NT": 1.0, "NG": 1.0,
    "SE": 1.0, "HA": 1.0, "AS": 1.0, "OU": 0.9, "IO": 0.9, "LE": 0.9,
}

# Calibration prose strictly separate from the evaluation test corpus (corpus/dataset.py)
_FR_CALIBRATION_PROSE = """
L histoire des sciences montre que chaque grande decouverte nait souvent d une question simple
posee avec rigueur. Depuis l Antiquite, les savants observent le mouvement des astres, mesurent
la terre et cherchent a comprendre les lois invisibles qui gouvernent la matiere et la lumiere.
Au fil des siecles, l invention de l imprimerie, puis le developpement des mathematiques modernes,
ont permis de diffuser le savoir a travers les continents et de transformer durablement nos societes.
Dans une bibliotheque universitaire, les etudiants consultent des ouvrages anciens et des revues
contemporaines pour preparer leurs travaux de recherche. Chaque chapitre apporte un eclairage nouveau
sur les phenomenes physiques, chimiques ou biologiques. L esprit critique exige de verifier chaque
hypothese par l experience, de comparer les mesures obtenues dans des conditions variees et de
conserver une trace precise de chaque observation. Sans cette discipline intellectuelle, aucune
theorie ne peut resister longtemps a l epreuve des faits.
La langue francaise possede une structure grammaticale riche et des enchainements sonores tres
reguliers. Les voyelles reviennent frequemment entre les consonnes, les articles definis et les
prepositions structurent la phrase, tandis que les terminaisons verbales creent des motifs qui se
repetent naturellement d un paragraphe a l autre. C est precisement cette redondance naturelle du
langage ecrit qui permet a un lecteur experimente de deviner un mot partiellement efface sur un
manuscrit ancien ou a un chercheur de reconstituer un texte fragmentaire.
Aujourd hui, les reseaux numeriques transportent chaque seconde des milliards d informations entre
des serveurs repartis sur toute la planete. Les ingenieurs concoivent des protocoles robustes pour
garantir la confidentialite, l integrite et la disponibilite des echanges. Avant l ere de
l informatique, la protection des correspondances diplomatiques et militaires reposait deja sur des
methodes ingenieuses. On remplacait certaines lettres selon des regles convenues a l avance entre
l expediteur et le destinataire, ou bien on modifiait l ordre des caracteres dans un tableau.
Cependant, toute methode qui laisse subsister les proportions habituelles des lettres ou qui
reintroduit une periodicite dans la transformation finit par trahir sa structure face a un examen
attentif. Plus un echantillon contient de caracteres, plus les frequences observees convergent vers
les valeurs caracteristiques de la langue employee. A l inverse, sur un message tres bref, le hasard
peut produire des fluctuations importantes et rendre l interpretation beaucoup plus delicate.
Les chercheurs qui etudient les textes anciens comparent volontiers la distribution des bigrammes et
des trigrammes afin d identifier la provenance d un document. En observant les couples de lettres
les plus courants comme les terminaisons en tion, ment ou ement, ainsi que les petits mots de
liaison, on obtient rapidement une signature fiable du style et de la langue d origine.
De la meme maniere, l etude des probabilites conditionnelles entre caracteres successifs constitue un
outil puissant pour mesurer a quel point une suite de symboles ressemble a une phrase naturelle.
Quand toutes les lettres apparaissent presque avec la meme frequence, l entropie apparente augmente
et les regularites s effacent. Mais des qu une petite partie du texte retrouve son ordre normal, les
suites plausibles de deux, trois ou quatre lettres ressortent immediatement avec une netteté
remarquable. Cette propriete fondamentale explique pourquoi les modeles statistiques fondes sur les
sequences de caracteres jouent un role central en linguistique computationnelle, en compression de
donnees et en reconnaissance automatique de textes.
Chaque experience numerique doit etre documentee avec soin. Il convient de noter la taille de
l echantillon, les parametres utilises, le temps d execution et le taux de reussite obtenu sur
plusieurs essais independants. En tracant l evolution des resultats en fonction de la longueur des
textes, on met en evidence les seuils critiques a partir desquels une methode devient fiable ou au
contraire perd en precision. Une demarche scientifique rigoureuse ne cache jamais ses limites : elle
les mesure, les explique et propose des pistes d amelioration concretes.
Dans les laboratoires de recherche, la collaboration entre mathematiques, informatique et sciences
humaines ouvre chaque annee de nouvelles perspectives. Les etudiants apprennent a concevoir des
algorithmes efficaces, a analyser leur complexite et a valider leurs prototypes sur des jeux de
donnees varies. La qualite d un outil logiciel se juge autant par la clarte de son architecture que
par la reproductibilite de ses resultats experimentaux. Par exemple, une bijection mathematique
exacte ou une fonction cryptographique exploitable repose sur une analyse rigoureuse et une
experience solide dans plusieurs zones techniques.
"""

_EN_CALIBRATION_PROSE = """
Throughout human history, the desire to understand the natural world has driven remarkable progress
in mathematics, physics, and engineering. Early scholars watched the stars move across the night sky,
recorded seasonal changes, and designed simple instruments to measure angles and distances with
increasing accuracy. Over generations, careful observation gradually evolved into the scientific
method, where hypotheses are tested through controlled experiments and independent verification.
In modern research libraries, students read classic treatises alongside contemporary journals to build
a solid foundation in their chosen discipline. Every well written paper states its problem clearly,
defines its assumptions, describes the experimental setup, and reports both successful outcomes and
unexpected failures. Without transparent measurements and reproducible procedures, scientific claims
cannot stand up to rigorous scrutiny by the broader community.
The English language exhibits strong statistical regularities in both letter usage and word
formation. Common letters such as E, T, A, O, I, and N appear far more often than rare letters like
Q, X, or Z. Moreover, specific combinations of consecutive letters recur constantly across everyday
sentences. Short structural words such as the, and, that, with, from, and which anchor nearly every
paragraph, while common suffixes and prefixes produce predictable patterns of two, three, and four
letters. Because natural language carries substantial redundancy, readers can often reconstruct missing
characters in a damaged manuscript purely from context and familiarity with spelling conventions.
Modern communication networks exchange vast quantities of digital messages every second across
continents. Software engineers design protocols to protect privacy, verify authenticity, and preserve
data integrity even over untrusted channels. Long before electronic computers existed, diplomats and
generals relied on pen and paper techniques to conceal sensitive dispatches. Some schemes shifted
every letter by a fixed offset, while others replaced the alphabet with a scrambled permutation or
used a repeating keyword to vary the transformation from one position to the next.
Yet any scheme that preserves single letter proportions or introduces a repeating cycle leaves subtle
statistical fingerprints behind. As the length of an observed sample grows, its empirical character
distribution steadily converges toward the underlying profile of the source language. On very short
snippets, however, random sampling noise can obscure those proportions and make statistical
identification considerably harder.
Computational linguists often measure conditional probabilities across consecutive characters to
quantify how closely a candidate string resembles genuine prose. When symbols are chosen uniformly
at random, letter frequencies flatten out and recognizable combinations vanish. By contrast, whenever
a plausible sequence emerges, familiar bigrams, trigrams, and four letter fragments immediately stand
out with high likelihood. This fundamental principle underpins spell checkers, text compression
algorithms, optical character recognition, and statistical language identification.
Good experimental methodology always examines performance across multiple sample sizes and diverse
parameter settings. Measuring execution time, exact recovery rate, and output readability allows
researchers to compare competing heuristics fairly and pinpoint where each algorithm excels or fails.
Clear visualizations, well structured code, and comprehensive automated tests ensure that every claim
can be checked and reproduced by anyone running the benchmark on fresh unseen inputs.
"""


@dataclass(frozen=True)
class LanguageProfile:
    """Precomputed statistical profile for a natural language."""

    code: str
    name: str
    monogram_probs: tuple[float, ...]  # length 26, normalized probabilities summing to 1.0
    theoretical_ioc: float
    common_words: frozenset[str]
    bigram_logp: tuple[float, ...]     # 26^2 = 676
    trigram_logp: tuple[float, ...]    # 26^3 = 17,576
    quadgram_logp: tuple[float, ...]   # 26^4 = 456,976
    quadgram_floor: float
    quadgram_ceiling: float


def _build_ngram_tables(
    calibration_text: str,
    monogram_pct: dict[str, float],
    top_bigrams: dict[str, float],
) -> tuple[tuple[float, ...], tuple[float, ...], tuple[float, ...], float, float]:
    """Build smoothed log-probability lookup tables for 2-grams, 3-grams, and 4-grams."""
    alpha = normalize_alpha(calibration_text)
    indices = [ord(ch) - 65 for ch in alpha]
    n = len(indices)

    total_mono = sum(monogram_pct.values())
    mono_probs = [monogram_pct[ch] / total_mono for ch in ALPHABET]
    mono_log = [math.log(max(p, 1e-6)) for p in mono_probs]

    # Bigram counts + published prior boost
    bi_counts = [0.5] * (26 * 26)
    for i in range(n - 1):
        bi_counts[indices[i] * 26 + indices[i + 1]] += 1.0
    for bg, weight in top_bigrams.items():
        a, b = ord(bg[0]) - 65, ord(bg[1]) - 65
        bi_counts[a * 26 + b] += weight * 35.0
    bi_total = sum(bi_counts)
    bi_logp = tuple(math.log(c / bi_total) for c in bi_counts)

    # Trigram counts with backoff smoothing
    tri_counts = [0] * (26 ** 3)
    for i in range(n - 2):
        idx = (indices[i] * 676) + (indices[i + 1] * 26) + indices[i + 2]
        tri_counts[idx] += 1
    tri_total = max(n - 2, 1)
    tri_logp_list = [0.0] * (26 ** 3)
    for a in range(26):
        a_off = a * 676
        for b in range(26):
            ab_off = a_off + b * 26
            bi_lp = bi_logp[a * 26 + b]
            for c in range(26):
                cnt = tri_counts[ab_off + c]
                if cnt > 0:
                    # Interpolate empirical trigram probability with bigram+monogram backoff
                    emp = math.log((cnt + 0.25) / (tri_total + 1500.0))
                    backoff = 0.7 * bi_lp + 0.3 * mono_log[c] - 1.2
                    tri_logp_list[ab_off + c] = max(emp, backoff)
                else:
                    # Smooth fallback using both adjacent bigrams
                    tri_logp_list[ab_off + c] = (
                        0.45 * bi_lp + 0.45 * bi_logp[b * 26 + c] + 0.10 * mono_log[c] - 2.6
                    )

    # Quadrigram table (456,976 entries) using empirical + interpolated trigram/bigram backoff
    quad_counts = [0] * (26 ** 4)
    for i in range(n - 3):
        idx = (indices[i] * 17576) + (indices[i + 1] * 676) + (indices[i + 2] * 26) + indices[i + 3]
        quad_counts[idx] += 1
    quad_total = max(n - 3, 1)
    quad_logp_list = [0.0] * (26 ** 4)

    for a in range(26):
        a_quad = a * 17576
        a_tri = a * 676
        for b in range(26):
            ab_quad = a_quad + b * 676
            ab_tri = a_tri + b * 26
            ab_bi = bi_logp[a * 26 + b]
            for c in range(26):
                abc_quad = ab_quad + c * 26
                abc_tri = tri_logp_list[ab_tri + c]
                bc_tri_base = b * 676 + c * 26
                for d in range(26):
                    cnt = quad_counts[abc_quad + d]
                    if cnt > 0:
                        emp = math.log((cnt + 0.15) / (quad_total + 4000.0))
                        # Blend empirical with trigram smoothness so unseen forms stay proportional
                        backoff = 0.55 * abc_tri + 0.45 * tri_logp_list[bc_tri_base + d] - 0.8
                        quad_logp_list[abc_quad + d] = max(emp, backoff)
                    else:
                        # Penalty relative to component trigrams & bigram continuity
                        bcd_tri = tri_logp_list[bc_tri_base + d]
                        cd_bi = bi_logp[c * 26 + d]
                        quad_logp_list[abc_quad + d] = (
                            0.42 * abc_tri + 0.42 * bcd_tri + 0.16 * (ab_bi + cd_bi) * 0.5 - 2.4
                        )

    # Estimate empirical per-quadrigram average on genuine calibration prose vs random noise
    cal_score = 0.0
    for i in range(n - 3):
        idx = (indices[i] * 17576) + (indices[i + 1] * 676) + (indices[i + 2] * 26) + indices[i + 3]
        cal_score += quad_logp_list[idx]
    ceiling = cal_score / max(n - 3, 1)
    floor = sum(quad_logp_list[::37]) / max(len(quad_logp_list[::37]), 1)

    return tuple(bi_logp), tuple(tri_logp_list), tuple(quad_logp_list), floor, ceiling


@lru_cache(maxsize=2)
def get_language_profile(lang: str = "fr") -> LanguageProfile:
    """Return the cached LanguageProfile for 'fr' or 'en'."""
    code = lang.lower().strip()
    if code == "fr":
        total = sum(FR_MONOGRAM_PCT.values())
        probs = tuple(FR_MONOGRAM_PCT[ch] / total for ch in ALPHABET)
        bi, tri, quad, floor, ceiling = _build_ngram_tables(
            _FR_CALIBRATION_PROSE, FR_MONOGRAM_PCT, _FR_TOP_BIGRAMS
        )
        return LanguageProfile(
            code="fr",
            name="Français",
            monogram_probs=probs,
            theoretical_ioc=THEORETICAL_IOC["fr"],
            common_words=FR_COMMON_WORDS,
            bigram_logp=bi,
            trigram_logp=tri,
            quadgram_logp=quad,
            quadgram_floor=floor,
            quadgram_ceiling=ceiling,
        )
    if code == "en":
        total = sum(EN_MONOGRAM_PCT.values())
        probs = tuple(EN_MONOGRAM_PCT[ch] / total for ch in ALPHABET)
        bi, tri, quad, floor, ceiling = _build_ngram_tables(
            _EN_CALIBRATION_PROSE, EN_MONOGRAM_PCT, _EN_TOP_BIGRAMS
        )
        return LanguageProfile(
            code="en",
            name="English",
            monogram_probs=probs,
            theoretical_ioc=THEORETICAL_IOC["en"],
            common_words=EN_COMMON_WORDS,
            bigram_logp=bi,
            trigram_logp=tri,
            quadgram_logp=quad,
            quadgram_floor=floor,
            quadgram_ceiling=ceiling,
        )
    raise ValueError(f"Langue non supportée: {lang!r} (attendu 'fr' ou 'en').")

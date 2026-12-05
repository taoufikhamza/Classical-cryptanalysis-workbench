"""Evaluation corpus and reproducible ciphertext dataset generator (FR & EN).

All texts in this module are strictly disjoint from the language model
calibration texts to prevent any evaluation bias or data leakage.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from crypto_bench.ciphers import CaesarCipher, SubstitutionCipher, VigenereCipher
from crypto_bench.utils.text import normalize_alpha

# Each evaluation passage has >2,300 alphabetic letters so N=2000 slices are clean.
_FR_EVAL_TEXTS: dict[str, str] = {
    "fr_crypto_histoire": """
Depuis les campagnes de Jules Cesar jusqu aux communications diplomatiques de la Renaissance,
le secret des correspondances a toujours fascine les stratege et les savants. A la cour des
princes italiens, Leon Battista Alberti imagina des disques concentriques permettant de faire
varier l alphabet au fil du message. Plus tard, Blaise de Vigenere popularisa une table carree
de vingt six lignes qui resista longtemps aux curieux, au point de recevoir le surnom de chiffre
indechiffrable. Pourtant, au dix neuvieme siecle, Charles Babbage puis Friedrich Kasiski
comprenderent comment briser cette apparente solidite en traquant les repetitions de groupes de
lettres espacees par des multiples de la longueur de la cle. Au vingtieme siecle, William
Friedman formalisa l indice de coincidence, offrant aux cryptanalystes un outil statistique
remarquable capable de distinguer d un seul regard un systeme monoalphabetique d un systeme
polyalphabetique. Meme lorsque l adversaire modifie completement les lettres ou deplace chaque
symbole d un rang constant, la structure profonde d une langue naturelle demeure inscrite dans
la distribution des voyelles, la cadence des consonnes et la frequence des mots de liaison.
L ordinateur moderne permet desormais d explorer des milliers d hypotheses en quelques fractions
de seconde, de tester des heuristiques combinatoires comme le recuit simule et de mesurer avec
precision a quel seuil la taille du cryptogramme devient insuffisante pour conclure avec
certitude. Dans un banc d essai experimental, on observe ainsi que cinquante caracteres laissent
souvent place a des fluctuations aleatoires importantes, tandis que deux cents a cinq cents
lettres suffisent generalement pour retrouver la cle exacte et restituer un texte parfaitement
lisible. Comprendre ces mecanismes classiques reste indispensable avant d aborder les normes
symetriques contemporaines comme le standard avance de chiffrement ou les protocoles asymetriques
fondes sur l arithmetique modulaire et les courbes elliptiques. Chaque generation d ingenieurs
doit maitriser les erreurs du passe afin de ne jamais reproduire de faiblesses structurelles
dans les architectures logicielles modernes qui protegent nos donnees personnelles et nos
infrastructures critiques a travers le monde entier. Les chercheurs continuent d evaluer ces
methodes pedagogiques dans les universites pour former les specialistes de demain a l analyse
rigoureuse des risques et a la conception de systemes fiables et auditables par tous.
Lorsque l on examine un message intercepte sans connaitre la methode employee, la demarche la
plus efficace consiste a calculer plusieurs indicateurs complementaires avant de lancer une
attaque ciblee. L indice de coincidence global oriente immediatement vers une famille donnee,
tandis que l etude des intervalles et de la variance par colonne revele la periode cachee.
Enfin, l evaluation linguistique automatique permet de classer les solutions candidates sans
intervention humaine et de detecter rapidement les cas ambigus ou les echecs statistiques.
""",
    "fr_astronomie_voyage": """
Sous le ciel limpide du desert d Atacama, les coupoles des grands observatoires s ouvrent
lentement des que le crepuscule colore l horizon d une lueur violette. Les miroirs geants
collectent la faible clarte emise par des galaxies lointaines il y a plusieurs milliards
d annees, bien avant la formation de notre propre systeme solaire. Chaque spectre lumineux
enregistre par les capteurs cryogeniques renferme une quantite prodigieuse de renseignements sur
la composition chimique des etoiles, leur vitesse radiale et la temperature des nuages de gaz
interstellaires. Pendant que les instruments suivent automatiquement la rotation terrestre avec
une precision inferieure au millieme de degre, les astrophysiciens analysent en direct les
courbes de brillance afin de reperer le passage minuscule d une planete extrasolaire devant
son astre hote. Ces transits periodiques provoquent une baisse infime de luminosite qui trahit
la taille de la planete et la duree de son orbite. En combinant plusieurs campagnes de mesure
effectuees depuis le sol et a bord de satellites places au point de Lagrange, la communaute
scientifique a deja confirme l existence de milliers de mondes varies, allant de geantes
gazeuses brulantes a des corps rocheux situes dans la zone temperee ou l eau liquide pourrait
subsister en surface. L exploration spatiale ne se limite plus a l observation passive depuis la
Terre : des sondes robotisees parcourent aujourd hui les plaines poussiereuses de Mars,
analysent les geysers glaces des lunes de Jupiter et cartographient les dunes d hydrocarbures
de Titan. Chaque mission exige une planification minutieuse des trajectoires gravitationnelles,
une gestion stricte de l energie embarquee et des algorithmes autonomes capables de reagir en
cas d anomalie lorsque le delai de transmission radio depasse plusieurs dizaines de minutes.
Derriere chaque image spectaculaire diffusee au grand public se cachent des annees de calculs
numeriques, de calibration optique et de collaboration internationale entre laboratoires,
universites et agences spatiales. Cette aventure collective montre comment la curiosite humaine
et la rigueur mathematique repoussent sans cesse les frontieres de ce que nous pensions
possible de mesurer et de comprendre dans l univers observable. Les jeunes chercheurs qui
rejoignent ces projets apprennent a traiter d immenses volumes de signaux bruites et a separer
les veritables decouvertes des artefacts instrumentaux grace a des modeles statistiques robustes
et des campagnes de validation croisee menees sur plusieurs annees d observation continue.
""",
    "fr_architecture_reseaux": """
Dans les grands centres de calcul repartis sur plusieurs continents, des millions de paquets
numeriques transitent chaque milliseconde a travers des fibres optiques sous marines d une
capacite vertigineuse. Lorsqu un utilisateur ouvre une simple page web ou lance une requete
vers une base de donnees distante, une chaine complexe de protocoles entre aussitot en action
pour decouper l information, verifier son acheminement et authentifier chaque interlocuteur.
Les commutateurs coeur de reseau consultent leurs tables de routage en materiel pour diriger
le trafic le long des chemins les moins encombres, tandis que les algorithmes de controle de
congestion adaptent dynamiquement le debit afin d eviter l engorgement des liaisons saturees.
Parallelement, les couches de securite etablissent des tunnels chiffres a l aide d echanges de
cles ephemeres garantissant la confidentialite persistante meme si un enregistrement venait a
etre compromis des annees plus tard. Pour maintenir une disponibilite proche de cent pour cent,
les equipes d ingenierie surveillent en permanence la latence, la gigue, le taux de perte et la
consommation energetique des serveurs. Des exercices reguliers de basculement simulent la panne
brutale d un lien transatlantique ou l indisponibilite complete d une zone geographique afin de
valider la resilience reelle de l infrastructure. L automatisation par le code permet de
deployer des correctifs sur des milliers de machines de maniere reproductible tout en gardant
une trace verifiable de chaque changement applique en production. Neanmoins, la complexite
croissante des systemes distribues impose une vigilance constante face aux erreurs de
configuration, aux pannes en cascade et aux attaques ciblant les dependances logicielles.
C est pourquoi la mesure continue, la journalisation structuree et les tests de charge
realistes constituent les piliers indispensables de toute architecture informatique moderne.
Une equipe rigoureuse documente chaque incident, mesure le temps moyen de retablissement et
transforme chaque dysfonctionnement passe en garde fou automatise pour renforcer la fiabilite
globale du service offert aux citoyens comme aux entreprises du monde numerique actuel.
""",
}

_EN_EVAL_TEXTS: dict[str, str] = {
    "en_cryptography_history": """
From ancient military dispatches carved on wooden tablets to diplomatic ciphers devised during
the European Renaissance, secret writing has shaped political history and mathematical thought.
Early substitution schemes relied on simple alphabet shifts or fixed symbol tables that appeared
inscrutable to casual observers yet succumbed quickly to patient frequency counting. Arab scholars
such as Al Kindi wrote detailed treatises explaining how recurring letters and predictable word
endings betray any monoalphabetic cipher once enough ciphertext is collected. Later inventors
introduced polyalphabetic tables driven by repeating keywords so that a single plaintext letter
could map to several distinct ciphertext symbols depending on its position in the message. For
nearly three centuries this polyalphabetic design enjoyed a reputation as an unbreakable cipher
until independent breakthroughs by Charles Babbage and Friedrich Kasiski demonstrated that
periodic repetitions expose the underlying key length. Once the period is known, the problem
collapses into a collection of parallel Caesar shifts that yield immediately to column wise
frequency analysis. In the twentieth century, mathematical indices such as Friedman's index of
coincidence provided an even cleaner statistical lens for distinguishing monoalphabetic from
polyalphabetic transformations without waiting for exact multi letter repeats. Today, automated
cryptanalysis workbenches combine classical statistical indicators with heuristic search methods
like simulated annealing and multi restart hill climbing guided by quadgram probability models.
Benchmarking these solvers across varying text sizes reveals sharp reliability thresholds: short
messages under eighty letters suffer from high sampling variance, whereas longer passages rapidly
converge toward near perfect key and plaintext recovery across almost every random trial.
Understanding why classical ciphers fail remains one of the finest pedagogical gateways into
modern symmetric cryptography, confusion and diffusion principles, and rigorous security evaluation
of contemporary network protocols deployed across global computing systems and critical services.
""",
    "en_ocean_exploration": """
Deep beneath the sunlit surface of the Pacific Ocean lies an extraordinary realm of abyssal
plains, volcanic ridges, and hydrothermal vents that sustain ecosystems independent of solar
energy. For decades, oceanographers mapped these underwater mountain chains using sonar pulses
bounced from research vessels, gradually revealing trenches deeper than the highest continental
peaks. Modern autonomous underwater vehicles now glide silently above the seabed carrying high
resolution multibeam sonars, chemical sensors, and low light cameras capable of capturing vivid
imagery in total darkness. Around superheated mineral chimneys, specialized organisms thrive on
chemosynthesis, converting dissolved hydrogen sulfide into metabolic energy under crushing
hydrostatic pressures that would flatten conventional hulls within seconds. Studying these
extreme habitats has transformed biology by proving that life can flourish wherever liquid water,
chemical gradients, and stable energy sources coexist, raising intriguing questions about icy
moons orbiting distant giant planets. Back on deck, engineers process terabytes of acoustic
telemetry and optical mosaics to build three dimensional terrain models that guide subsequent
sampling dives with millimeter precision. Every expedition demands careful calibration of inertial
navigation units because radio signals cannot penetrate seawater, forcing robotic submersibles
to rely on acoustic beacons and onboard terrain matching algorithms to keep track of their exact
coordinates throughout multi day missions across rugged underwater canyons and fracture zones.
""",
}


@dataclass(frozen=True)
class CorpusSample:
    """A single evaluation plaintext snippet."""

    sample_id: str
    language: str
    topic: str
    text: str
    alpha_length: int


def _slice_to_alpha_length(raw_text: str, target_alpha_len: int) -> str:
    """Slice raw_text cleanly so it contains exactly target_alpha_len A-Z letters."""
    cleaned = " ".join(raw_text.split())
    alpha_count = 0
    end_pos = len(cleaned)
    for idx, ch in enumerate(cleaned):
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            alpha_count += 1
            if alpha_count >= target_alpha_len:
                end_pos = idx + 1
                break
    return cleaned[:end_pos]


def get_corpus_samples(
    lengths: tuple[int, ...] = (50, 100, 200, 500, 1000, 2000),
    languages: tuple[str, ...] = ("fr", "en"),
) -> list[CorpusSample]:
    """Return structured plaintext slices across multiple languages, topics, and lengths."""
    samples: list[CorpusSample] = []
    sources: list[tuple[str, str, str]] = []
    if "fr" in languages:
        for topic, txt in _FR_EVAL_TEXTS.items():
            sources.append(("fr", topic, txt))
    if "en" in languages:
        for topic, txt in _EN_EVAL_TEXTS.items():
            sources.append(("en", topic, txt))

    for lang, topic, raw in sources:
        max_alpha = len(normalize_alpha(raw))
        for target_len in lengths:
            if target_len > max_alpha:
                continue
            snippet = _slice_to_alpha_length(raw, target_len)
            samples.append(
                CorpusSample(
                    sample_id=f"{topic}_{target_len}",
                    language=lang,
                    topic=topic,
                    text=snippet,
                    alpha_length=len(normalize_alpha(snippet)),
                )
            )
    return samples


def generate_encrypted_dataset(
    lengths: tuple[int, ...] = (50, 100, 200, 500, 1000, 2000),
    languages: tuple[str, ...] = ("fr", "en"),
    vigenere_key_lengths: tuple[int, ...] = (3, 5, 8, 12),
    seed: int = 2026,
) -> list[dict[str, Any]]:
    """Generate a reproducible labeled dataset of Caesar, Substitution, and Vigenere ciphertexts."""
    rng = random.Random(seed)
    caesar = CaesarCipher()
    subst = SubstitutionCipher()
    vig = VigenereCipher()

    samples = get_corpus_samples(lengths=lengths, languages=languages)
    dataset: list[dict[str, Any]] = []

    for sample in samples:
        # 1. Caesar sample
        c_key = caesar.generate_key(rng=rng, exclude_zero=True)
        dataset.append(
            {
                "id": f"{sample.sample_id}_caesar",
                "sample_id": sample.sample_id,
                "language": sample.language,
                "topic": sample.topic,
                "text_length": sample.alpha_length,
                "cipher_family": "caesar",
                "true_key": c_key,
                "key_length": 1,
                "plaintext": sample.text,
                "ciphertext": caesar.encrypt(sample.text, c_key, preserve_layout=True),
            }
        )

        # 2. Substitution sample
        s_key = subst.generate_key(rng=rng)
        dataset.append(
            {
                "id": f"{sample.sample_id}_subst",
                "sample_id": sample.sample_id,
                "language": sample.language,
                "topic": sample.topic,
                "text_length": sample.alpha_length,
                "cipher_family": "substitution",
                "true_key": s_key,
                "key_length": 26,
                "plaintext": sample.text,
                "ciphertext": subst.encrypt(sample.text, s_key, preserve_layout=True),
            }
        )

        # 3. Vigenere samples across multiple key lengths
        for k_len in vigenere_key_lengths:
            v_key = vig.generate_key(length=k_len, rng=rng)
            dataset.append(
                {
                    "id": f"{sample.sample_id}_vig_{k_len}",
                    "sample_id": sample.sample_id,
                    "language": sample.language,
                    "topic": sample.topic,
                    "text_length": sample.alpha_length,
                    "cipher_family": "vigenere",
                    "true_key": v_key,
                    "key_length": k_len,
                    "plaintext": sample.text,
                    "ciphertext": vig.encrypt(sample.text, v_key, preserve_layout=True),
                }
            )

    return dataset

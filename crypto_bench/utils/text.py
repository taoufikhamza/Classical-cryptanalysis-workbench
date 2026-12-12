"""Text normalization, punctuation handling, and alphabet utilities."""

from __future__ import annotations

import string
import unicodedata

ALPHABET = string.ascii_uppercase
ALPHABET_SIZE = 26

_LIGATURE_MAP = {
    "œ": "oe",
    "Œ": "OE",
    "æ": "ae",
    "Æ": "AE",
    "ß": "ss",
}

_PUNCTUATION_NORMALIZE = {
    "’": "'",
    "‘": "'",
    "`": "'",
    "“": '"',
    "”": '"',
    "–": "-",
    "—": "-",
    "…": "...",
}

PUNCTUATION_CHARS = frozenset(",.;:!?'-()[]\"«»/")


def normalize_punctuation(text: str) -> str:
    """Normalize typographic apostrophes, quotes, and dashes to standard ASCII punctuation."""
    for src, dst in _PUNCTUATION_NORMALIZE.items():
        text = text.replace(src, dst)
    return text


def strip_accents(text: str) -> str:
    """Normalize accented Latin characters and ligatures into plain ASCII letters."""
    text = normalize_punctuation(text)
    for src, dst in _LIGATURE_MAP.items():
        text = text.replace(src, dst)
    normalized = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Mn")


def normalize_alpha(text: str) -> str:
    """Return uppercase A-Z characters only, removing spaces, punctuation, and digits."""
    cleaned = strip_accents(text).upper()
    return "".join(ch for ch in cleaned if "A" <= ch <= "Z")


def normalize_preserve_layout(text: str) -> str:
    """Normalize accents to uppercase ASCII while keeping spaces and punctuation intact."""
    return strip_accents(text).upper()


def count_punctuation(text: str) -> dict[str, int]:
    """Count punctuation characters present in text (after typographic normalization)."""
    norm = normalize_punctuation(text)
    counts: dict[str, int] = {}
    for ch in norm:
        if ch in PUNCTUATION_CHARS:
            counts[ch] = counts.get(ch, 0) + 1
    return counts


def apply_letter_transform(text: str, alpha_transform: str) -> str:
    """Project transformed A-Z letters back onto the layout (case & punctuation) of text.

    Preserves spaces, digits, line breaks, and all punctuation marks (',', ':', ';', '.', etc.).
    """
    cleaned = strip_accents(text)
    out: list[str] = []
    idx = 0
    limit = len(alpha_transform)
    for ch in cleaned:
        if "A" <= ch <= "Z":
            if idx < limit:
                out.append(alpha_transform[idx].upper())
                idx += 1
            else:
                out.append(ch)
        elif "a" <= ch <= "z":
            if idx < limit:
                out.append(alpha_transform[idx].lower())
                idx += 1
            else:
                out.append(ch)
        else:
            out.append(ch)
    return "".join(out)

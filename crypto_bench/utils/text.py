"""Text normalization and alphabet utilities for classical cryptanalysis."""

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


def strip_accents(text: str) -> str:
    """Normalize accented Latin characters and ligatures into plain ASCII letters."""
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


def apply_letter_transform(text: str, alpha_transform: str) -> str:
    """Project transformed A-Z letters back onto the layout (case & punctuation) of text.

    Args:
        text: Original text containing letters and non-letter characters.
        alpha_transform: Transformed A-Z string of length matching alpha count in text.
    """
    cleaned = strip_accents(text)
    out: list[str] = []
    idx = 0
    for ch in cleaned:
        if "A" <= ch <= "Z":
            out.append(alpha_transform[idx].upper())
            idx += 1
        elif "a" <= ch <= "z":
            out.append(alpha_transform[idx].lower())
            idx += 1
        else:
            out.append(ch)
    return "".join(out)

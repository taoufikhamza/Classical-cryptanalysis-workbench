"""Monoalphabetic substitution cipher implementation."""

from __future__ import annotations

import random

from crypto_bench.utils.text import (
    ALPHABET,
    ALPHABET_SIZE,
    apply_letter_transform,
    normalize_alpha,
)

from .base import ClassicalCipher


class SubstitutionCipher(ClassicalCipher):
    """Monoalphabetic substitution: bijection sigma on A..Z."""

    name = "substitution"

    def validate_key(self, key: str | dict[str, str]) -> str:
        if isinstance(key, dict):
            mapping = {k.upper(): v.upper() for k, v in key.items()}
            key_str = "".join(mapping[ch] for ch in ALPHABET if ch in mapping)
        elif isinstance(key, str):
            key_str = normalize_alpha(key)
        else:
            raise ValueError(f"Clé de substitution invalide: {key!r}")

        if len(key_str) != ALPHABET_SIZE or set(key_str) != set(ALPHABET):
            raise ValueError(
                "La clé de substitution doit être une permutation exacte des 26 lettres A-Z."
            )
        return key_str

    def encrypt(
        self, plaintext: str, key: str | dict[str, str], preserve_layout: bool = True
    ) -> str:
        perm = self.validate_key(key)
        alpha = normalize_alpha(plaintext)
        table = str.maketrans(ALPHABET, perm)
        encrypted = alpha.translate(table)
        return apply_letter_transform(plaintext, encrypted) if preserve_layout else encrypted

    def decrypt(
        self, ciphertext: str, key: str | dict[str, str], preserve_layout: bool = True
    ) -> str:
        perm = self.validate_key(key)
        alpha = normalize_alpha(ciphertext)
        table = str.maketrans(perm, ALPHABET)
        decrypted = alpha.translate(table)
        return apply_letter_transform(ciphertext, decrypted) if preserve_layout else decrypted

    @staticmethod
    def key_from_passphrase(passphrase: str) -> str:
        """Build a keyed alphabet permutation from a keyword."""
        cleaned = normalize_alpha(passphrase)
        seen: set[str] = set()
        result: list[str] = []
        for ch in cleaned + ALPHABET:
            if ch not in seen:
                seen.add(ch)
                result.append(ch)
        return "".join(result)

    @staticmethod
    def generate_key(rng: random.Random | None = None) -> str:
        generator = rng or random.Random()
        letters = list(ALPHABET)
        generator.shuffle(letters)
        return "".join(letters)

"""Caesar cipher implementation."""

from __future__ import annotations

import random

from crypto_bench.utils.text import (
    ALPHABET,
    ALPHABET_SIZE,
    apply_letter_transform,
    normalize_alpha,
)

from .base import ClassicalCipher


class CaesarCipher(ClassicalCipher):
    """Shift cipher: E_k(x) = (x + k) mod 26, D_k(y) = (y - k) mod 26."""

    name = "caesar"

    def validate_key(self, key: int | str) -> int:
        if isinstance(key, str):
            cleaned = normalize_alpha(key)
            if len(cleaned) == 1:
                return ord(cleaned) - ord("A")
            try:
                key = int(key.strip())
            except ValueError as exc:
                raise ValueError(f"Clé César invalide: {key!r}") from exc
        if not isinstance(key, int):
            raise ValueError(f"La clé César doit être un entier ou une lettre: {key!r}")
        return key % ALPHABET_SIZE

    def _shift_alpha(self, alpha_text: str, shift: int) -> str:
        shift = shift % ALPHABET_SIZE
        shifted_alphabet = ALPHABET[shift:] + ALPHABET[:shift]
        table = str.maketrans(ALPHABET, shifted_alphabet)
        return alpha_text.translate(table)

    def encrypt(self, plaintext: str, key: int | str, preserve_layout: bool = True) -> str:
        shift = self.validate_key(key)
        alpha = normalize_alpha(plaintext)
        encrypted = self._shift_alpha(alpha, shift)
        return apply_letter_transform(plaintext, encrypted) if preserve_layout else encrypted

    def decrypt(self, ciphertext: str, key: int | str, preserve_layout: bool = True) -> str:
        shift = self.validate_key(key)
        alpha = normalize_alpha(ciphertext)
        decrypted = self._shift_alpha(alpha, -shift)
        return apply_letter_transform(ciphertext, decrypted) if preserve_layout else decrypted

    @staticmethod
    def generate_key(rng: random.Random | None = None, exclude_zero: bool = True) -> int:
        generator = rng or random.Random()
        low = 1 if exclude_zero else 0
        return generator.randint(low, ALPHABET_SIZE - 1)

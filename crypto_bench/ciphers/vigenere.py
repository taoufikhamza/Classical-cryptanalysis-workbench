"""Vigenere polyalphabetic cipher implementation."""

from __future__ import annotations

import random

from crypto_bench.utils.text import (
    ALPHABET,
    ALPHABET_SIZE,
    apply_letter_transform,
    normalize_alpha,
)

from .base import ClassicalCipher


class VigenereCipher(ClassicalCipher):
    """Polyalphabetic Vigenere cipher: E_K(x_i) = (x_i + K_{i mod L}) mod 26."""

    name = "vigenere"

    def validate_key(self, key: str) -> str:
        if not isinstance(key, str):
            raise ValueError(f"La clé Vigenère doit être une chaîne alphabétique: {key!r}")
        cleaned = normalize_alpha(key)
        if not cleaned:
            raise ValueError("La clé Vigenère ne peut pas être vide.")
        return cleaned

    def _transform_alpha(self, alpha_text: str, key: str, decrypt: bool = False) -> str:
        shifts = [ord(ch) - ord("A") for ch in key]
        key_len = len(shifts)
        base = ord("A")
        out: list[str] = []
        for idx, ch in enumerate(alpha_text):
            shift = shifts[idx % key_len]
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % ALPHABET_SIZE + base))
        return "".join(out)

    def encrypt(self, plaintext: str, key: str, preserve_layout: bool = True) -> str:
        clean_key = self.validate_key(key)
        alpha = normalize_alpha(plaintext)
        encrypted = self._transform_alpha(alpha, clean_key, decrypt=False)
        return apply_letter_transform(plaintext, encrypted) if preserve_layout else encrypted

    def decrypt(self, ciphertext: str, key: str, preserve_layout: bool = True) -> str:
        clean_key = self.validate_key(key)
        alpha = normalize_alpha(ciphertext)
        decrypted = self._transform_alpha(alpha, clean_key, decrypt=True)
        return apply_letter_transform(ciphertext, decrypted) if preserve_layout else decrypted

    @staticmethod
    def generate_key(length: int = 6, rng: random.Random | None = None) -> str:
        if length < 1:
            raise ValueError("La longueur de clé doit être >= 1.")
        generator = rng or random.Random()
        while True:
            key = "".join(generator.choice(ALPHABET) for _ in range(length))
            # Avoid trivial periodic keys like AAAA when length > 1
            if length == 1 or len(set(key)) > 1:
                return key

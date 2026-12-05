"""Base interface for classical ciphers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ClassicalCipher(ABC):
    """Abstract base class for classical cryptographic algorithms."""

    name: str = "base"

    @abstractmethod
    def encrypt(self, plaintext: str, key: Any, preserve_layout: bool = True) -> str:
        """Encrypt plaintext with the given key."""

    @abstractmethod
    def decrypt(self, ciphertext: str, key: Any, preserve_layout: bool = True) -> str:
        """Decrypt ciphertext with the given key."""

    @abstractmethod
    def validate_key(self, key: Any) -> Any:
        """Validate and normalize a cipher key, raising ValueError if invalid."""

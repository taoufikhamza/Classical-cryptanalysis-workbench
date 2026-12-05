"""Base classes and result structures for cryptanalytic attacks."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackResult:
    """Unified output produced by any cryptanalysis attack."""

    attack_name: str
    cipher_family: str
    language: str
    recovered_key: Any
    recovered_plaintext: str
    linguistic_score: float
    elapsed_ms: float
    candidates: list[dict[str, Any]] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)


class CryptanalysisAttack(ABC):
    """Abstract base class for classical cryptanalysis algorithms."""

    name: str = "base_attack"
    cipher_family: str = "unknown"

    @abstractmethod
    def run(self, ciphertext: str, lang: str = "fr", **kwargs: Any) -> AttackResult:
        """Execute the attack on ciphertext assuming target language lang."""

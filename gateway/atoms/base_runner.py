"""Base interface for gateway atom runners."""
from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any, Mapping

class BaseAtomRunner(ABC):
    capabilities: frozenset[str] = frozenset()

    @abstractmethod
    def run(self, event: Mapping[str, Any]) -> Any:
        """Process one atom input."""

"""Klasa bazowa dla wszystkich modułów skanera.

Aby dodać nowy test:
1. Utwórz plik w app/checks/ z klasą dziedziczącą po BaseCheck.
2. Ustaw `id` i `name`, zaimplementuj `run()`.
3. Dodaj instancję do listy ALL_CHECKS w app/checks/__init__.py.
"""

from abc import ABC, abstractmethod

from ..models import Finding, ScanContext


class BaseCheck(ABC):
    id: str = "base"
    name: str = "Base check"

    @abstractmethod
    async def run(self, ctx: ScanContext) -> list[Finding]:
        """Wykonuje test i zwraca listę wyników. Nie powinien rzucać wyjątków
        dla typowych sytuacji – zamiast tego zwraca Finding ze statusem ERROR."""
        raise NotImplementedError

"""Modele danych używane w całej aplikacji (Pydantic)."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Status(str, Enum):
    INFO = "info"    # informacja neutralna, nie wpływa na ocenę
    PASS = "pass"    # wszystko w porządku
    WARN = "warn"    # do poprawy, ale nie krytyczne
    FAIL = "fail"    # problem bezpieczeństwa
    ERROR = "error"  # test nie mógł zostać wykonany


class Finding(BaseModel):
    """Pojedynczy wynik testu – to, co użytkownik zobaczy w raporcie."""

    id: str
    title: str
    status: Status
    severity: Severity = Severity.INFO
    description: str
    recommendation: str | None = None
    evidence: str | None = None


class CheckResult(BaseModel):
    """Wynik jednego modułu (np. 'Nagłówki bezpieczeństwa')."""

    check_id: str
    name: str
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    duration_ms: int = 0


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, examples=["https://example.com"])


class ScanReport(BaseModel):
    target: str
    final_url: str | None = None
    started_at: datetime
    duration_ms: int
    score: int
    grade: str
    results: list[CheckResult]


@dataclass
class ScanContext:
    """Dane zebrane raz na początku skanu i współdzielone przez wszystkie moduły."""

    target_url: str
    hostname: str
    final_url: str | None = None
    status_code: int | None = None
    # Nazwy nagłówków zapisane małymi literami
    headers: dict[str, str] = field(default_factory=dict)
    # Surowe wartości wszystkich nagłówków Set-Cookie
    set_cookies: list[str] = field(default_factory=list)
    body: str = ""
    # Błąd weryfikacji certyfikatu podczas pobierania strony (jeśli wystąpił)
    tls_verify_error: str | None = None

    @property
    def is_https(self) -> bool:
        url = self.final_url or self.target_url
        return url.lower().startswith("https://")

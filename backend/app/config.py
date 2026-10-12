"""Konfiguracja aplikacji odczytywana ze zmiennych środowiskowych."""

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # Limit czasu pojedynczego żądania HTTP (sekundy)
    http_timeout: float = float(os.getenv("HTTP_TIMEOUT", "10"))
    # Limit czasu całego skanu (sekundy)
    scan_timeout: float = float(os.getenv("SCAN_TIMEOUT", "60"))
    # Maksymalna liczba przekierowań
    max_redirects: int = int(os.getenv("MAX_REDIRECTS", "5"))
    # Maksymalny rozmiar pobieranego HTML (bajty)
    max_body_bytes: int = int(os.getenv("MAX_BODY_BYTES", str(2 * 1024 * 1024)))
    # Pozwala skanować adresy prywatne/localhost – TYLKO do testów lokalnych
    # (np. OWASP Juice Shop w Dockerze). W produkcji musi być wyłączone.
    allow_private_targets: bool = _env_bool("ALLOW_PRIVATE_TARGETS", False)
    user_agent: str = os.getenv(
        "SCANNER_USER_AGENT",
        "WebSecScanner/0.1 (+passive security check)",
    )
    cors_origins: list[str] = field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv(
                "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
            ).split(",")
            if o.strip()
        ]
    )


settings = Settings()

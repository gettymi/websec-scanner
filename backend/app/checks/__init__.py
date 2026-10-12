"""Rejestr modułów skanera. Nowy moduł = nowa pozycja na liście."""

from .base import BaseCheck
from .headers import SecurityHeadersCheck
from .tls import TlsCheck

ALL_CHECKS: list[BaseCheck] = [
    TlsCheck(),
    SecurityHeadersCheck(),
    # Kolejne moduły (plan):
    # CookiesCheck(),          – flagi Secure / HttpOnly / SameSite
    # InfoLeakCheck(),         – nagłówki Server / X-Powered-By
    # SensitiveFilesCheck(),   – /.git/, /.env, kopie zapasowe
    # JsLibrariesCheck(),      – przestarzałe biblioteki JS (retire.js)
    # EmailSecurityCheck(),    – rekordy SPF i DMARC
]

__all__ = ["ALL_CHECKS", "BaseCheck"]

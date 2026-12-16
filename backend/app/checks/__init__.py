"""Rejestr modułów skanera. Nowy moduł = nowa pozycja na liście."""

from .base import BaseCheck
from .cookies import CookiesCheck
from .headers import SecurityHeadersCheck
from .info_leak import InfoLeakCheck
from .tls import TlsCheck

ALL_CHECKS: list[BaseCheck] = [
    TlsCheck(),
    SecurityHeadersCheck(),
    CookiesCheck(),
    InfoLeakCheck(),
    # Kolejne moduły (plan):
    # SensitiveFilesCheck(),   – /.git/, /.env, kopie zapasowe
    # JsLibrariesCheck(),      – przestarzałe biblioteki JS (retire.js)
    # EmailSecurityCheck(),    – rekordy SPF i DMARC
]

__all__ = ["ALL_CHECKS", "BaseCheck"]

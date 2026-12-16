"""Rejestr modułów skanera. Nowy moduł = nowa pozycja na liście."""

from .base import BaseCheck
from .cookies import CookiesCheck
from .headers import SecurityHeadersCheck
from .info_leak import InfoLeakCheck
from .sensitive_files import SensitiveFilesCheck
from .tls import TlsCheck

ALL_CHECKS: list[BaseCheck] = [
    TlsCheck(),
    SecurityHeadersCheck(),
    CookiesCheck(),
    InfoLeakCheck(),
    SensitiveFilesCheck(),
    # Kolejne moduły (plan):
    # JsLibrariesCheck(),      – przestarzałe biblioteki JS (retire.js)
    # EmailSecurityCheck(),    – rekordy SPF i DMARC
]

__all__ = ["ALL_CHECKS", "BaseCheck"]

"""Rejestr modułów skanera. Nowy moduł = nowa pozycja na liście."""

from .base import BaseCheck
from .cookies import CookiesCheck
from .email_security import EmailSecurityCheck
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
    EmailSecurityCheck(),
]

__all__ = ["ALL_CHECKS", "BaseCheck"]

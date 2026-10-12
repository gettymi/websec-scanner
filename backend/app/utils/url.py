"""Walidacja adresów URL i ochrona przed SSRF.

Skaner wysyła żądania do adresów podanych przez użytkownika, więc musimy
zablokować możliwość "skanowania" sieci wewnętrznej (localhost, 10.x.x.x,
169.254.169.254 itp.). Inaczej ktoś mógłby użyć naszej aplikacji do atakowania
serwera, na którym działa.
"""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}


class InvalidTargetError(ValueError):
    """Adres jest niepoprawny składniowo."""


class UnsafeTargetError(ValueError):
    """Adres wskazuje na sieć prywatną lub zarezerwowaną."""


def normalize_url(raw: str) -> str:
    """Zamienia wpis użytkownika na poprawny URL, np. 'example.com' -> 'https://example.com/'."""
    value = (raw or "").strip()
    if not value:
        raise InvalidTargetError("Adres URL jest pusty.")
    if "://" not in value:
        value = "https://" + value

    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidTargetError("Obsługiwane są tylko adresy http:// i https://.")
    if parts.username or parts.password:
        raise InvalidTargetError("Adres nie może zawierać loginu ani hasła.")

    hostname = parts.hostname
    if not hostname:
        raise InvalidTargetError("Brak nazwy hosta w adresie.")

    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError("Niepoprawny numer portu.") from exc

    host = hostname.lower().rstrip(".")
    if ":" in host:  # IPv6
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def get_hostname(url: str) -> str:
    hostname = urlsplit(url).hostname
    if not hostname:
        raise InvalidTargetError("Brak nazwy hosta w adresie.")
    return hostname


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    # Adres IPv4 zapisany jako IPv6 (::ffff:127.0.0.1) sprawdzamy jako IPv4
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


async def ensure_public_host(hostname: str, allow_private: bool = False) -> list[str]:
    """Rozwiązuje nazwę hosta i sprawdza, czy WSZYSTKIE adresy IP są publiczne.

    Zwraca listę adresów IP. Rzuca UnsafeTargetError dla adresów prywatnych.
    """
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise InvalidTargetError(f"Nie można odnaleźć domeny: {hostname}") from exc

    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise InvalidTargetError(f"Nie można odnaleźć domeny: {hostname}")

    if not allow_private:
        blocked = [ip for ip in ips if not is_public_ip(ip)]
        if blocked:
            raise UnsafeTargetError(
                "Ten adres wskazuje na sieć prywatną lub zarezerwowaną "
                f"({', '.join(blocked)}). Skanowanie takich adresów jest zablokowane."
            )
    return ips

"""Moduł: ujawnianie wersji oprogramowania.

Numer wersji serwera, języka czy CMS-a podpowiada atakującemu, których znanych
podatności szukać. Sprawdzamy nagłówki odpowiedzi oraz znacznik
<meta name="generator"> w HTML strony głównej.
"""

import re

from ..models import Finding, ScanContext, Severity, Status
from .base import BaseCheck

# Nagłówki, które często zdradzają oprogramowanie serwera
LEAKY_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)

# Numer wersji: "1.2", "8.1.27", "/2" (np. Apache/2), "PHP/8"
VERSION_PATTERN = re.compile(r"(\d+\.\d+(\.\d+)*)|(/\s*\d+)")

# <meta name="generator" content="WordPress 6.4.2"> – atrybuty w dowolnej kolejności
META_TAG_PATTERN = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
META_NAME_GENERATOR = re.compile(r"""name\s*=\s*["']?generator["']?""", re.IGNORECASE)
META_CONTENT = re.compile(r"""content\s*=\s*(["'])(.*?)\1""", re.IGNORECASE | re.DOTALL)

MAX_EVIDENCE_VALUE = 80


def has_version(value: str) -> bool:
    return bool(VERSION_PATTERN.search(value))


def find_generator(html: str) -> str | None:
    """Zwraca treść <meta name="generator">, jeśli strona ją zawiera."""
    for tag in META_TAG_PATTERN.findall(html):
        if META_NAME_GENERATOR.search(tag):
            match = META_CONTENT.search(tag)
            if match:
                return match.group(2).strip()
    return None


def collect_leaks(headers: dict[str, str], html: str) -> tuple[list[str], list[str]]:
    """Zwraca (wpisy z numerem wersji, wpisy bez numeru wersji) w formie 'źródło: wartość'."""
    with_version: list[str] = []
    without_version: list[str] = []

    sources = [(name, headers[name]) for name in LEAKY_HEADERS if headers.get(name)]
    generator = find_generator(html)
    if generator:
        sources.append(("meta generator", generator))

    for source, value in sources:
        entry = f"{source}: {value[:MAX_EVIDENCE_VALUE]}"
        (with_version if has_version(value) else without_version).append(entry)
    return with_version, without_version


class InfoLeakCheck(BaseCheck):
    id = "info-leak"
    name = "Ujawnianie wersji oprogramowania"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        with_version, without_version = collect_leaks(ctx.headers, ctx.body)
        fid, title = "version-disclosure", "Numery wersji oprogramowania"

        if with_version:
            return [Finding(
                id=fid, title=title, status=Status.FAIL, severity=Severity.LOW,
                description="Strona ujawnia dokładne wersje oprogramowania. Atakujący może od razu "
                            "sprawdzić, jakie znane luki mają te wersje.",
                recommendation="Ukryj numery wersji: w nginx server_tokens off, w Apache "
                               "ServerTokens Prod, w PHP expose_php = Off; usuń znacznik "
                               "meta generator (w WordPressie robią to wtyczki bezpieczeństwa). "
                               "Przede wszystkim aktualizuj oprogramowanie.",
                evidence="; ".join(with_version),
            )]
        if without_version:
            return [Finding(
                id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
                description="Strona podaje nazwę oprogramowania, ale bez numeru wersji. To w porządku.",
                evidence="; ".join(without_version),
            )]
        return [Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Strona nie ujawnia, jakiego oprogramowania używa.",
        )]

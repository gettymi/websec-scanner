"""Moduł: publicznie dostępne pliki wrażliwe.

Sprawdzamy stałą, krótką listę ścieżek (bez zgadywania i bez crawlingu).
Wiele serwerów na nieistniejący adres odpowiada kodem 200 i zwykłą stroną
(„soft 404”), dlatego plik uznajemy za odsłonięty tylko wtedy, gdy jego treść
pasuje do wzorca typowego dla tego pliku. Pobieramy najwyżej kilka KB.
"""

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from ..models import Finding, ScanContext, Severity, Status
from ..utils.http import make_client
from ..utils.url import UnsafeTargetError
from .base import BaseCheck

MAX_PROBE_BYTES = 4096


def _looks_like_git_head(data: bytes) -> bool:
    return bool(re.match(rb"\s*(ref: refs/|[0-9a-f]{40}\s*$)", data))


def _looks_like_env(data: bytes) -> bool:
    # Co najmniej jedna linia w stylu KLUCZ=wartość, a nie HTML
    if b"<html" in data.lower():
        return False
    return bool(re.search(rb"^\s*[A-Z][A-Z0-9_]{1,63}\s*=", data, re.MULTILINE))


def _looks_like_phpinfo(data: bytes) -> bool:
    return b"phpinfo()" in data or b"PHP Version" in data


def _looks_like_zip(data: bytes) -> bool:
    return data.startswith(b"PK\x03\x04")


def _looks_like_ds_store(data: bytes) -> bool:
    return data.startswith(b"\x00\x00\x00\x01Bud1")


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    severity: Severity
    description: str
    recommendation: str
    matches: Callable[[bytes], bool]


PROBES: tuple[Probe, ...] = (
    Probe(
        path="/.env",
        title="Plik konfiguracyjny .env",
        severity=Severity.CRITICAL,
        description="Plik .env jest publicznie dostępny. Zwykle zawiera hasła do bazy danych, "
                    "klucze API i inne sekrety.",
        recommendation="Natychmiast zablokuj dostęp do pliku na serwerze i zmień wszystkie hasła "
                       "oraz klucze, które się w nim znajdowały.",
        matches=_looks_like_env,
    ),
    Probe(
        path="/.git/HEAD",
        title="Repozytorium .git",
        severity=Severity.HIGH,
        description="Katalog .git jest publicznie dostępny. Da się z niego pobrać cały kod "
                    "źródłowy strony razem z historią zmian, w której mogą być hasła.",
        recommendation="Zablokuj dostęp do katalogu .git w konfiguracji serwera albo usuń go z "
                       "serwera i wdrażaj stronę bez niego.",
        matches=_looks_like_git_head,
    ),
    Probe(
        path="/backup.zip",
        title="Kopia zapasowa backup.zip",
        severity=Severity.HIGH,
        description="Archiwum backup.zip można pobrać bez logowania. Kopie zapasowe zawierają "
                    "zwykle kod strony, a często także bazę danych.",
        recommendation="Usuń kopie zapasowe z katalogu publicznego i przechowuj je poza serwerem WWW.",
        matches=_looks_like_zip,
    ),
    Probe(
        path="/phpinfo.php",
        title="Strona phpinfo()",
        severity=Severity.MEDIUM,
        description="Strona phpinfo() pokazuje szczegóły konfiguracji serwera: wersje, ścieżki "
                    "i zmienne środowiskowe.",
        recommendation="Usuń plik phpinfo.php z serwera.",
        matches=_looks_like_phpinfo,
    ),
    Probe(
        path="/.DS_Store",
        title="Plik .DS_Store",
        severity=Severity.LOW,
        description="Plik .DS_Store (z komputera Mac) zdradza nazwy plików i katalogów na serwerze.",
        recommendation="Usuń pliki .DS_Store z serwera i dodaj je do .gitignore.",
        matches=_looks_like_ds_store,
    ),
)


def site_origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


async def fetch_head_bytes(client: httpx.AsyncClient, url: str) -> tuple[int, bytes]:
    """Pobiera kod odpowiedzi i najwyżej MAX_PROBE_BYTES treści."""
    async with client.stream("GET", url) as response:
        data = b""
        async for chunk in response.aiter_bytes():
            data += chunk
            if len(data) >= MAX_PROBE_BYTES:
                break
        return response.status_code, data[:MAX_PROBE_BYTES]


async def probe_path(client: httpx.AsyncClient, origin: str, probe: Probe) -> bool | None:
    """True = plik odsłonięty, False = brak, None = nie udało się sprawdzić."""
    try:
        status, data = await fetch_head_bytes(client, origin + probe.path)
    except (httpx.HTTPError, UnsafeTargetError):
        return None
    return status == 200 and probe.matches(data)


def build_findings(results: list[tuple[Probe, bool | None]]) -> list[Finding]:
    exposed = [probe for probe, found in results if found]
    if exposed:
        return [
            Finding(
                id=f"exposed-file{probe.path.replace('/', '-').replace('.', '')}",
                title=probe.title,
                status=Status.FAIL,
                severity=probe.severity,
                description=probe.description,
                recommendation=probe.recommendation,
                evidence=f"Dostępny pod adresem {probe.path}",
            )
            for probe in exposed
        ]

    checked = [probe.path for probe, found in results if found is not None]
    if not checked:
        return [Finding(
            id="exposed-files", title="Pliki wrażliwe", status=Status.ERROR, severity=Severity.INFO,
            description="Nie udało się sprawdzić żadnej ze ścieżek (błędy połączenia).",
        )]
    return [Finding(
        id="exposed-files", title="Pliki wrażliwe", status=Status.PASS, severity=Severity.INFO,
        description="Nie znaleziono publicznie dostępnych plików wrażliwych.",
        evidence=f"Sprawdzone ścieżki: {', '.join(checked)}",
    )]


class SensitiveFilesCheck(BaseCheck):
    id = "sensitive-files"
    name = "Odsłonięte pliki"

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def run(self, ctx: ScanContext) -> list[Finding]:
        origin = site_origin(ctx.final_url or ctx.target_url)
        # Przekierowanie nie oznacza odsłoniętego pliku, więc nie podążamy za nim.
        # Przy złym certyfikacie (już zgłoszonym przez moduł TLS) sprawdzamy bez weryfikacji.
        async with make_client(
            verify=ctx.tls_verify_error is None,
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            found = await asyncio.gather(*(probe_path(client, origin, p) for p in PROBES))
        return build_findings(list(zip(PROBES, found, strict=True)))

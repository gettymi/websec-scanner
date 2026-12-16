"""Moduł: HTTPS i certyfikat SSL/TLS.

Sprawdza:
- czy strona w ogóle obsługuje HTTPS,
- czy certyfikat jest ważny i zaufany,
- ile dni zostało do wygaśnięcia certyfikatu,
- jaką wersję TLS wynegocjowano,
- czy wejście przez http:// przekierowuje na https://.
"""

import asyncio
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from ..config import settings
from ..models import Finding, ScanContext, Severity, Status
from ..utils.http import make_client
from ..utils.url import UnsafeTargetError
from .base import BaseCheck

MODERN_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3"}


@dataclass
class TlsInfo:
    version: str | None
    not_after: datetime | None
    issuer: str | None
    subject: str | None


def _name_from_cert(field: tuple) -> str | None:
    """Wyciąga commonName/organizationName z formatu zwracanego przez getpeercert()."""
    values = {k: v for rdn in field for (k, v) in rdn}
    return values.get("organizationName") or values.get("commonName")


def fetch_tls_info(host: str, port: int, timeout: float) -> TlsInfo:
    """Łączy się z serwerem i pobiera dane certyfikatu (blokujące – wołać w wątku).

    Rzuca ssl.SSLCertVerificationError, gdy certyfikat jest niezaufany.
    """
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            version = tls.version()

    not_after = None
    if cert.get("notAfter"):
        not_after = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(cert["notAfter"]), tz=UTC
        )
    return TlsInfo(
        version=version,
        not_after=not_after,
        issuer=_name_from_cert(cert.get("issuer", ())),
        subject=_name_from_cert(cert.get("subject", ())),
    )


def evaluate_expiry(not_after: datetime, now: datetime | None = None) -> Finding:
    now = now or datetime.now(UTC)
    days_left = (not_after - now).days
    fid, title = "tls-expiry", "Ważność certyfikatu"
    evidence = f"Wygasa: {not_after:%Y-%m-%d}"

    if days_left < 0:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.CRITICAL,
            description=f"Certyfikat wygasł {abs(days_left)} dni temu. Przeglądarki wyświetlają "
                        "ostrzeżenie i większość odwiedzających opuści stronę.",
            recommendation="Natychmiast odnów certyfikat (np. darmowy Let's Encrypt "
                           "z automatycznym odnawianiem).",
            evidence=evidence,
        )
    if days_left <= 14:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.HIGH,
            description=f"Certyfikat wygasa za {days_left} dni.",
            recommendation="Odnów certyfikat jak najszybciej i włącz automatyczne odnawianie.",
            evidence=evidence,
        )
    if days_left <= 30:
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.MEDIUM,
            description=f"Certyfikat wygasa za {days_left} dni.",
            recommendation="Upewnij się, że automatyczne odnawianie działa.",
            evidence=evidence,
        )
    return Finding(
        id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
        description=f"Certyfikat jest ważny jeszcze {days_left} dni.",
        evidence=evidence,
    )


def evaluate_tls_version(version: str | None) -> Finding:
    fid, title = "tls-version", "Wersja protokołu TLS"
    if version in MODERN_TLS_VERSIONS:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description=f"Połączenie używa nowoczesnego protokołu {version}.",
            evidence=version,
        )
    return Finding(
        id=fid, title=title, status=Status.FAIL, severity=Severity.HIGH,
        description=f"Wynegocjowano przestarzały protokół ({version or 'nieznany'}), "
                    "który ma znane słabości.",
        recommendation="Wyłącz TLS 1.0 i 1.1 w konfiguracji serwera, zostaw TLS 1.2 i 1.3.",
        evidence=version,
    )


def _no_https_finding(reason: str) -> Finding:
    return Finding(
        id="https-available", title="Dostępność HTTPS", status=Status.FAIL,
        severity=Severity.HIGH,
        description="Strona nie obsługuje szyfrowanego połączenia HTTPS. Dane wpisywane "
                    "przez użytkowników (np. w formularzach) mogą zostać przechwycone, "
                    "a przeglądarki oznaczają stronę jako „Niezabezpieczona”.",
        recommendation="Włącz HTTPS – większość hostingów oferuje darmowy certyfikat Let's Encrypt.",
        evidence=reason,
    )


async def check_http_redirect(hostname: str) -> Finding:
    """Sprawdza, czy http://domena przekierowuje na https://."""
    fid, title = "https-redirect", "Przekierowanie HTTP → HTTPS"
    try:
        async with make_client() as client:
            response = await client.get(f"http://{hostname}/")
        final = str(response.url)
    except (httpx.HTTPError, UnsafeTargetError) as exc:
        return Finding(
            id=fid, title=title, status=Status.INFO, severity=Severity.INFO,
            description="Nie udało się sprawdzić wersji http:// strony "
                        "(port 80 może być zamknięty – to w porządku).",
            evidence=str(exc)[:200],
        )

    if final.startswith("https://"):
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Wejście przez http:// automatycznie przekierowuje na bezpieczne https://.",
            evidence=final,
        )
    return Finding(
        id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
        description="Strona jest dostępna również przez niezaszyfrowane http:// bez przekierowania.",
        recommendation="Skonfiguruj stałe przekierowanie (301) z http:// na https://.",
        evidence=final,
    )


class TlsCheck(BaseCheck):
    id = "tls"
    name = "HTTPS i certyfikat SSL/TLS"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        parts = urlsplit(ctx.final_url or ctx.target_url)
        host = parts.hostname or ctx.hostname
        port = parts.port if parts.scheme == "https" and parts.port else 443

        try:
            info = await asyncio.to_thread(fetch_tls_info, host, port, settings.http_timeout)
        except ssl.SSLCertVerificationError as exc:
            return [Finding(
                id="tls-valid", title="Zaufany certyfikat", status=Status.FAIL,
                severity=Severity.CRITICAL,
                description="Certyfikat nie jest zaufany przez przeglądarki (wygasł, jest "
                            "samopodpisany lub wystawiony dla innej domeny).",
                recommendation="Zainstaluj poprawny certyfikat dla tej domeny, np. Let's Encrypt.",
                evidence=exc.verify_message or str(exc),
            )]
        except ssl.SSLError as exc:
            return [Finding(
                id="tls-version", title="Wersja protokołu TLS", status=Status.FAIL,
                severity=Severity.HIGH,
                description="Nie udało się nawiązać bezpiecznego połączenia TLS 1.2+. Serwer "
                            "prawdopodobnie obsługuje tylko przestarzałe protokoły lub szyfry.",
                recommendation="Włącz TLS 1.2 i 1.3 w konfiguracji serwera.",
                evidence=str(exc)[:200],
            )]
        except (ConnectionError, TimeoutError, OSError) as exc:
            # Brak HTTPS ma znaczenie tylko wtedy, gdy strona działa wyłącznie po HTTP
            if not ctx.is_https:
                return [_no_https_finding(f"{host}:{port} – {exc}")]
            return [Finding(
                id="tls-valid", title="Zaufany certyfikat", status=Status.ERROR,
                severity=Severity.INFO,
                description="Nie udało się połączyć z serwerem w celu sprawdzenia certyfikatu.",
                evidence=str(exc)[:200],
            )]

        findings = [
            Finding(
                id="tls-valid", title="Zaufany certyfikat", status=Status.PASS,
                severity=Severity.INFO,
                description="Certyfikat jest zaufany i pasuje do domeny.",
                evidence=f"Wystawca: {info.issuer}" if info.issuer else None,
            ),
            evaluate_tls_version(info.version),
        ]
        if info.not_after:
            findings.append(evaluate_expiry(info.not_after))

        if ctx.is_https:
            findings.append(await check_http_redirect(host))
        else:
            findings.append(Finding(
                id="https-redirect", title="Przekierowanie HTTP → HTTPS", status=Status.FAIL,
                severity=Severity.MEDIUM,
                description="Serwer obsługuje HTTPS, ale strona otwiera się przez http:// "
                            "bez przekierowania.",
                recommendation="Skonfiguruj stałe przekierowanie (301) z http:// na https://.",
                evidence=ctx.final_url,
            ))
        return findings

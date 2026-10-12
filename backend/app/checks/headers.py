"""Moduł: nagłówki bezpieczeństwa HTTP.

Źródło rekomendacji: OWASP Secure Headers Project.
"""

import re

from ..models import Finding, ScanContext, Severity, Status
from .base import BaseCheck

# Minimalny zalecany czas HSTS: 180 dni
HSTS_MIN_MAX_AGE = 15_552_000

VALID_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def check_hsts(headers: dict[str, str], is_https: bool) -> Finding:
    fid, title = "hsts", "Strict-Transport-Security (HSTS)"
    if not is_https:
        return Finding(
            id=fid, title=title, status=Status.INFO, severity=Severity.INFO,
            description="Strona nie działa przez HTTPS, więc HSTS nie ma zastosowania.",
        )

    value = headers.get("strict-transport-security")
    if not value:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Brak nagłówka HSTS. Przeglądarka może połączyć się ze stroną "
                        "przez niezaszyfrowane HTTP, co umożliwia przechwycenie ruchu.",
            recommendation="Dodaj nagłówek: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )

    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < HSTS_MIN_MAX_AGE:
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
            description=f"HSTS jest ustawiony, ale max-age ({max_age} s) jest krótszy niż zalecane 180 dni.",
            recommendation="Zwiększ max-age do co najmniej 31536000 (1 rok).",
            evidence=value,
        )

    return Finding(
        id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
        description="HSTS jest poprawnie skonfigurowany.", evidence=value,
    )


def check_csp(headers: dict[str, str]) -> Finding:
    fid, title = "csp", "Content-Security-Policy (CSP)"
    value = headers.get("content-security-policy")
    if not value:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Brak polityki CSP. CSP ogranicza skutki ataków XSS, określając, "
                        "skąd strona może ładować skrypty i inne zasoby.",
            recommendation="Zacznij od nagłówka Content-Security-Policy-Report-Only, "
                           "a po testach włącz właściwą politykę, np. default-src 'self'.",
        )

    lowered = value.lower()
    if "'unsafe-inline'" in lowered or "'unsafe-eval'" in lowered:
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
            description="CSP jest ustawiona, ale zawiera 'unsafe-inline' lub 'unsafe-eval', "
                        "co znacznie osłabia ochronę przed XSS.",
            recommendation="Usuń 'unsafe-inline'/'unsafe-eval' i użyj nonce lub hashy dla skryptów.",
            evidence=value,
        )

    return Finding(
        id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
        description="Polityka CSP jest ustawiona.", evidence=value,
    )


def check_clickjacking(headers: dict[str, str]) -> Finding:
    fid, title = "clickjacking", "Ochrona przed clickjackingiem"
    xfo = headers.get("x-frame-options", "").strip().upper()
    csp = headers.get("content-security-policy", "").lower()

    if "frame-ancestors" in csp:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="CSP zawiera dyrektywę frame-ancestors.",
        )
    if xfo in {"DENY", "SAMEORIGIN"}:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Nagłówek X-Frame-Options jest poprawnie ustawiony.", evidence=xfo,
        )
    return Finding(
        id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
        description="Strona może zostać osadzona w ramce (iframe) na obcej stronie, "
                    "co pozwala nakłonić użytkownika do nieświadomych kliknięć.",
        recommendation="Dodaj nagłówek X-Frame-Options: DENY lub dyrektywę CSP frame-ancestors 'self'.",
        evidence=xfo or None,
    )


def check_content_type_options(headers: dict[str, str]) -> Finding:
    fid, title = "x-content-type-options", "X-Content-Type-Options"
    value = headers.get("x-content-type-options", "").strip().lower()
    if value == "nosniff":
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Przeglądarka nie będzie zgadywać typu plików.", evidence=value,
        )
    return Finding(
        id=fid, title=title, status=Status.FAIL, severity=Severity.LOW,
        description="Brak nagłówka nosniff – przeglądarka może błędnie zinterpretować typ pliku "
                    "(np. potraktować przesłany plik jako skrypt).",
        recommendation="Dodaj nagłówek: X-Content-Type-Options: nosniff",
        evidence=value or None,
    )


def check_referrer_policy(headers: dict[str, str]) -> Finding:
    fid, title = "referrer-policy", "Referrer-Policy"
    raw = headers.get("referrer-policy", "")
    # Nagłówek może zawierać listę – liczy się ostatnia obsługiwana wartość
    values = [v.strip().lower() for v in raw.split(",") if v.strip()]
    if values and values[-1] in VALID_REFERRER_POLICIES:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Polityka Referrer ogranicza przekazywanie adresów URL innym stronom.",
            evidence=raw,
        )
    if values:
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
            description="Referrer-Policy jest ustawiona na wartość, która może ujawniać pełne adresy URL.",
            recommendation="Użyj wartości strict-origin-when-cross-origin.",
            evidence=raw,
        )
    return Finding(
        id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
        description="Brak nagłówka Referrer-Policy. Nowoczesne przeglądarki mają rozsądną "
                    "wartość domyślną, ale lepiej ustawić ją jawnie.",
        recommendation="Dodaj nagłówek: Referrer-Policy: strict-origin-when-cross-origin",
    )


def check_permissions_policy(headers: dict[str, str]) -> Finding:
    fid, title = "permissions-policy", "Permissions-Policy"
    value = headers.get("permissions-policy")
    if value:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Strona ogranicza dostęp do funkcji przeglądarki (kamera, mikrofon itp.).",
            evidence=value,
        )
    return Finding(
        id=fid, title=title, status=Status.INFO, severity=Severity.INFO,
        description="Brak Permissions-Policy. To dodatkowe zabezpieczenie, nie błąd.",
        recommendation="Opcjonalnie: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    )


class SecurityHeadersCheck(BaseCheck):
    id = "headers"
    name = "Nagłówki bezpieczeństwa"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        h = ctx.headers
        return [
            check_hsts(h, ctx.is_https),
            check_csp(h),
            check_clickjacking(h),
            check_content_type_options(h),
            check_referrer_policy(h),
            check_permissions_policy(h),
        ]

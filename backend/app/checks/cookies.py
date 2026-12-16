"""Moduł: flagi bezpieczeństwa ciasteczek (Secure, HttpOnly, SameSite).

Analizujemy nagłówki Set-Cookie zebrane podczas pobierania strony, także z
przekierowań. W raporcie pokazujemy wyłącznie NAZWY ciasteczek, nigdy ich
wartości – mogą to być identyfikatory sesji.
"""

import re
from dataclasses import dataclass

from ..models import Finding, ScanContext, Severity, Status
from .base import BaseCheck

# Nazwy, które zwykle oznaczają ciasteczko sesji lub logowania
SESSION_NAME_PATTERN = re.compile(r"sess|sid|auth|token|login|jwt|remember", re.IGNORECASE)


@dataclass
class Cookie:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None  # "strict" | "lax" | "none" | inna wartość | None

    @property
    def looks_like_session(self) -> bool:
        return bool(SESSION_NAME_PATTERN.search(self.name))


def parse_set_cookie(raw: str) -> Cookie | None:
    """Parsuje jeden nagłówek Set-Cookie. Zwraca None dla niepoprawnego wpisu."""
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None

    secure = http_only = False
    same_site = None
    for attr in parts[1:]:
        key, _, value = attr.partition("=")
        key = key.strip().lower()
        if key == "secure":
            secure = True
        elif key == "httponly":
            http_only = True
        elif key == "samesite":
            same_site = value.strip().lower() or None
    return Cookie(name=name, secure=secure, http_only=http_only, same_site=same_site)


def parse_cookies(raw_headers: list[str]) -> list[Cookie]:
    """Parsuje wszystkie nagłówki; przy powtórzonej nazwie liczy się ostatni wpis."""
    cookies: dict[str, Cookie] = {}
    for raw in raw_headers:
        cookie = parse_set_cookie(raw)
        if cookie:
            cookies[cookie.name] = cookie
    return list(cookies.values())


def _names(cookies: list[Cookie]) -> str:
    return ", ".join(sorted(c.name for c in cookies))


def check_secure(cookies: list[Cookie], is_https: bool) -> Finding:
    fid, title = "cookie-secure", "Flaga Secure"
    if not is_https:
        return Finding(
            id=fid, title=title, status=Status.INFO, severity=Severity.INFO,
            description="Strona działa bez HTTPS, więc flaga Secure nie może zadziałać. "
                        "Najpierw trzeba włączyć HTTPS.",
        )
    missing = [c for c in cookies if not c.secure]
    if not missing:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Wszystkie ciasteczka są wysyłane tylko przez szyfrowane połączenie.",
        )
    return Finding(
        id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
        description="Część ciasteczek nie ma flagi Secure. Przeglądarka może je wysłać przez "
                    "niezaszyfrowane http://, gdzie da się je przechwycić.",
        recommendation="Dodaj atrybut Secure do każdego ciasteczka, np. Set-Cookie: nazwa=wartość; Secure",
        evidence=f"Bez Secure: {_names(missing)}",
    )


def check_http_only(cookies: list[Cookie]) -> Finding:
    fid, title = "cookie-httponly", "Flaga HttpOnly"
    missing = [c for c in cookies if not c.http_only]
    if not missing:
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Skrypty na stronie nie mają dostępu do ciasteczek.",
        )
    sessions = [c for c in missing if c.looks_like_session]
    if sessions:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Ciasteczko, które wygląda na sesję lub logowanie, jest dostępne dla JavaScriptu. "
                        "Przy ataku XSS napastnik może je ukraść i przejąć konto.",
            recommendation="Dodaj atrybut HttpOnly do ciasteczek sesji i logowania.",
            evidence=f"Bez HttpOnly: {_names(missing)}",
        )
    return Finding(
        id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
        description="Część ciasteczek jest dostępna dla JavaScriptu. Jeśli nie są potrzebne "
                    "skryptom na stronie, lepiej to zablokować.",
        recommendation="Dodaj atrybut HttpOnly do ciasteczek, których nie odczytuje JavaScript.",
        evidence=f"Bez HttpOnly: {_names(missing)}",
    )


def check_same_site(cookies: list[Cookie]) -> Finding:
    fid, title = "cookie-samesite", "Atrybut SameSite"
    none_insecure = [c for c in cookies if c.same_site == "none" and not c.secure]
    if none_insecure:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Ciasteczko ma SameSite=None bez flagi Secure. Nowoczesne przeglądarki "
                        "je odrzucą, a starsze wyślą je do innych stron.",
            recommendation="Przy SameSite=None zawsze dodawaj Secure albo zmień na SameSite=Lax.",
            evidence=f"SameSite=None bez Secure: {_names(none_insecure)}",
        )
    missing = [c for c in cookies if c.same_site not in {"strict", "lax", "none"}]
    if missing:
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.LOW,
            description="Część ciasteczek nie ma atrybutu SameSite, który chroni przed atakami CSRF. "
                        "Przeglądarki przyjmą wtedy wartość domyślną, ale lepiej ustawić ją jawnie.",
            recommendation="Dodaj SameSite=Lax (lub Strict dla ciasteczek logowania).",
            evidence=f"Bez SameSite: {_names(missing)}",
        )
    return Finding(
        id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
        description="Wszystkie ciasteczka mają ustawiony atrybut SameSite.",
    )


class CookiesCheck(BaseCheck):
    id = "cookies"
    name = "Ciasteczka"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        cookies = parse_cookies(ctx.set_cookies)
        if not cookies:
            return [Finding(
                id="cookies-none", title="Ciasteczka", status=Status.INFO, severity=Severity.INFO,
                description="Strona główna nie ustawia ciasteczek, więc nie ma czego sprawdzać.",
            )]
        return [
            check_secure(cookies, ctx.is_https),
            check_http_only(cookies),
            check_same_site(cookies),
        ]

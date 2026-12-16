"""Moduł: ochrona domeny przed podszywaniem się w e-mailach (SPF i DMARC).

Bez SPF i DMARC każdy może wysłać e-mail „od” firmy (np. faktura@twojafirma.pl),
a skrzynki odbiorców nie mają jak tego odrzucić. To typowy początek oszustwa
na klientach małych firm.
"""

import ipaddress
import re
from collections.abc import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..models import Finding, ScanContext, Severity, Status
from .base import BaseCheck

DNS_LIFETIME = 5.0

TxtLookup = Callable[[str], Awaitable[list[str]]]


class DnsLookupError(RuntimeError):
    """Serwer DNS nie odpowiedział (to co innego niż brak rekordu)."""


async def lookup_txt(name: str) -> list[str]:
    """Zwraca rekordy TXT domeny. Brak domeny lub rekordu = pusta lista."""
    try:
        answer = await dns.asyncresolver.resolve(name, "TXT", lifetime=DNS_LIFETIME)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(str(exc)) from exc
    # Długi rekord TXT jest dzielony na kawałki po 255 znaków – sklejamy je
    return [b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answer]


def mail_domain(hostname: str) -> str:
    """www.firma.pl -> firma.pl; pozostałe nazwy bez zmian."""
    host = hostname.lower().rstrip(".")
    return host.removeprefix("www.") if host.count(".") >= 2 else host


def parent_domains(domain: str) -> list[str]:
    """sklep.firma.pl -> [sklep.firma.pl, firma.pl] (bez samej końcówki .pl)."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def evaluate_spf(records: list[str]) -> Finding:
    fid, title = "spf", "Rekord SPF"
    spf = [r.strip() for r in records if r.strip().lower().startswith("v=spf1")]

    if not spf:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Domena nie ma rekordu SPF, więc serwery poczty nie wiedzą, kto może "
                        "wysyłać e-maile w jej imieniu. Łatwo się pod nią podszyć.",
            recommendation="Dodaj w DNS rekord TXT, np. v=spf1 include:<serwer poczty> -all "
                           "(dokładną wartość podaje dostawca poczty). Jeśli domena nie wysyła "
                           "e-maili: v=spf1 -all.",
        )
    if len(spf) > 1:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Domena ma kilka rekordów SPF. To błąd: serwery poczty uznają wtedy SPF "
                        "za nieprawidłowy i go ignorują.",
            recommendation="Połącz wszystkie wpisy w jeden rekord v=spf1.",
            evidence=" | ".join(spf),
        )

    record = spf[0]
    all_match = re.search(r"\s([+~?-]?)all\b", " " + record.lower())
    qualifier = all_match.group(1) if all_match else None

    if qualifier in ("", "+"):
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.HIGH,
            description="Rekord SPF kończy się na +all, czyli pozwala wysyłać e-maile w imieniu "
                        "domeny dowolnemu serwerowi na świecie.",
            recommendation="Zmień końcówkę na -all (lub ~all na czas testów).",
            evidence=record,
        )
    if qualifier is None and "redirect=" in record.lower():
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description="Rekord SPF przekazuje zasady do innej domeny (redirect), np. dostawcy poczty.",
            evidence=record,
        )
    if qualifier in (None, "?"):
        return Finding(
            id=fid, title=title, status=Status.WARN, severity=Severity.MEDIUM,
            description="Rekord SPF nie mówi, co zrobić z e-mailami z innych serwerów "
                        "(brak końcówki all lub ?all), więc słabo chroni przed podszywaniem.",
            recommendation="Zakończ rekord na -all (lub ~all).",
            evidence=record,
        )
    return Finding(
        id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
        description="Rekord SPF jest ustawiony i ogranicza listę serwerów wysyłających.",
        evidence=record,
    )


def evaluate_dmarc(records: list[str], found_at: str | None) -> Finding:
    fid, title = "dmarc", "Rekord DMARC"
    dmarc = [r.strip() for r in records if r.strip().lower().startswith("v=dmarc1")]

    if not dmarc:
        return Finding(
            id=fid, title=title, status=Status.FAIL, severity=Severity.MEDIUM,
            description="Domena nie ma rekordu DMARC. Skrzynki odbiorców nie wiedzą, co zrobić "
                        "z e-mailem, który udaje, że jest od Twojej firmy.",
            recommendation="Dodaj rekord TXT pod nazwą _dmarc, zaczynając od "
                           "v=DMARC1; p=none; rua=mailto:<twój adres>, a po kilku tygodniach "
                           "obserwacji zmień p=none na p=quarantine lub p=reject.",
        )

    record = dmarc[0]
    policy_match = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", record, re.IGNORECASE)
    policy = policy_match.group(1).lower() if policy_match else None
    evidence = f"{found_at}: {record}" if found_at else record

    if policy in ("quarantine", "reject"):
        return Finding(
            id=fid, title=title, status=Status.PASS, severity=Severity.INFO,
            description=f"DMARC jest ustawiony z polityką {policy}: podrobione e-maile trafią "
                        "do spamu lub zostaną odrzucone.",
            evidence=evidence,
        )
    return Finding(
        id=fid, title=title, status=Status.WARN, severity=Severity.MEDIUM,
        description="DMARC jest ustawiony, ale z polityką p=none (tylko monitorowanie). "
                    "Podrobione e-maile nadal trafiają do odbiorców.",
        recommendation="Gdy raporty DMARC potwierdzą, że Twoja poczta przechodzi SPF/DKIM, "
                       "zmień p=none na p=quarantine, a potem na p=reject.",
        evidence=evidence,
    )


async def find_dmarc(domain: str, lookup: TxtLookup) -> tuple[list[str], str | None]:
    """DMARC subdomeny może być zdefiniowany w domenie nadrzędnej – sprawdzamy w górę."""
    for candidate in parent_domains(domain):
        name = f"_dmarc.{candidate}"
        records = await lookup(name)
        if any(r.strip().lower().startswith("v=dmarc1") for r in records):
            return records, name
    return [], None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


class EmailSecurityCheck(BaseCheck):
    id = "email"
    name = "Ochrona poczty (SPF i DMARC)"

    def __init__(self, lookup: TxtLookup = lookup_txt) -> None:
        self._lookup = lookup

    async def run(self, ctx: ScanContext) -> list[Finding]:
        if _is_ip(ctx.hostname) or "." not in ctx.hostname:
            return [Finding(
                id="email-na", title="Ochrona poczty", status=Status.INFO, severity=Severity.INFO,
                description="Adres nie jest domeną, więc SPF i DMARC nie mają zastosowania.",
            )]

        domain = mail_domain(ctx.hostname)
        try:
            spf_records = await self._lookup(domain)
            dmarc_records, found_at = await find_dmarc(domain, self._lookup)
        except DnsLookupError as exc:
            return [Finding(
                id="email-dns", title="Ochrona poczty", status=Status.ERROR, severity=Severity.INFO,
                description="Nie udało się odpytać DNS o rekordy SPF i DMARC.",
                evidence=str(exc)[:200],
            )]
        return [evaluate_spf(spf_records), evaluate_dmarc(dmarc_records, found_at)]

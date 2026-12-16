import pytest

from app.checks.email_security import (
    DnsLookupError,
    EmailSecurityCheck,
    evaluate_dmarc,
    evaluate_spf,
    mail_domain,
    parent_domains,
)
from app.models import ScanContext, Severity, Status


def _ctx(hostname: str) -> ScanContext:
    url = f"https://{hostname}/"
    return ScanContext(target_url=url, final_url=url, hostname=hostname)


def _fake_dns(records: dict[str, list[str]]):
    asked: list[str] = []

    async def lookup(name: str) -> list[str]:
        asked.append(name)
        return records.get(name, [])

    return lookup, asked


def test_mail_domain_strips_www_only():
    assert mail_domain("www.firma.pl") == "firma.pl"
    assert mail_domain("sklep.firma.pl") == "sklep.firma.pl"
    assert mail_domain("www.pl") == "www.pl"


def test_parent_domains():
    assert parent_domains("sklep.firma.pl") == ["sklep.firma.pl", "firma.pl"]


@pytest.mark.parametrize(
    ("records", "status", "severity"),
    [
        ([], Status.FAIL, Severity.MEDIUM),
        (["v=spf1 include:_spf.google.com -all"], Status.PASS, Severity.INFO),
        (["v=spf1 include:_spf.google.com ~all"], Status.PASS, Severity.INFO),
        (["v=spf1 include:_spf.google.com ?all"], Status.WARN, Severity.MEDIUM),
        (["v=spf1 include:_spf.google.com"], Status.WARN, Severity.MEDIUM),
        (["v=spf1 +all"], Status.FAIL, Severity.HIGH),
        (["v=spf1 a all"], Status.FAIL, Severity.HIGH),
        (["v=spf1 -all", "v=spf1 a -all"], Status.FAIL, Severity.MEDIUM),
        (["v=spf1 redirect=_spf.provider.com"], Status.PASS, Severity.INFO),
        (["v=spf1 include:all.example.com -all"], Status.PASS, Severity.INFO),
        (["google-site-verification=abc"], Status.FAIL, Severity.MEDIUM),
    ],
)
def test_evaluate_spf(records, status, severity):
    finding = evaluate_spf(records)
    assert finding.status == status
    assert finding.severity == severity


@pytest.mark.parametrize(
    ("records", "status"),
    [
        ([], Status.FAIL),
        (["v=DMARC1; p=reject; rua=mailto:a@b.pl"], Status.PASS),
        (["v=DMARC1;p=quarantine"], Status.PASS),
        (["v=DMARC1; p=none"], Status.WARN),
        (["v=DMARC1; sp=reject"], Status.WARN),  # brak p= to błąd konfiguracji
    ],
)
def test_evaluate_dmarc(records, status):
    assert evaluate_dmarc(records, "_dmarc.firma.pl").status == status


async def test_check_uses_domain_without_www():
    lookup, asked = _fake_dns({
        "firma.pl": ["v=spf1 -all"],
        "_dmarc.firma.pl": ["v=DMARC1; p=reject"],
    })
    findings = await EmailSecurityCheck(lookup).run(_ctx("www.firma.pl"))
    assert [f.status for f in findings] == [Status.PASS, Status.PASS]
    assert asked[0] == "firma.pl"


async def test_dmarc_inherited_from_parent_domain():
    lookup, _ = _fake_dns({"_dmarc.firma.pl": ["v=DMARC1; p=quarantine"]})
    findings = await EmailSecurityCheck(lookup).run(_ctx("sklep.firma.pl"))
    dmarc = findings[1]
    assert dmarc.status == Status.PASS
    assert dmarc.evidence.startswith("_dmarc.firma.pl")


async def test_dns_failure_gives_error_not_fail():
    async def broken(_name: str) -> list[str]:
        raise DnsLookupError("timeout")

    findings = await EmailSecurityCheck(broken).run(_ctx("firma.pl"))
    assert [f.status for f in findings] == [Status.ERROR]


async def test_ip_address_is_not_applicable():
    lookup, asked = _fake_dns({})
    findings = await EmailSecurityCheck(lookup).run(_ctx("93.184.215.14"))
    assert findings[0].status == Status.INFO
    assert asked == []

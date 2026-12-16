import pytest

from app.checks.info_leak import InfoLeakCheck, collect_leaks, find_generator, has_version
from app.models import ScanContext, Status


def _ctx(headers: dict[str, str], body: str = "") -> ScanContext:
    return ScanContext(
        target_url="https://example.com/",
        final_url="https://example.com/",
        hostname="example.com",
        headers=headers,
        body=body,
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("nginx/1.18.0", True),
        ("Apache/2.4.41 (Ubuntu)", True),
        ("PHP/8", True),
        ("WordPress 6.4.2", True),
        ("nginx", False),
        ("cloudflare", False),
        ("Microsoft-IIS", False),
    ],
)
def test_has_version(value, expected):
    assert has_version(value) is expected


def test_find_generator_any_attribute_order():
    assert find_generator('<meta name="generator" content="WordPress 6.4.2">') == "WordPress 6.4.2"
    assert find_generator("<META content='Joomla! 4.0' name=generator>") == "Joomla! 4.0"
    assert find_generator('<meta name="description" content="Sklep 2.0">') is None


def test_collect_leaks_splits_by_version():
    with_version, without_version = collect_leaks(
        {"server": "nginx", "x-powered-by": "PHP/8.1.2"}, ""
    )
    assert with_version == ["x-powered-by: PHP/8.1.2"]
    assert without_version == ["server: nginx"]


async def test_version_in_header_fails():
    findings = await InfoLeakCheck().run(_ctx({"server": "Apache/2.4.41"}))
    assert findings[0].status == Status.FAIL
    assert "Apache/2.4.41" in findings[0].evidence


async def test_generator_in_html_fails():
    html = '<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>'
    findings = await InfoLeakCheck().run(_ctx({}, html))
    assert findings[0].status == Status.FAIL


async def test_name_without_version_passes():
    assert (await InfoLeakCheck().run(_ctx({"server": "cloudflare"})))[0].status == Status.PASS


async def test_nothing_disclosed_passes():
    assert (await InfoLeakCheck().run(_ctx({})))[0].status == Status.PASS

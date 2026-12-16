import httpx
import pytest

from app.checks import sensitive_files
from app.checks.sensitive_files import SensitiveFilesCheck
from app.models import ScanContext, Severity, Status

SOFT_404 = b"<html><body>Nie znaleziono strony</body></html>"


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    """Testy działają bez internetu: wyłączamy sprawdzanie DNS w ochronie przed SSRF."""

    async def allow(*_args, **_kwargs):
        return ["93.184.215.14"]

    monkeypatch.setattr("app.utils.http.ensure_public_host", allow)


def _ctx() -> ScanContext:
    return ScanContext(
        target_url="https://example.com/",
        final_url="https://example.com/",
        hostname="example.com",
    )


def _site(files: dict[str, tuple[int, bytes]], default=(404, b"Not found")):
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        status, body = files.get(request.url.path, default)
        return httpx.Response(status, content=body)

    return httpx.MockTransport(handler), seen


async def test_clean_site_passes_and_checks_all_paths():
    transport, seen = _site({})
    findings = await SensitiveFilesCheck(transport).run(_ctx())
    assert [f.status for f in findings] == [Status.PASS]
    assert sorted(seen) == sorted(p.path for p in sensitive_files.PROBES)


async def test_exposed_env_is_critical():
    transport, _ = _site({"/.env": (200, b"APP_KEY=base64:abc\nDB_PASSWORD=secret\n")})
    findings = await SensitiveFilesCheck(transport).run(_ctx())
    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert findings[0].severity == Severity.CRITICAL


async def test_exposed_git_head():
    transport, _ = _site({"/.git/HEAD": (200, b"ref: refs/heads/main\n")})
    findings = await SensitiveFilesCheck(transport).run(_ctx())
    assert findings[0].severity == Severity.HIGH


async def test_soft_404_is_not_reported():
    """Serwer odpowiada 200 i stroną HTML na każdy adres – to nie jest wyciek."""
    transport, _ = _site({}, default=(200, SOFT_404))
    findings = await SensitiveFilesCheck(transport).run(_ctx())
    assert [f.status for f in findings] == [Status.PASS]


async def test_redirect_is_not_reported():
    transport, _ = _site({"/.env": (302, b"")})
    findings = await SensitiveFilesCheck(transport).run(_ctx())
    assert findings[0].status == Status.PASS


async def test_all_errors_give_error_status():
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    findings = await SensitiveFilesCheck(httpx.MockTransport(boom)).run(_ctx())
    assert findings[0].status == Status.ERROR


@pytest.mark.parametrize(
    ("probe_path", "data", "expected"),
    [
        ("/.git/HEAD", b"ref: refs/heads/master", True),
        ("/.git/HEAD", b"a" * 40, True),
        ("/.git/HEAD", SOFT_404, False),
        ("/.env", b"DB_HOST=localhost", True),
        ("/.env", b"<html>DB_HOST=x</html>", False),
        ("/phpinfo.php", b"<title>phpinfo()</title>", True),
        ("/backup.zip", b"PK\x03\x04rest", True),
        ("/backup.zip", SOFT_404, False),
        ("/.DS_Store", b"\x00\x00\x00\x01Bud1rest", True),
    ],
)
def test_content_patterns(probe_path, data, expected):
    probe = next(p for p in sensitive_files.PROBES if p.path == probe_path)
    assert probe.matches(data) is expected

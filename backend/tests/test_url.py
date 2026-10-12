import pytest

from app.utils.url import (
    InvalidTargetError,
    UnsafeTargetError,
    ensure_public_host,
    is_public_ip,
    normalize_url,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "https://example.com/"),
        ("  Example.COM  ", "https://example.com/"),
        ("http://example.com", "http://example.com/"),
        ("https://example.com/sklep?x=1#top", "https://example.com/sklep?x=1"),
        ("https://example.com:8443", "https://example.com:8443/"),
    ],
)
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "ftp://example.com", "javascript:alert(1)", "https://user:pass@example.com", "https://:80"],
)
def test_normalize_url_rejects_invalid(raw):
    with pytest.raises(InvalidTargetError):
        normalize_url(raw)


@pytest.mark.parametrize(
    ("ip", "public"),
    [
        ("8.8.8.8", True),
        ("127.0.0.1", False),
        ("10.0.0.5", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),  # metadane chmury – klasyczny cel SSRF
        ("::1", False),
        ("::ffff:127.0.0.1", False),
        ("2606:4700:4700::1111", True),
    ],
)
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


async def test_ensure_public_host_blocks_localhost():
    with pytest.raises(UnsafeTargetError):
        await ensure_public_host("127.0.0.1")


async def test_ensure_public_host_allows_private_when_enabled():
    assert await ensure_public_host("127.0.0.1", allow_private=True) == ["127.0.0.1"]

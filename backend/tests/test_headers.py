from app.checks.headers import (
    SecurityHeadersCheck,
    check_clickjacking,
    check_content_type_options,
    check_csp,
    check_hsts,
    check_referrer_policy,
)
from app.models import ScanContext, Status

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
}


def test_hsts_missing_fails():
    assert check_hsts({}, is_https=True).status == Status.FAIL


def test_hsts_short_max_age_warns():
    assert check_hsts({"strict-transport-security": "max-age=600"}, True).status == Status.WARN


def test_hsts_not_applicable_on_http():
    assert check_hsts({}, is_https=False).status == Status.INFO


def test_csp_unsafe_inline_warns():
    finding = check_csp({"content-security-policy": "script-src 'self' 'unsafe-inline'"})
    assert finding.status == Status.WARN


def test_clickjacking_accepts_xfo_or_frame_ancestors():
    assert check_clickjacking({"x-frame-options": "DENY"}).status == Status.PASS
    assert check_clickjacking({"content-security-policy": "frame-ancestors 'none'"}).status == Status.PASS
    assert check_clickjacking({"x-frame-options": "ALLOW-FROM x"}).status == Status.FAIL


def test_nosniff():
    assert check_content_type_options({"x-content-type-options": "nosniff"}).status == Status.PASS
    assert check_content_type_options({}).status == Status.FAIL


def test_referrer_policy_uses_last_value():
    assert check_referrer_policy({"referrer-policy": "unsafe-url, no-referrer"}).status == Status.PASS
    assert check_referrer_policy({"referrer-policy": "unsafe-url"}).status == Status.WARN


async def test_check_with_good_headers_has_no_failures():
    ctx = ScanContext(
        target_url="https://example.com/",
        final_url="https://example.com/",
        hostname="example.com",
        headers=GOOD_HEADERS,
    )
    findings = await SecurityHeadersCheck().run(ctx)
    assert len(findings) == 6
    assert all(f.status == Status.PASS for f in findings)

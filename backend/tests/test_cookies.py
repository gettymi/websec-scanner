from app.checks.cookies import (
    CookiesCheck,
    check_http_only,
    check_same_site,
    check_secure,
    parse_cookies,
    parse_set_cookie,
)
from app.models import ScanContext, Severity, Status

GOOD = "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"


def _ctx(cookies: list[str], https: bool = True) -> ScanContext:
    url = "https://example.com/" if https else "http://example.com/"
    return ScanContext(target_url=url, final_url=url, hostname="example.com", set_cookies=cookies)


def test_parse_set_cookie_reads_flags_case_insensitive():
    cookie = parse_set_cookie("ID=1; secure; HTTPONLY; samesite=Strict")
    assert cookie.name == "ID"
    assert cookie.secure and cookie.http_only
    assert cookie.same_site == "strict"


def test_parse_set_cookie_rejects_garbage():
    assert parse_set_cookie("") is None
    assert parse_set_cookie("noequals; Secure") is None


def test_parse_cookies_keeps_last_value_for_same_name():
    cookies = parse_cookies(["a=1", "a=2; Secure"])
    assert len(cookies) == 1
    assert cookies[0].secure


async def test_no_cookies_is_info():
    findings = await CookiesCheck().run(_ctx([]))
    assert [f.status for f in findings] == [Status.INFO]


async def test_good_cookie_passes_everything():
    findings = await CookiesCheck().run(_ctx([GOOD]))
    assert all(f.status == Status.PASS for f in findings)


def test_missing_secure_fails_on_https_only():
    cookies = parse_cookies(["a=1; HttpOnly; SameSite=Lax"])
    assert check_secure(cookies, is_https=True).status == Status.FAIL
    assert check_secure(cookies, is_https=False).status == Status.INFO


def test_missing_httponly_on_session_cookie_fails():
    finding = check_http_only(parse_cookies(["PHPSESSID=x; Secure"]))
    assert finding.status == Status.FAIL
    assert finding.severity == Severity.MEDIUM


def test_missing_httponly_on_other_cookie_warns():
    assert check_http_only(parse_cookies(["theme=dark; Secure"])).status == Status.WARN


def test_samesite_none_without_secure_fails():
    assert check_same_site(parse_cookies(["a=1; SameSite=None"])).status == Status.FAIL


def test_missing_samesite_warns():
    assert check_same_site(parse_cookies(["a=1; Secure"])).status == Status.WARN


def test_evidence_contains_names_but_never_values():
    finding = check_secure(parse_cookies(["sessionid=SECRET_VALUE"]), is_https=True)
    assert "sessionid" in finding.evidence
    assert "SECRET_VALUE" not in finding.evidence

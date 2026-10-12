from datetime import datetime, timedelta, timezone

from app.checks.tls import evaluate_expiry, evaluate_tls_version
from app.models import Severity, Status

NOW = datetime(2026, 10, 12, tzinfo=timezone.utc)


def test_expired_certificate_is_critical():
    finding = evaluate_expiry(NOW - timedelta(days=3), now=NOW)
    assert finding.status == Status.FAIL
    assert finding.severity == Severity.CRITICAL


def test_certificate_expiring_soon():
    assert evaluate_expiry(NOW + timedelta(days=10), now=NOW).severity == Severity.HIGH
    assert evaluate_expiry(NOW + timedelta(days=25), now=NOW).status == Status.WARN


def test_valid_certificate():
    assert evaluate_expiry(NOW + timedelta(days=200), now=NOW).status == Status.PASS


def test_tls_versions():
    assert evaluate_tls_version("TLSv1.3").status == Status.PASS
    assert evaluate_tls_version("TLSv1.2").status == Status.PASS
    assert evaluate_tls_version("TLSv1").status == Status.FAIL
    assert evaluate_tls_version(None).status == Status.FAIL

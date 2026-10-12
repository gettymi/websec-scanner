from app.grading import calculate_score, score_to_grade
from app.models import CheckResult, Finding, Severity, Status


def _result(*findings: tuple[Status, Severity]) -> CheckResult:
    return CheckResult(
        check_id="t",
        name="test",
        findings=[
            Finding(id=f"f{i}", title="t", status=s, severity=sev, description="d")
            for i, (s, sev) in enumerate(findings)
        ],
    )


def test_perfect_score():
    assert calculate_score([_result((Status.PASS, Severity.INFO))]) == 100


def test_penalties_for_fail_and_warn():
    result = _result((Status.FAIL, Severity.MEDIUM), (Status.WARN, Severity.LOW))
    # 100 - 10 (FAIL medium) - 2 (WARN low = 5 // 2)
    assert calculate_score([result]) == 88


def test_critical_caps_score():
    assert calculate_score([_result((Status.FAIL, Severity.CRITICAL))]) <= 40


def test_score_never_negative():
    result = _result(*[(Status.FAIL, Severity.HIGH)] * 10)
    assert calculate_score([result]) == 0


def test_info_and_error_do_not_change_score():
    result = _result((Status.INFO, Severity.INFO), (Status.ERROR, Severity.INFO))
    assert calculate_score([result]) == 100


def test_grades():
    assert score_to_grade(100) == "A"
    assert score_to_grade(90) == "A"
    assert score_to_grade(80) == "B"
    assert score_to_grade(65) == "C"
    assert score_to_grade(50) == "D"
    assert score_to_grade(10) == "F"

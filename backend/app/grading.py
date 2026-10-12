"""Wyliczanie wyniku punktowego (0–100) i oceny A–F."""

from collections.abc import Iterable

from .models import CheckResult, Severity, Status

# Ile punktów odejmujemy za problem o danej wadze (status FAIL).
# Status WARN odejmuje połowę tej wartości.
PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFO: 0,
}

# Próg punktowy -> ocena (od najwyższej)
GRADE_THRESHOLDS: list[tuple[int, str]] = [
    (90, "A"),
    (75, "B"),
    (60, "C"),
    (45, "D"),
    (0, "F"),
]

# Przy problemie krytycznym wynik nie może być wyższy niż ta wartość (ocena F)
CRITICAL_CAP = 40


def calculate_score(results: Iterable[CheckResult]) -> int:
    score = 100
    has_critical = False
    for result in results:
        for finding in result.findings:
            penalty = PENALTIES[finding.severity]
            if finding.status == Status.FAIL:
                score -= penalty
                if finding.severity == Severity.CRITICAL:
                    has_critical = True
            elif finding.status == Status.WARN:
                score -= penalty // 2
    if has_critical:
        score = min(score, CRITICAL_CAP)
    return max(0, min(100, score))


def score_to_grade(score: int) -> str:
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"

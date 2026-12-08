from app.models import CheckResult, CheckStatus, Severity
from app.scoring import calculate_score


def test_all_pass_has_full_score_but_discloses_coverage():
    rows = [CheckResult(check_id="a", status=CheckStatus.PASS, severity=Severity.HIGH)]
    result = calculate_score(rows, eligible_checks=10)
    assert result.score == 100
    assert result.coverage_percent == 10
    assert result.status == "incomplete"


def test_failed_check_reduces_score_proportionally():
    rows = [
        CheckResult(check_id="a", status=CheckStatus.FAIL, severity=Severity.CRITICAL),
        CheckResult(check_id="b", status=CheckStatus.PASS, severity=Severity.LOW),
    ]
    result = calculate_score(rows)
    assert result.score == 5


def test_skipped_is_not_pass():
    rows = [CheckResult(check_id="a", status=CheckStatus.SKIPPED, severity=Severity.HIGH)]
    result = calculate_score(rows)
    assert result.completed_checks == 0
    assert result.status == "incomplete"


def test_errors_count_for_coverage_but_not_score():
    rows = [
        CheckResult(check_id="a", status=CheckStatus.ERROR, severity=Severity.CRITICAL),
        CheckResult(check_id="b", status=CheckStatus.PASS, severity=Severity.LOW),
    ]
    result = calculate_score(rows)
    assert result.completed_checks == 2
    assert result.score == 100

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from app.models import CheckResult, CheckStatus, ScoreBreakdown

WEIGHTS = {"critical": 18, "high": 9, "medium": 4, "low": 1, "info": 0}
COVERAGE_STATUSES = {CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.ERROR}
SCORED_STATUSES = {CheckStatus.PASS, CheckStatus.FAIL}


def calculate_score(results: Iterable[CheckResult], eligible_checks: int | None = None) -> ScoreBreakdown:
    rows = list(results)
    counts = Counter(row.status.value for row in rows)
    coverage_rows = [row for row in rows if row.status in COVERAGE_STATUSES]
    scored_rows = [row for row in rows if row.status in SCORED_STATUSES]
    denominator = max(eligible_checks or len(rows), len(coverage_rows))
    coverage = (len(coverage_rows) / denominator * 100) if denominator else 0.0

    possible = sum(WEIGHTS[row.severity.value] for row in scored_rows)
    failed = sum(WEIGHTS[row.severity.value] for row in scored_rows if row.status == CheckStatus.FAIL)
    score = round(100 * max(0, possible - failed) / possible) if possible else 0

    incomplete = coverage < 80 or denominator == 0 or not scored_rows
    limitations: list[str] = []
    if incomplete:
        limitations.append("Insufficient coverage for a conclusive posture rating.")
    if counts.get(CheckStatus.SKIPPED.value, 0) or counts.get(CheckStatus.NOT_RUN.value, 0):
        limitations.append("Skipped or unrun checks are not treated as passes.")
    if counts.get(CheckStatus.ERROR.value, 0):
        limitations.append("Some checks errored; they count toward coverage but are excluded from score calculation.")
    if not scored_rows:
        limitations.append("No pass/fail checks completed; score is provisional.")

    return ScoreBreakdown(
        score=score, coverage_percent=round(coverage, 1),
        eligible_checks=denominator, completed_checks=len(coverage_rows),
        counts=dict(counts), status="incomplete" if incomplete else "assessed",
        methodology="Score = 100 × (risk weight of passed checks ÷ risk weight of all pass/fail checks). "
        "Errors count toward coverage but are excluded from scoring. Skipped, not-run and not-applicable "
        "checks are excluded. The score is an assessment indicator, not a certification.",
        limitations=limitations,
        details={"failed_risk_weight": failed, "assessed_risk_weight": possible},
    )

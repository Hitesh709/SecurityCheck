from __future__ import annotations

from collections import Counter
from typing import Iterable

from app.models import CheckResult, CheckStatus, ScoreBreakdown

# Penalty points per confirmed failed check. This is a transparent product heuristic,
# not a regulatory rating or guarantee of security.
WEIGHTS = {
    "critical": 18,
    "high": 9,
    "medium": 4,
    "low": 1,
    "info": 0,
}
ELIGIBLE = {CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.ERROR}


def calculate_score(results: Iterable[CheckResult], eligible_checks: int | None = None) -> ScoreBreakdown:
    rows = list(results)
    counts = Counter(row.status.value for row in rows)
    assessed = [row for row in rows if row.status in ELIGIBLE]
    denominator = eligible_checks if eligible_checks is not None else len(rows)

    if denominator < len(assessed):
        denominator = len(assessed)

    coverage = (len(assessed) / denominator * 100) if denominator else 0.0
    penalty = sum(WEIGHTS[row.severity.value] for row in assessed if row.status == CheckStatus.FAIL)
    # Normalize by a full-coverage maximum for the evaluated set, so large catalogues
    # do not automatically lower or inflate the score.
    max_penalty = sum(WEIGHTS[row.severity.value] for row in assessed)
    score = 100 if max_penalty == 0 else round(max(0, 100 * (1 - penalty / max_penalty)))

    incomplete = coverage < 80 or denominator == 0
    limitations = []
    if incomplete:
        limitations.append("Insufficient coverage for a conclusive posture rating.")
    if counts.get(CheckStatus.SKIPPED.value, 0) or counts.get(CheckStatus.NOT_RUN.value, 0):
        limitations.append("Skipped or unrun checks are not treated as passes.")
    if counts.get(CheckStatus.ERROR.value, 0):
        limitations.append("Some checks errored and require investigation.")

    return ScoreBreakdown(
        score=score,
        coverage_percent=round(coverage, 1),
        eligible_checks=denominator,
        completed_checks=len(assessed),
        counts=dict(counts),
        status="incomplete" if incomplete else "assessed",
        methodology="100 minus risk-weighted failed-check penalty divided by the maximum "
        "possible penalty among assessed checks. Errors count toward coverage but are not "
        "asserted as passes. Informational findings carry zero penalty.",
        limitations=limitations,
        details={"total_penalty": penalty, "maximum_assessed_penalty": max_penalty},
    )

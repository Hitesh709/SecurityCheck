from __future__ import annotations

from collections import Counter
from typing import Iterable

from app.models import CheckResult, CheckStatus, ScoreBreakdown

# Transparent severity weights. A score is a posture indicator, not certification.
WEIGHTS = {"critical": 18, "high": 9, "medium": 4, "low": 1, "info": 0}
ELIGIBLE = {CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.ERROR}


def calculate_score(results: Iterable[CheckResult], eligible_checks: int | None = None) -> ScoreBreakdown:
    rows = list(results)
    counts = Counter(row.status.value for row in rows)
    assessed = [row for row in rows if row.status in ELIGIBLE]
    denominator = max(eligible_checks or len(rows), len(assessed))
    coverage = (len(assessed) / denominator * 100) if denominator else 0.0

    # Give every tested check a fixed risk budget. Failures consume that budget;
    # passing checks retain it. This makes the score meaningful across scan sizes.
    earned = sum(
        WEIGHTS[row.severity.value]
        for row in assessed
        if row.status == CheckStatus.PASS
    )
    possible = sum(WEIGHTS[row.severity.value] for row in assessed)
    failed = sum(
        WEIGHTS[row.severity.value]
        for row in assessed
        if row.status == CheckStatus.FAIL
    )
    score = 100 if possible == 0 else round(100 * max(0, possible - failed) / possible)

    incomplete = coverage < 80 or denominator == 0
    limitations: list[str] = []
    if incomplete:
        limitations.append("Insufficient coverage for a conclusive posture rating.")
    if counts.get(CheckStatus.SKIPPED.value, 0) or counts.get(CheckStatus.NOT_RUN.value, 0):
        limitations.append("Skipped or unrun checks are not treated as passes.")
    if counts.get(CheckStatus.ERROR.value, 0):
        limitations.append("Some checks errored; they count toward coverage but are not treated as passes.")
    if possible == 0:
        limitations.append("No risk-weighted check completed; score is provisional.")

    return ScoreBreakdown(
        score=score,
        coverage_percent=round(coverage, 1),
        eligible_checks=denominator,
        completed_checks=len(assessed),
        counts=dict(counts),
        status="incomplete" if incomplete else "assessed",
        methodology="The score is 100 multiplied by (assessed risk weight minus failed risk weight) "
        "divided by assessed risk weight. Only completed applicable checks contribute. "
        "Errors count toward coverage but are not asserted as passes. Informational checks have zero weight.",
        limitations=limitations,
        details={"failed_risk_weight": failed, "passing_risk_weight": earned, "assessed_risk_weight": possible},
    )

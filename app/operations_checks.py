from __future__ import annotations

import re

from app.models import CheckResult, CheckStatus, Severity

_RULES = [
    (
        "OPS-093",
        "Debug logging or debug mode enabled",
        Severity.MEDIUM,
        re.compile(
            r"""(?im)^\s*(?:DEBUG\s*[:=]\s*(?:true|1|yes)|LOG_LEVEL\s*[:=]\s*["']?DEBUG\b|debug\s*=\s*True)"""
        ),
    ),
    (
        "OPS-094",
        "Sensitive value referenced in a log statement",
        Severity.HIGH,
        re.compile(
            r"(?im)^.*(?:logger(?:\.\w+)*|logging(?:\.\w+)*|log|print)\s*\([^\n]*(?:password|passwd|secret|token|authorization|api[_-]?key|aadhaar|pan)"
        ),
    ),
    (
        "OPS-095",
        "Full request headers written to logs",
        Severity.HIGH,
        re.compile(
            r"(?im)^.*(?:logger(?:\.\w+)*|logging(?:\.\w+)*|log|print)\s*\([^\n]*(?:request\.headers|headers\.items\(|dict\(headers\))"
        ),
    ),
    (
        "OPS-096",
        "Audit logging explicitly disabled",
        Severity.HIGH,
        re.compile(
            r"(?im)^\s*(?:audit(?:_logging|_log)?(?:_enabled)?|enable_audit_log)\s*[:=]\s*(?:false|0|no|disabled)\b"
        ),
    ),
    (
        "OPS-097",
        "Security alerting explicitly disabled",
        Severity.MEDIUM,
        re.compile(
            r"(?im)^\s*(?:security_alerts_enabled|security_alerting|alerts_enabled)\s*[:=]\s*(?:false|0|no|disabled)\b"
        ),
    ),
    (
        "OPS-098",
        "Log retention disabled or set to zero",
        Severity.MEDIUM,
        re.compile(
            r"(?im)^\s*(?:log_retention_days|logs_retention_days|retention_days)\s*[:=]\s*(?:0|false|none|disabled)\b"
        ),
    ),
    (
        "OPS-099",
        "Monitoring or metrics explicitly disabled",
        Severity.LOW,
        re.compile(
            r"(?im)^\s*(?:metrics_enabled|monitoring_enabled|telemetry_enabled)\s*[:=]\s*(?:false|0|no|disabled)\b"
        ),
    ),
    (
        "OPS-100",
        "Verbose error or stack-trace exposure enabled",
        Severity.HIGH,
        re.compile(
            r"(?im)^\s*(?:expose_stacktrace|show_stacktrace|show_errors|include_error_details)\s*[:=]\s*(?:true|1|yes)\b"
        ),
    ),
]


def analyze_operations_config(content: str) -> list[CheckResult]:
    """Inspect supplied operational config/source text; never execute or retain it."""
    if not content.strip():
        raise ValueError("Configuration content must not be empty.")
    if len(content) > 200_000:
        raise ValueError("Configuration content exceeds 200,000 characters.")

    lines = content.splitlines()
    results: list[CheckResult] = []
    for check_id, _title, severity, pattern in _RULES:
        matches = [str(index) for index, line in enumerate(lines, start=1) if pattern.search(line)]
        failed = bool(matches)
        results.append(
            CheckResult(
                check_id=check_id,
                status=CheckStatus.FAIL if failed else CheckStatus.PASS,
                severity=severity,
                evidence=(
                    "Potential indicator on line(s): " + ", ".join(matches)
                    if failed
                    else "No matching indicator found in supplied text."
                ),
                remediation=(
                    "Review the relevant operational configuration and ensure secure logging, "
                    "auditing, alerting, retention, and error handling."
                ),
                confidence=0.65 if failed else 0.4,
            )
        )
    return results

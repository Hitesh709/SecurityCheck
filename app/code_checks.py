from __future__ import annotations

import re

from app.models import CheckResult, CheckStatus, Severity

MAX_SOURCE_CHARS = 200_000

_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    (
        "CODE-053", "Possible hard-coded credential", Severity.HIGH,
        re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['"][^'"]{8,}['"]"""),
        "Move credentials to a secret manager or protected environment configuration.",
    ),
    (
        "CODE-054", "TLS certificate verification disabled", Severity.HIGH,
        re.compile(r"""(?i)\b(?:verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False)\b"""),
        "Keep certificate and hostname verification enabled.",
    ),
    (
        "CODE-055", "Dynamic code execution primitive", Severity.MEDIUM,
        re.compile(r"""\b(?:eval|exec)\s*\("""),
        "Avoid evaluating dynamically supplied code; use constrained parsers or explicit dispatch.",
    ),
    (
        "CODE-056", "Shell command execution pattern", Severity.HIGH,
        re.compile(r"""(?i)(?:\bshell\s*=\s*True\b|\bos\.system\s*\()"""),
        "Prefer argument arrays with shell execution disabled and validate inputs.",
    ),
    (
        "CODE-057", "Potentially unsafe deserialization", Severity.HIGH,
        re.compile(r"""(?i)(?:\bpickle\.(?:loads|load)\s*\(|\byaml\.load\s*\()"""),
        "Do not deserialize untrusted data with unsafe loaders; use safe, constrained formats.",
    ),
    (
        "CODE-058", "Potential SQL string interpolation", Severity.MEDIUM,
        re.compile(r"""(?i)(?:\bexecute\s*\(\s*f['"]|\bexecute\s*\([^\n]*\s%\s*|\bexecute\s*\([^\n]*\.format\s*\()"""),
        "Use parameterized SQL queries instead of constructing SQL with string interpolation.",
    ),
    (
        "CODE-059", "Weak cryptographic hash primitive", Severity.MEDIUM,
        re.compile(r"""\b(?:hashlib\.)?(?:md5|sha1)\s*\("""),
        "Use a modern cryptographic hash such as SHA-256 for integrity; use a password-hashing KDF for passwords.",
    ),
    (
        "CODE-060", "Debug mode enabled in source", Severity.LOW,
        re.compile(r"""(?i)\bdebug\s*=\s*True\b"""),
        "Disable debug mode in production and control it through environment-specific configuration.",
    ),
]


def analyze_source(source: str) -> list[CheckResult]:
    """Run bounded, regex-only source heuristics. Never execute or import supplied code."""
    if len(source) > MAX_SOURCE_CHARS:
        raise ValueError(f"Source exceeds the {MAX_SOURCE_CHARS}-character analysis limit.")

    lines = source.splitlines()
    results: list[CheckResult] = []
    for check_id, _title, severity, pattern, remediation in _RULES:
        matches = [
            number for number, line in enumerate(lines, start=1)
            if pattern.search(line)
        ]
        results.append(
            CheckResult(
                check_id=check_id,
                status=CheckStatus.FAIL if matches else CheckStatus.PASS,
                severity=severity,
                evidence=(
                    f"Pattern matched on line(s): {', '.join(map(str, matches[:20]))}."
                    if matches else "No matching pattern found in supplied source."
                ),
                remediation=remediation,
                confidence=0.55 if matches else 0.4,
            )
        )
    return results

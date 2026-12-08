from __future__ import annotations

import re

from app.models import CheckResult, CheckStatus, Severity

MAX_PRIVACY_CHARS = 200_000

_RULES = {
    "PRIV-085": ("Email address exposure", Severity.MEDIUM, "Avoid exposing personal email addresses in public responses or logs; redact or minimize them where possible."),
    "PRIV-086": ("Phone number exposure", Severity.MEDIUM, "Avoid exposing personal phone numbers; redact or minimize them in public responses and logs."),
    "PRIV-087": ("Aadhaar-like identifier exposure", Severity.HIGH, "Do not expose Aadhaar numbers; mask identifiers and restrict access to authorized workflows."),
    "PRIV-088": ("PAN-like identifier exposure", Severity.HIGH, "Do not expose PAN identifiers in public responses or logs; mask and restrict access."),
    "PRIV-089": ("JWT-like token exposure", Severity.HIGH, "Never publish bearer tokens; revoke exposed tokens and move secrets to protected server-side storage."),
    "PRIV-090": ("Private key material exposure", Severity.CRITICAL, "Treat private key material as compromised; rotate the key and remove it from exposed content and history."),
    "PRIV-091": ("Sensitive personal-data field names", Severity.MEDIUM, "Review whether sensitive fields are necessary; minimize, mask, and enforce access controls on personal data."),
    "PRIV-092": ("Payment-card number exposure", Severity.CRITICAL, "Do not expose full payment-card numbers; remove them from logs and responses and follow applicable payment-data controls."),
}

_PATTERNS = {
    "PRIV-085": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    "PRIV-086": re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)"),
    "PRIV-087": re.compile(r"(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?!\d)"),
    "PRIV-088": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE),
    "PRIV-089": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "PRIV-090": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "PRIV-091": re.compile(r"""(?i)["']?(?:aadhaar|pan_number|phone_number|email_address|date_of_birth|dob|passport_number)["']?\s*[:=]"""),
    "PRIV-092": re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
}


def _luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _matches(check_id: str, content: str) -> list[int]:
    pattern = _PATTERNS[check_id]
    found: list[int] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        candidates = pattern.findall(line)
        if check_id == "PRIV-092":
            candidates = [value for value in candidates if _luhn_valid(value)]
        if candidates:
            found.append(line_number)
    return found


def analyze_privacy_content(content: str) -> list[CheckResult]:
    """Find common PII/token patterns in supplied text without returning matched values."""
    if len(content) > MAX_PRIVACY_CHARS:
        raise ValueError(f"Privacy analysis input exceeds the {MAX_PRIVACY_CHARS}-character limit.")

    results: list[CheckResult] = []
    for check_id, (title, severity, remediation) in _RULES.items():
        lines = _matches(check_id, content)
        if lines:
            evidence = f"Potential match on line(s): {', '.join(map(str, lines[:20]))}; matched values are redacted."
            status = CheckStatus.FAIL
            confidence = 0.65
        else:
            evidence = "No matching pattern found in the supplied text."
            status = CheckStatus.PASS
            confidence = 0.4
        results.append(CheckResult(
            check_id=check_id,
            status=status,
            severity=severity,
            evidence=evidence,
            remediation=remediation,
            confidence=confidence,
        ))
    return results

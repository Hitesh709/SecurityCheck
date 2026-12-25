from __future__ import annotations

import re

from app.models import CheckResult, CheckStatus, Severity


def _result(check_id: str, status: CheckStatus, severity: Severity, evidence: str, remediation: str, confidence: float = 0.7) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=status,
        severity=severity,
        evidence=evidence,
        remediation=remediation,
        confidence=confidence,
    )


def analyze_email_dns(domain: str, dns_records: str, email_headers: str = "") -> list[CheckResult]:
    """Analyze user-supplied DNS output and mail headers; performs no DNS or SMTP requests."""
    domain = domain.strip().rstrip(".").lower()
    if not domain or len(domain) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", domain):
        raise ValueError("Provide a valid ASCII domain name.")
    if not dns_records.strip():
        raise ValueError("DNS record content must not be empty.")
    if len(dns_records) > 200_000 or len(email_headers) > 200_000:
        raise ValueError("Input exceeds 200,000 characters.")

    lines = dns_records.splitlines()
    spf = [line for line in lines if re.search(r"(?i)\bv=spf1\b", line)]
    dmarc = [line for line in lines if re.search(r"(?i)\bv=dmarc1\b", line)]
    dkim = [line for line in lines if "_domainkey" in line.lower() and re.search(r"(?i)\bv=dkim1\b", line)]
    mx = [line for line in lines if re.search(r"(?i)\bIN\s+MX\b|^\s*MX\s+", line)]

    results = [
        _result(
            "EMAIL-101",
            CheckStatus.PASS if mx else CheckStatus.FAIL,
            Severity.MEDIUM,
            "At least one MX record appears in the supplied DNS output." if mx else "No MX record found in the supplied DNS output.",
            "Publish the correct MX records for the domain's intended mail provider and verify their targets.",
        ),
        _result(
            "EMAIL-102",
            CheckStatus.PASS if spf else CheckStatus.FAIL,
            Severity.HIGH,
            "An SPF record appears in the supplied DNS output." if spf else "No SPF record found in the supplied DNS output.",
            "Publish one SPF TXT record at the domain's DNS owner, listing only authorized sending services.",
        ),
        _result(
            "EMAIL-103",
            CheckStatus.FAIL if len(spf) > 1 else CheckStatus.PASS,
            Severity.HIGH,
            f"{len(spf)} SPF record(s) found; receivers expect a single SPF policy." if len(spf) > 1 else "Zero or one SPF record found.",
            "Merge authorized senders into a single SPF record; multiple SPF records can cause PermError.",
        ),
        _result(
            "EMAIL-104",
            CheckStatus.FAIL if spf and re.search(r"""(?i)(?:^|[\s"'])[+?]all(?:[\s"';]|$)""", " ".join(spf)) else CheckStatus.PASS,
            Severity.HIGH,
            "SPF uses a permissive +all or ?all mechanism." if spf and re.search(r"(?i)(?:^|\s)[+?]all(?:\s|$)", " ".join(spf)) else "No permissive SPF +all or ?all mechanism detected.",
            CheckStatus.FAIL if spf and re.search(r"""(?i)(?:^|[\s"'])[+?]all(?:[\s"';]|$)""", " ".join(spf)) else CheckStatus.PASS,
        ),
        _result(
            "EMAIL-105",
            CheckStatus.PASS if dmarc else CheckStatus.FAIL,
            Severity.HIGH,
            "A DMARC record appears in the supplied DNS output." if dmarc else "No DMARC record found in the supplied DNS output.",
            "Publish a DMARC TXT record at _dmarc.<domain> and validate reporting before enforcing policy.",
        ),
        _result(
            "EMAIL-106",
            CheckStatus.FAIL if dmarc and re.search(r"""(?i)(?:^|[;\s"'])p\s*=\s*none(?:[;\s"']|$)""", " ".join(dmarc)) else CheckStatus.PASS,
            Severity.MEDIUM,
            "DMARC policy is p=none (monitoring only)." if dmarc and re.search(r"(?i)(?:^|[;\s])p\s*=\s*none(?:[;\s]|$)", " ".join(dmarc)) else "No p=none DMARC policy detected.",
            CheckStatus.FAIL if dmarc and re.search(r"""(?i)(?:^|[;\s"'])p\s*=\s*none(?:[;\s"']|$)""", " ".join(dmarc)) else CheckStatus.PASS,
        ),
        _result(
            "EMAIL-107",
            CheckStatus.PASS if dkim else CheckStatus.FAIL,
            Severity.HIGH,
            "At least one DKIM selector record appears in the supplied DNS output." if dkim else "No DKIM selector TXT record found in the supplied DNS output.",
            "Publish DKIM public-key TXT records for every active sending service and rotate keys according to provider guidance.",
        ),
    ]

    if email_headers.strip():
        auth_lines = [line for line in email_headers.splitlines() if re.search(r"(?i)^\s*Authentication-Results\s*:", line)]
        failures = bool(auth_lines and re.search(r"(?i)\b(?:spf|dkim|dmarc)=\s*(?:fail|softfail|permerror|temperror|none)\b", " ".join(auth_lines)))
        results.append(_result(
            "EMAIL-108",
            CheckStatus.FAIL if failures else CheckStatus.PASS if auth_lines else CheckStatus.NOT_APPLICABLE,
            Severity.HIGH,
            "Authentication-Results reports a failed, missing, or indeterminate SPF/DKIM/DMARC result." if failures else "Authentication-Results header found with no listed failure result." if auth_lines else "No Authentication-Results header supplied; this check was not evaluated.",
            "Inspect the receiving system's Authentication-Results, align From with SPF/DKIM identities, and correct the failing sender configuration.",
            0.75 if auth_lines else 0.0,
        ))
    else:
        results.append(_result(
            "EMAIL-108", CheckStatus.NOT_APPLICABLE, Severity.HIGH,
            "No email headers supplied; message authentication results were not evaluated.",
            "Provide sanitized Authentication-Results headers from a representative message to evaluate SPF, DKIM, and DMARC outcomes.",
            0.0,
        ))
    return results

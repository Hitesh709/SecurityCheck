from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_SSRF_CHARS = 200_000
_SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}
_RULES = {
    "SSRF-149": ("User-controlled URL passed to server-side fetch", Severity.CRITICAL, "Avoid fetching arbitrary user URLs; use strict allowlists and purpose-specific destinations."),
    "SSRF-150": ("URL validation may rely on string-prefix checks", Severity.HIGH, "Parse URLs structurally and validate scheme, hostname, port, and resolved addresses; reject deceptive suffixes and userinfo."),
    "SSRF-151": ("Private or loopback destination may not be blocked", Severity.CRITICAL, "Block loopback, private, link-local, multicast, reserved, and metadata-service IP ranges at every resolution and connection."),
    "SSRF-152": ("Redirects may bypass destination validation", Severity.HIGH, "Disable redirects for server-side fetches or revalidate every redirect hop and destination."),
    "SSRF-153": ("DNS resolution may allow rebinding between validation and connect", Severity.CRITICAL, "Resolve once under controlled DNS, validate every address, and pin the vetted address to the actual connection."),
    "SSRF-154": ("Non-HTTP URL schemes may be accepted by fetcher", Severity.HIGH, "Allow only required schemes such as HTTPS; reject file, ftp, gopher, and custom schemes."),
    "SSRF-155": ("Unbounded server-side response may exhaust resources", Severity.HIGH, "Set connect/read timeouts, response-byte caps, redirect caps, and cancellation."),
    "SSRF-156": ("Proxy or metadata endpoint access may be user-selectable", Severity.HIGH, "Keep proxy settings server-controlled and block cloud metadata endpoints and internal service names."),
}

def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _, severity, remediation = _RULES[check_id]
    return CheckResult(check_id=check_id, status=status, severity=severity, evidence=evidence, remediation=remediation, confidence=0.6 if status == CheckStatus.FAIL else 0.35)

def analyze_ssrf_config(filename: str, content: str) -> list[CheckResult]:
    """Bounded passive source/config text heuristics; never performs URL requests."""
    if len(content) > MAX_SSRF_CHARS:
        raise ValueError(f"SSRF input exceeds the {MAX_SSRF_CHARS}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _SUPPORTED:
        raise ValueError("Unsupported file type for SSRF analysis.")
    if not content.strip():
        raise ValueError("SSRF input must not be empty.")
    hits: dict[str, list[int]] = {key: [] for key in _RULES}
    for n, line in enumerate(content.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "//", ";", "*")):
            continue
        low = line.lower()
        if re.search(r"(requests\.(get|post|put|delete|head)|httpx\.(get|post|put|delete)|urlopen|fetch\(|axios\.)", low) and re.search(r"(request\.|user.?input|payload|query|params|url)", low):
            hits["SSRF-149"].append(n)
        if re.search(r"(startswith\(|\.endswith\(| in .*url|url.*==)", low) and re.search(r"(https?://|host|domain|url)", low):
            hits["SSRF-150"].append(n)
        if re.search(r"(allow.?private|block.?private|localhost|127\.0\.0\.1|169\.254|10\.0\.0\.0|192\.168)", low) and re.search(r"(false|disabled|off|skip|allow)", low):
            hits["SSRF-151"].append(n)
        if re.search(r"(allow_redirects|follow_redirects|redirect)", low) and re.search(r"(true|enabled|follow)", low) and not re.search(r"(validate|recheck|limit)", low):
            hits["SSRF-152"].append(n)
        if re.search(r"(resolve|dns|hostname)", low) and re.search(r"(validate|check|lookup)", low) and re.search(r"(request|connect|fetch|url)", low):
            hits["SSRF-153"].append(n)
        if re.search(r"(file://|ftp://|gopher://|scheme.*\*|allow.?all.?scheme)", low):
            hits["SSRF-154"].append(n)
        if re.search(r"(timeout|response.?size|max.?bytes|content.?length)", low) and re.search(r"(none|unlimited|infinite|0|false)", low):
            hits["SSRF-155"].append(n)
        if re.search(r"(proxy|metadata|169\.254\.169\.254|instance.?metadata)", low) and re.search(r"(request|input|user|url|allow.?all)", low):
            hits["SSRF-156"].append(n)
    return [
        _result(k, CheckStatus.FAIL if hits[k] else CheckStatus.PASS,
            f"Potential risky pattern on line(s): {', '.join(map(str, sorted(set(hits[k]))[:20]))}." if hits[k]
            else "No matching risky pattern found; this does not prove SSRF protections are complete.")
        for k in _RULES
    ]

from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_RATE_CHARS = 200_000
_SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}
_RULES = {
    "RATE-141": ("Rate limit appears disabled or absent", Severity.HIGH, "Apply server-side per-user and per-IP throttles to sensitive and expensive routes; return 429 with Retry-After."),
    "RATE-142": ("Authentication or OTP endpoint may lack throttling", Severity.CRITICAL, "Throttle login, OTP, password reset, and recovery flows; add progressive delay and abuse monitoring."),
    "RATE-143": ("Unbounded request or upload size", Severity.HIGH, "Set request-body, upload, and decompression limits at app and gateway layers."),
    "RATE-144": ("Expensive operation may lack concurrency or timeout limits", Severity.HIGH, "Bound concurrency, execution time, queue depth, and cancellation for costly handlers."),
    "RATE-145": ("Pagination or batch operation may allow unbounded results", Severity.MEDIUM, "Enforce maximum page size and batch cardinality server-side; reject oversized requests."),
    "RATE-146": ("Resource-intensive parser or regex may risk exhaustion", Severity.HIGH, "Use safe parsers, bounded input, linear-time patterns, and execution budgets."),
    "RATE-147": ("Retry behavior may amplify load", Severity.MEDIUM, "Use capped exponential backoff with jitter, retry budgets, and circuit breakers."),
    "RATE-148": ("Rate limiting may trust spoofable client IP headers", Severity.HIGH, "Derive client IP only from configured trusted proxies; do not trust arbitrary forwarded headers."),
}

def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _, severity, remediation = _RULES[check_id]
    return CheckResult(check_id=check_id, status=status, severity=severity, evidence=evidence, remediation=remediation, confidence=0.6 if status == CheckStatus.FAIL else 0.35)

def analyze_rate_limit_config(filename: str, content: str) -> list[CheckResult]:
    """Bounded, non-executing static heuristics for rate limiting and resource abuse controls."""
    if len(content) > MAX_RATE_CHARS:
        raise ValueError(f"Rate-limit input exceeds the {MAX_RATE_CHARS}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _SUPPORTED:
        raise ValueError("Unsupported file type for rate-limit and resource-abuse analysis.")
    if not content.strip():
        raise ValueError("Rate-limit input must not be empty.")
    lines = content.splitlines()
    hits: dict[str, list[int]] = {key: [] for key in _RULES}
    for n, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith(("#", "//", ";", "*")):
            continue
        low = line.lower()
        if re.search(r"(rate.?limit|throttl|limiter).*(false|disabled|off|none|0)", low):
            hits["RATE-141"].append(n)
        if re.search(r"(login|signin|sign.?in|otp|password.?reset|recover).*(route|endpoint|path|post|handler)", low) and not re.search(r"(rate.?limit|throttl|limiter|slowapi|limit_req)", low):
            hits["RATE-142"].append(n)
        if re.search(r"(max.?body|max.?upload|content.?length|request.?size|body.?limit)", low) and re.search(r"(none|unlimited|infinite|0|false)", low):
            hits["RATE-143"].append(n)
        if re.search(r"(timeout|concurrency|workers?|queue.?size|execution.?limit)", low) and re.search(r"(none|unlimited|infinite|0|false)", low):
            hits["RATE-144"].append(n)
        if re.search(r"(page.?size|batch.?size|limit)", low) and re.search(r"(request\.|query|params|input|client)", low) and not re.search(r"(max.?|cap|clamp|<=|min\()", low):
            hits["RATE-145"].append(n)
        if re.search(r"(re\.compile|regex|regexp|yaml\.load|json\.loads|parse\()", low) and re.search(r"(request|input|payload|body|content)", low) and not re.search(r"(max.?size|limit|bounded|safe)", low):
            hits["RATE-146"].append(n)
        if re.search(r"(retry|backoff)", low) and re.search(r"(infinite|unbounded|forever|while\s+true)", low):
            hits["RATE-147"].append(n)
        if re.search(r"(x-forwarded-for|forwarded|client.?ip)", low) and re.search(r"(request|header|headers)", low) and not re.search(r"(trusted.?proxy|proxy.?allowlist|validated)", low):
            hits["RATE-148"].append(n)
    return [_result(k, CheckStatus.FAIL if hits[k] else CheckStatus.PASS,
        f"Potential risky configuration pattern on line(s): {', '.join(map(str, sorted(set(hits[k]))[:20]))}." if hits[k]
        else "No matching risky pattern found; this does not prove abuse protection is sufficient.")
        for k in _RULES]

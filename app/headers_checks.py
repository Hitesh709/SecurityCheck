from __future__ import annotations

import re

from app.models import CheckResult, CheckStatus, Severity

_LIMIT = 200_000
_RULES = {
    "HDR-173": ("Content-Security-Policy may be absent or unsafe", Severity.HIGH, "Define a restrictive CSP and avoid unsafe directives."),
    "HDR-174": ("HSTS may be missing or too weak", Severity.HIGH, "Enable HSTS on HTTPS responses with an appropriate max-age."),
    "HDR-175": ("Clickjacking frame policy may be missing", Severity.MEDIUM, "Use CSP frame-ancestors and/or X-Frame-Options appropriate to the product."),
    "HDR-176": ("MIME sniffing protection may be missing", Severity.MEDIUM, "Set X-Content-Type-Options: nosniff and correct content types."),
    "HDR-177": ("Referrer policy may leak URL information", Severity.MEDIUM, "Set a deliberate Referrer-Policy such as strict-origin-when-cross-origin."),
    "HDR-178": ("Permissions policy may leave browser features broadly enabled", Severity.MEDIUM, "Restrict camera, microphone, geolocation, and other browser features."),
    "HDR-179": ("Sensitive response may be publicly cacheable", Severity.HIGH, "Use private/no-store caching for authenticated or sensitive responses."),
    "HDR-180": ("Mixed-content or insecure resource URL indicator", Severity.HIGH, "Serve application resources over HTTPS and avoid insecure HTTP URLs in production pages."),
}
_PATTERNS = {
    "HDR-173": r"(content-security-policy.{0,20}(unsafe-inline|unsafe-eval|\*)|csp\s*=\s*(none|disabled|off))",
    "HDR-174": r"(strict-transport-security.{0,30}(max-age\s*=\s*0|disabled|off)|hsts\s*=\s*(false|0))",
    "HDR-175": r"(x-frame-options\s*=\s*(allowall|none|disabled)|frame-ancestors\s+\*)",
    "HDR-176": r"(x-content-type-options\s*=\s*(false|off|none)|nosniff\s*=\s*false)",
    "HDR-177": r"(referrer-policy\s*=\s*(unsafe-url|no-referrer-when-downgrade)|referrerpolicy\s*=\s*unsafe-url)",
    "HDR-178": r"(permissions-policy.{0,60}(\*|allow\s*all)|feature-policy\s*=\s*\*)",
    "HDR-179": r"(cache-control.{0,30}(public|s-maxage).{0,40}(auth|user|private|token|account)|private_response\s*=\s*false)",
    "HDR-180": r"(src|href)\s*=\s*['\"]http://|mixed_content\s*=\s*(true|allow)",
}
def analyze_headers_config(content: str) -> list[CheckResult]:
    if len(content) > _LIMIT:
        raise ValueError(f"Headers input exceeds the {_LIMIT}-character analysis limit.")
    if not content.strip():
        raise ValueError("Headers input must not be empty.")
    lines = content.splitlines()
    out = []
    for cid, pattern in _PATTERNS.items():
        hits = [i for i, line in enumerate(lines, 1) if not line.lstrip().startswith(("#", "//", ";")) and re.search(pattern, line, re.I)]
        _, severity, fix = _RULES[cid]
        out.append(CheckResult(check_id=cid, status=CheckStatus.FAIL if hits else CheckStatus.PASS, severity=severity, evidence=f"Potential indicator on line(s): {', '.join(map(str, hits[:20]))}." if hits else "No matching risky pattern found; inspect actual response headers and page behavior.", remediation=fix, confidence=0.45 if hits else 0.25))
    return out

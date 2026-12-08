from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_AUTH_CHARS = 200_000
_SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".cfg"}
_RULES = {
    "AUTH-125": ("JWT accepts the none algorithm", Severity.CRITICAL, "Reject unsigned JWTs and explicitly allow only the expected, securely configured signing algorithms."),
    "AUTH-126": ("JWT expiration validation disabled or omitted", Severity.HIGH, "Require exp and validate token expiry in the JWT verification path; do not disable expiration checks."),
    "AUTH-127": ("JWT issuer or audience validation disabled", Severity.MEDIUM, "Validate issuer and audience against the expected values when tokens cross trust boundaries."),
    "AUTH-128": ("Possible hard-coded JWT signing secret", Severity.CRITICAL, "Load signing keys from a managed secret store or protected environment; rotate any exposed key."),
    "AUTH-129": ("Weak or plaintext password hashing pattern", Severity.CRITICAL, "Use a password-hashing function designed for passwords, such as Argon2id, scrypt, bcrypt, or PBKDF2 with reviewed parameters."),
    "AUTH-130": ("Session cookie security flags appear disabled", Severity.HIGH, "Set Secure, HttpOnly, and an appropriate SameSite policy on session cookies; verify the effective framework configuration."),
    "AUTH-131": ("Session identifier regeneration appears disabled", Severity.HIGH, "Rotate the session identifier after login and privilege changes to mitigate session fixation."),
    "AUTH-132": ("Session lifetime or idle timeout appears disabled", Severity.MEDIUM, "Configure bounded absolute and idle session expiry, and invalidate sessions on logout and sensitive account events."),
}

def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _title, severity, remediation = _RULES[check_id]
    return CheckResult(
        check_id=check_id,
        status=status,
        severity=severity,
        evidence=evidence,
        remediation=remediation,
        confidence=0.7 if status == CheckStatus.FAIL else 0.4,
    )

def analyze_auth_config(filename: str, content: str) -> list[CheckResult]:
    """Inspect supplied authentication source/config text with bounded regex heuristics only."""
    if len(content) > MAX_AUTH_CHARS:
        raise ValueError(f"Authentication input exceeds the {MAX_AUTH_CHARS}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _SUPPORTED:
        raise ValueError("Supported input is source or configuration text (.py, .js, .ts, .json, .yaml, .yml, .toml, .ini, .env, or .cfg).")
    if not content.strip():
        raise ValueError("Authentication input must not be empty.")

    lines = content.splitlines()
    hits: dict[str, list[int]] = {key: [] for key in _RULES}
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        lower = line.lower()
        if re.search(r"""(?i)(?:algorithm|algorithms|alg)s*[:=]s*['"]?none\b""", line):
            hits["AUTH-125"].append(number)
        if re.search(r"(?i)(?:verify_exp|verify_expiration|validate_exp|require_exp)\s*[:=]\s*(?:false|0|off|no)\b", line) or re.search(r"(?i)(?:options\s*=\s*\{[^}]*verify_exp\s*:\s*false)", line):
            hits["AUTH-126"].append(number)
        if re.search(r"(?i)(?:verify_(?:iss|aud)|validate_(?:issuer|audience))\s*[:=]\s*(?:false|0|off|no)\b", line):
            hits["AUTH-127"].append(number)
        if re.search(r"""(?i)(?:jwt[_-]?(?:secret|key)|secret[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]""", line) and not re.search(r"(?i)(?:getenv|environ|secretmanager|vault|secret_ref|secretref)", line):
            hits["AUTH-128"].append(number)
        if re.search(r"(?i)(?:md5|sha1)\s*\(", line) and re.search(r"(?i)(?:password|passwd|pwd)", line):
            hits["AUTH-129"].append(number)
        if re.search(r"(?i)(?:httponly|http_only|secure|samesite)\s*[:=]\s*(?:false|0|none|off)\b", line) and re.search(r"(?i)(?:cookie|session|httponly|http_only|samesite)", line):
            hits["AUTH-130"].append(number)
        if re.search(r"(?i)(?:session_regenerate|regenerate_session|rotate_session|session\.cycle_key)\s*[:=]\s*(?:false|0|off)|(?:session_fixation_protection)\s*[:=]\s*(?:false|0|off)", line):
            hits["AUTH-131"].append(number)
        if re.search(r"(?i)(?:session_(?:ttl|timeout|expiry|expiration)|idle_timeout|max_age)\s*[:=]\s*(?:0|false|null|none|off)\b", line):
            hits["AUTH-132"].append(number)

    # Missing JWT expiry validation is reported only when the supplied snippet clearly contains
    # a JWT verification call but no visible expiry requirement/validation marker.
    jwt_verify = any(re.search(r"(?i)(?:jwt\.(?:decode|verify)|decode_token|verify_token)", line) for line in lines)
    expiry_marker = any(re.search(r"(?i)\b(?:exp|verify_exp|require_exp|validate_exp)\b", line) for line in lines)
    if jwt_verify and not expiry_marker:
        hits["AUTH-126"].append(next((i for i, line in enumerate(lines, 1) if re.search(r"(?i)(?:jwt\.(?:decode|verify)|decode_token|verify_token)", line)), 1))

    results = []
    for check_id in _RULES:
        numbers = sorted(set(hits[check_id]))
        if numbers:
            evidence = f"Potential authentication configuration issue on line(s): {', '.join(map(str, numbers[:20]))}."
            results.append(_result(check_id, CheckStatus.FAIL, evidence))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching authentication configuration pattern found in supplied text."))
    return results

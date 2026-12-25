from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

_LIMIT = 200_000
_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".sh"}
_RULES = {
    "SECR-157": ("Possible hard-coded credential or API secret", Severity.CRITICAL, "Remove credentials from source; rotate exposed secrets and use a managed secret store."),
    "SECR-158": ("Secret may be exposed in logs or error output", Severity.HIGH, "Redact tokens, passwords, keys, and authorization headers from logs and exceptions."),
    "SECR-159": ("Weak or predictable secret generation", Severity.HIGH, "Generate secrets using a cryptographically secure random generator with adequate entropy."),
    "SECR-160": ("Secret may be stored or transmitted in plaintext", Severity.CRITICAL, "Use encrypted secret storage and TLS; never commit plaintext production secrets."),
    "SECR-161": ("Credential may be included in URL or command arguments", Severity.HIGH, "Avoid credentials in URLs and process arguments; use protected headers or secret files."),
    "SECR-162": ("Secret rotation or revocation control not evident", Severity.MEDIUM, "Define rotation, revocation, expiry, ownership, and incident-response procedures."),
    "SECR-163": ("CI workflow may expose secrets to untrusted pull requests", Severity.CRITICAL, "Do not expose privileged secrets to untrusted PR code; isolate workflows and restrict token permissions."),
    "SECR-164": ("Environment/config secret exposure pattern", Severity.HIGH, "Keep secret-bearing config out of public artifacts and responses; restrict access and redact values."),
}
_PATTERNS = {
    "SECR-157": r"(api[_-]?key|secret|password|token|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
    "SECR-158": r"(log|print|console\.(log|error)|logger\.)[^\n]{0,100}(password|secret|token|authorization|api[_-]?key)",
    "SECR-159": r"(random\.random|math\.random|timestamp.{0,20}(secret|token)|secret.{0,20}(random\.random|math\.random))",
    "SECR-160": r"(plaintext|plain_text|unencrypted).{0,40}(secret|password|token|key)|(secret|password|token).{0,40}(plaintext|plain_text|unencrypted)",
    "SECR-161": r"(https?://[^\s'\"]+:[^\s'\"]+@|curl.{0,80}(-u|--user|password=))",
    "SECR-162": r"(rotation|rotate|revok|expire).{0,30}(false|disabled|never|none|0)|(secret|token|key).{0,30}(no_rotation|never_rotate)",
    "SECR-163": r"(pull_request_target|pull_request).{0,100}(secrets\.|token)|(secrets\.).{0,100}(pull_request|fork)",
    "SECR-164": r"(dotenv|\.env|secret.{0,20}(response|return|serialize)|return.{0,30}(password|token|api[_-]?key))",
}
def analyze_secrets_config(filename: str, content: str) -> list[CheckResult]:
    if len(content) > _LIMIT:
        raise ValueError(f"Secrets input exceeds the {_LIMIT}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _EXT:
        raise ValueError("Unsupported file type for secrets analysis.")
    if not content.strip():
        raise ValueError("Secrets input must not be empty.")
    lines = content.splitlines()
    results = []
    for cid, pattern in _PATTERNS.items():
        hits = [i for i, line in enumerate(lines, 1) if not line.lstrip().startswith(("#", "//", ";")) and re.search(pattern, line, re.IGNORECASE)]
        _, severity, fix = _RULES[cid]
        results.append(CheckResult(check_id=cid, status=CheckStatus.FAIL if hits else CheckStatus.PASS, severity=severity, evidence=f"Potential indicator on line(s): {', '.join(map(str, hits[:20]))}." if hits else "No matching risky pattern found; this does not prove secrets are safe.", remediation=fix, confidence=0.55 if hits else 0.3))
    return results

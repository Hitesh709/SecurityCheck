from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

_LIMIT = 200_000
_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".sh", ".html", ".xml"}
_RULES = {
    "INPUT-181": ("Untrusted input may reach SQL query construction", Severity.CRITICAL, "Use parameterized queries and safe query-builder APIs; never concatenate untrusted values into SQL."),
    "INPUT-182": ("Untrusted input may reach shell command execution", Severity.CRITICAL, "Avoid shell execution; use fixed executables and argument arrays with strict validation."),
    "INPUT-183": ("Untrusted input may reach HTML or script output", Severity.HIGH, "Use context-aware output encoding and safe DOM APIs; avoid raw HTML insertion."),
    "INPUT-184": ("Path input may permit traversal outside intended directory", Severity.HIGH, "Normalize paths, enforce a fixed base directory, and verify the resolved path remains within it."),
    "INPUT-185": ("Deserialization of untrusted data may be unsafe", Severity.CRITICAL, "Use safe data formats and parsers; do not deserialize attacker-controlled object graphs."),
    "INPUT-186": ("Input validation may be missing or permissive", Severity.MEDIUM, "Validate type, length, range, format, and business rules on the server using allowlists."),
    "INPUT-187": ("Regular expression may risk catastrophic backtracking", Severity.HIGH, "Use linear-time regexes, bounded input, or a safe regex engine; avoid nested ambiguous quantifiers."),
    "INPUT-188": ("File upload validation may trust client-provided metadata", Severity.HIGH, "Validate content server-side, enforce size limits, scan files, randomize names, and store outside executable web roots."),
}
_PATTERNS = {
    "INPUT-181": r"(execute\(|raw\(|query\s*\+\s*(request|user|input)|SELECT.{0,40}\+\s*(request|user|input))",
    "INPUT-182": r"(os\.system\(|shell\s*=\s*true|exec\(.*(request|input|user)|subprocess\.(run|call|Popen)\(.*shell\s*=\s*true)",
    "INPUT-183": r"(innerHTML\s*=|dangerouslySetInnerHTML|mark_safe\(|\.html\(.*(request|input|user)|document\.write\()",
    "INPUT-184": r"(\.\./|\.\.\\|path\.join\(.*(request|input|user)|send_file\(.*(request|input|user))",
    "INPUT-185": r"(pickle\.loads?\(|yaml\.load\(|unserialize\(|ObjectInputStream|deserialize\(.*(request|input|user))",
    "INPUT-186": r"(validation\s*=\s*(false|none|off)|validate_input\s*=\s*false|allow_all_input\s*=\s*true)",
    "INPUT-187": r"(\(.*\+\).*\+|\(\[.*\]\+\).*\+|regex.{0,30}(unbounded|catastrophic|backtracking))",
    "INPUT-188": r"(content_type\s*==|filename\.endswith\(|accept\s*\[.*\]|client_mime|trust_file_type)",
}
def analyze_input_validation_config(filename: str, content: str) -> list[CheckResult]:
    if len(content) > _LIMIT:
        raise ValueError(f"Input analysis exceeds the {_LIMIT}-character limit.")
    if PurePath(filename).suffix.lower() not in _EXT:
        raise ValueError("Unsupported file type for input validation analysis.")
    if not content.strip():
        raise ValueError("Input analysis text must not be empty.")
    lines = content.splitlines()
    results = []
    for cid, pattern in _PATTERNS.items():
        hits = [n for n, line in enumerate(lines, 1) if not line.lstrip().startswith(("#", "//", ";")) and re.search(pattern, line, re.I)]
        _, severity, remediation = _RULES[cid]
        results.append(CheckResult(check_id=cid, status=CheckStatus.FAIL if hits else CheckStatus.PASS, severity=severity, evidence=f"Potential indicator on line(s): {', '.join(map(str, hits[:20]))}." if hits else "No matching risky pattern found; this does not prove input handling is safe.", remediation=remediation, confidence=0.55 if hits else 0.3))
    return results

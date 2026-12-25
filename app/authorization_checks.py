from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_AUTHZ_CHARS = 200_000
_SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}
_RULES = {
"AUTHZ-133": ("Privileged route may lack authorization guard", Severity.HIGH, "Require server-side role/permission checks before privileged handlers execute."),
"AUTHZ-134": ("Object lookup may be unscoped to authenticated owner", Severity.HIGH, "Scope object queries to the authenticated principal and authorize every read/write."),
"AUTHZ-135": ("Request-controlled object identifier used directly", Severity.HIGH, "Treat IDs as untrusted and verify the current principal's access to the referenced object."),
"AUTHZ-136": ("Role or privilege assigned from request input", Severity.CRITICAL, "Never accept client-controlled role/admin/privilege fields; assign privileges in trusted server workflows."),
"AUTHZ-137": ("Sensitive operation may precede authorization", Severity.HIGH, "Authenticate and authorize before data access, mutation, or response construction; fail closed."),
"AUTHZ-138": ("Wildcard or permissive role policy detected", Severity.HIGH, "Use explicit least-privilege permissions and deny-by-default policies."),
"AUTHZ-139": ("Tenant boundary may be disabled or omitted", Severity.CRITICAL, "Include authenticated tenant/org scope in every query and mutation; test cross-tenant denial."),
"AUTHZ-140": ("Sensitive handler has no visible access-control marker", Severity.MEDIUM, "Review full handler and middleware for server-enforced auth, role/ownership checks, and negative tests."),
}
def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _, severity, remediation = _RULES[check_id]
    return CheckResult(check_id=check_id, status=status, severity=severity, evidence=evidence, remediation=remediation, confidence=0.65 if status == CheckStatus.FAIL else 0.35)

def analyze_authorization_config(filename: str, content: str) -> list[CheckResult]:
    """Run bounded, non-executing heuristics over supplied authorization source/config."""
    if len(content) > MAX_AUTHZ_CHARS:
        raise ValueError(f"Authorization input exceeds the {MAX_AUTHZ_CHARS}-character analysis limit.")
    if PurePath(filename).suffix.lower() not in _SUPPORTED:
        raise ValueError("Unsupported file type for authorization source/config analysis.")
    if not content.strip():
        raise ValueError("Authorization input must not be empty.")
    lines = content.splitlines()
    hits: dict[str, list[int]] = {key: [] for key in _RULES}
    sensitive = re.compile(r"(?i)(?:admin|superuser|privileged|/users?/|/accounts?/|/orders?/|/payments?/|delete|update|export)")
    guard = re.compile(r"(?i)(?:authorize|authorization|permission|has_role|role_required|require_role|is_admin|current_user|owner_id|tenant_id|org_id|policy|access_control)")
    prior = ""
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";", "*")):
            prior += line + "\n"
            continue
        if sensitive.search(line) and not guard.search(line):
            hits["AUTHZ-133"].append(number); hits["AUTHZ-140"].append(number)
        if re.search(r"(?i)(?:\.get\(|find_by_id|findOne\(|objects\.get\()", line) and re.search(r"(?i)(?:object|record|document|user|order|payment|resource)", line) and not re.search(r"(?i)(?:owner_id|tenant_id|org_id|current_user|authorized|scope)", line):
            hits["AUTHZ-134"].append(number)
        if re.search(r"(?i)(?:request\.(?:args|json|query|params)|params\[|query\[|body\[|req\.(?:body|query|params))", line) and re.search(r"(?i)(?:object_id|resource_id|record_id|user_id|account_id|tenant_id|id)", line):
            hits["AUTHZ-135"].append(number)
        if re.search(r"(?i)(?:role|is_admin|is_superuser|permission|privilege)\s*[:=]\s*(?:request\.|req\.|payload\.|body\.|data\.)", line):
            hits["AUTHZ-136"].append(number)
        if re.search(r"(?i)(?:return\s+(?:data|record|object)|\.delete\(|\.update\(|\.save\(|\.execute\()", line) and not re.search(r"(?i)(?:authorize|permission|has_role|owner_id|tenant_id|current_user)", prior):
            hits["AUTHZ-137"].append(number)
        if re.search(r"(?i)(?:role|permission|policy)\s*(?:\*|all|any|everyone)\s*(?:[:=]|->|=>)", line) or re.search(r"(?i)(?:allow\s*:\s*\[?\s*['\"]?\*|roles?\s*[:=]\s*['\"]?all)", line):
            hits["AUTHZ-138"].append(number)
        if re.search(r"(?i)(?:tenant|organization|org)[_\s-]*(?:scope|filter|check|guard)\s*[:=]\s*(?:false|0|off|none)", line):
            hits["AUTHZ-139"].append(number)
        prior += line + "\n"
    return [_result(k, CheckStatus.FAIL if hits[k] else CheckStatus.PASS,
        f"Potential weakness pattern on line(s): {', '.join(map(str, sorted(set(hits[k]))[:20]))}." if hits[k]
        else "No matching risky pattern found; this does not prove authorization is correct.") for k in _RULES]

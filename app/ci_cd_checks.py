from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_WORKFLOW_CHARS = 200_000

_RULES = {
    "CICD-109": ("Third-party action not pinned to a commit SHA", Severity.MEDIUM, "Pin every action to a reviewed full commit SHA and retain the release version in a comment."),
    "CICD-110": ("Workflow grants write-all permissions", Severity.HIGH, "Use least-privilege workflow or job permissions and grant write access only to required scopes."),
    "CICD-111": ("Privileged pull_request_target trigger", Severity.HIGH, "Avoid checking out or executing untrusted pull-request code in pull_request_target workflows; prefer pull_request."),
    "CICD-112": ("Checkout action persists credentials", Severity.MEDIUM, "Set persist-credentials: false unless later authenticated Git operations are explicitly required."),
    "CICD-113": ("Secret expression interpolated directly in a run script", Severity.HIGH, "Pass secrets through environment variables and quote/validate their use; never interpolate secret expressions into shell source."),
    "CICD-114": ("Untrusted pull-request data interpolated in a run script", Severity.HIGH, "Move untrusted event data into an environment variable and validate it before use; do not interpolate it into shell source."),
    "CICD-115": ("Self-hosted runner used by workflow", Severity.MEDIUM, "Use ephemeral, isolated runners for untrusted workloads and avoid exposing persistent internal infrastructure."),
    "CICD-116": ("Potential secret printed by workflow command", Severity.HIGH, "Remove commands that print secrets or credential-bearing environment variables; mask and rotate any exposed credential."),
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


def analyze_ci_cd_workflow(filename: str, content: str) -> list[CheckResult]:
    """Inspect supplied GitHub Actions workflow YAML; never execute or parse it as code."""
    if len(content) > MAX_WORKFLOW_CHARS:
        raise ValueError(f"Workflow exceeds the {MAX_WORKFLOW_CHARS}-character analysis limit.")
    name = PurePath(filename).name.lower()
    if not (name.endswith((".yml", ".yaml")) and (".github/workflows/" in filename.replace("\\", "/").lower())):
        raise ValueError("Supported input is a YAML file under .github/workflows/.")

    matches: dict[str, list[int]] = {key: [] for key in _RULES}
    lines = content.splitlines()
    in_run = False
    run_indent = 0

    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if re.match(r"^run\\s*:", stripped):
            in_run = True
            run_indent = indent
        elif stripped and not stripped.startswith("#") and indent <= run_indent:
            in_run = False

        action = re.search(r"\\buses\\s*:\\s*[^\\s#]+@([^\\s#]+)", line)
        if action and not re.fullmatch(r"[0-9a-fA-F]{40}", action.group(1)):
            matches["CICD-109"].append(number)
        if re.search(r"(?i)^\\s*permissions\\s*:\\s*write-all\\s*(?:#.*)?$", line):
            matches["CICD-110"].append(number)
        if re.search(r"(?i)^\\s*pull_request_target\\s*:", line):
            matches["CICD-111"].append(number)
        if re.search(r"(?i)^\\s* persist-credentials\\s*:\\s*true\\b|^\\s*persist-credentials\\s*:\\s*true\\b", line):
            matches["CICD-112"].append(number)
        if in_run and re.search(r"\\$\\{\\{\\s*secrets\\.", line, re.I):
            matches["CICD-113"].append(number)
        if in_run and re.search(r"\\$\\{\\{\\s*github\\.event\\.(?:issue\\.(?:title|body)|comment\\.body|pull_request\\.(?:title|body))", line, re.I):
            matches["CICD-114"].append(number)
        if re.search(r"(?i)runs-on\\s*:\\s*.*self-hosted", line):
            matches["CICD-115"].append(number)
        if in_run and re.search(r"(?i)\\b(?:echo|printf)\\b.*(?:\\$\\{\\{\\s*secrets\\.|\\$[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|KEY))", line):
            matches["CICD-116"].append(number)

    results: list[CheckResult] = []
    for check_id in _RULES:
        if matches[check_id]:
            numbers = sorted(set(matches[check_id]))[:20]
            evidence = f"Potential workflow issue on line(s): {', '.join(map(str, numbers))}."
            results.append(_result(check_id, CheckStatus.FAIL, evidence))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching workflow pattern found."))
    return results

from __future__ import annotations

import json
import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_MANIFEST_CHARS = 200_000

_RULES = {
    "DEP-061": ("Unpinned Python dependency", Severity.MEDIUM, "Pin production dependencies to reviewed versions or bounded constraints."),
    "DEP-062": ("Open-ended Python version constraint", Severity.MEDIUM, "Use an upper bound or a reviewed lockfile to make upgrades predictable."),
    "DEP-063": ("Direct URL or VCS dependency", Severity.HIGH, "Prefer reviewed registry releases and verify provenance for direct-source dependencies."),
    "DEP-064": ("Editable Python dependency", Severity.MEDIUM, "Avoid editable installs in production deployments; build and install a reviewed artifact."),
    "DEP-065": ("Insecure HTTP package index", Severity.HIGH, "Use HTTPS package indexes and validate the registry endpoint."),
    "DEP-066": ("Wildcard or latest npm dependency", Severity.MEDIUM, "Pin or constrain dependency versions and commit a reproducible lockfile."),
    "DEP-067": ("npm lifecycle script present", Severity.MEDIUM, "Review install-time scripts and disable unnecessary lifecycle execution in build environments."),
    "DEP-068": ("Direct-source npm dependency", Severity.HIGH, "Review and pin Git, URL, or remote tarball dependencies with verified provenance."),
}


def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _title, severity, remediation = _RULES[check_id]
    return CheckResult(
        check_id=check_id,
        status=status,
        severity=severity,
        evidence=evidence,
        remediation=remediation,
        confidence=0.65 if status == CheckStatus.FAIL else 0.45,
    )


def analyze_manifest(filename: str, content: str) -> list[CheckResult]:
    """Inspect requirements-style text or package.json without installing dependencies."""
    if len(content) > MAX_MANIFEST_CHARS:
        raise ValueError(f"Manifest exceeds the {MAX_MANIFEST_CHARS}-character analysis limit.")

    name = PurePath(filename).name.lower()
    is_python = name in {"requirements.txt", "requirements-dev.txt"} or name.endswith(".requirements")
    is_npm = name == "package.json"
    if not (is_python or is_npm):
        raise ValueError("Supported manifests are requirements*.txt and package.json.")

    findings: dict[str, list[int]] = {key: [] for key in _RULES}
    if is_python:
        for number, raw in enumerate(content.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"(?i)^\s*(?:-e|--editable)\s+", line):
                findings["DEP-064"].append(number)
            if re.match(r"(?i)^\s*(?:--index-url|--extra-index-url)\s+http://", line):
                findings["DEP-065"].append(number)
            if re.search(r"(?i)(?:git\+|https?://|file://)", line):
                findings["DEP-063"].append(number)
            if line.startswith("-"):
                continue
            requirement = re.split(r"\s+#", line, maxsplit=1)[0]
            if "@" in requirement or re.search(r"(?i)(?:git\+|https?://|file://)", requirement):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", requirement)
            if not match:
                continue
            spec = match.group(2).strip()
            if not spec:
                findings["DEP-061"].append(number)
            elif re.search(r"(?:>=|>|~=)", spec) and not re.search(r",\s*(?:<|<=)", spec):
                findings["DEP-062"].append(number)

    if is_npm:
        try:
            package = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid package.json: {exc.msg}.") from exc
        if not isinstance(package, dict):
            raise ValueError("package.json must contain a JSON object.")
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = package.get(section, {})
            if not isinstance(deps, dict):
                continue
            for dep_name, version in deps.items():
                if not isinstance(version, str):
                    continue
                if version.strip().lower() in {"*", "latest"}:
                    findings["DEP-066"].append(1)
                if re.search(r"(?i)(?:^git\+|^github:|^https?://|\.tgz$)", version.strip()):
                    findings["DEP-068"].append(1)
        scripts = package.get("scripts", {})
        if isinstance(scripts, dict):
            for script in ("preinstall", "install", "postinstall", "prepare"):
                if script in scripts:
                    findings["DEP-067"].append(1)

    applicable = {
        key: (is_python if key in {"DEP-061", "DEP-062", "DEP-063", "DEP-064", "DEP-065"} else is_npm)
        for key in _RULES
    }
    results = []
    for check_id in _RULES:
        if not applicable[check_id]:
            results.append(_result(check_id, CheckStatus.NOT_APPLICABLE, "Not applicable to this manifest type."))
        elif findings[check_id]:
            lines = sorted(set(findings[check_id]))[:20]
            results.append(_result(check_id, CheckStatus.FAIL, f"Potential issue found at line(s): {', '.join(map(str, lines))}."))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching dependency pattern found."))
    return results

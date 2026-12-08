from __future__ import annotations

import re
from pathlib import PurePath

from app.models import CheckResult, CheckStatus, Severity

MAX_CONFIG_CHARS = 200_000

_RULES = {
    "CLOUD-069": ("Privileged container enabled", Severity.HIGH, "Do not run containers in privileged mode; grant only required capabilities."),
    "CLOUD-070": ("Container may run as root", Severity.MEDIUM, "Set an explicit non-root USER in the Dockerfile."),
    "CLOUD-071": ("Mutable latest container image tag", Severity.MEDIUM, "Pin base images to reviewed immutable tags or digests."),
    "CLOUD-072": ("Possible secret in container build configuration", Severity.HIGH, "Do not place secrets in Docker ARG or ENV; use the platform secret mechanism at runtime."),
    "CLOUD-073": ("World-accessible cloud ingress rule", Severity.HIGH, "Restrict ingress CIDRs and exposed ports to the minimum required trusted sources."),
    "CLOUD-074": ("Privileged Kubernetes container security context", Severity.HIGH, "Set privileged: false and remove unnecessary privilege escalation."),
    "CLOUD-075": ("Kubernetes hostPath volume", Severity.HIGH, "Avoid hostPath where possible; use scoped persistent volumes or managed storage."),
    "CLOUD-076": ("Kubernetes workload may run as root", Severity.MEDIUM, "Set runAsNonRoot: true and use a non-zero runAsUser."),
}


def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _title, severity, remediation = _RULES[check_id]
    return CheckResult(
        check_id=check_id,
        status=status,
        severity=severity,
        evidence=evidence,
        remediation=remediation,
        confidence=0.6 if status == CheckStatus.FAIL else 0.4,
    )


def analyze_cloud_config(filename: str, content: str) -> list[CheckResult]:
    """Run bounded line-pattern checks on Dockerfile, Terraform, or Kubernetes YAML."""
    if len(content) > MAX_CONFIG_CHARS:
        raise ValueError(f"Configuration exceeds the {MAX_CONFIG_CHARS}-character analysis limit.")

    name = PurePath(filename).name.lower()
    is_docker = name == "dockerfile" or name.startswith("dockerfile.")
    is_terraform = name.endswith(".tf")
    is_kubernetes = name.endswith((".yaml", ".yml"))
    if not (is_docker or is_terraform or is_kubernetes):
        raise ValueError("Supported files are Dockerfile, Terraform .tf, and Kubernetes .yaml/.yml.")

    lines = content.splitlines()
    matches: dict[str, list[int]] = {key: [] for key in _RULES}

    if is_docker:
        for number, line in enumerate(lines, start=1):
            stripped = line.strip()
            if re.search(r"(?i)^\s*privileged\s*[:=]\s*true\b", stripped):
                matches["CLOUD-069"].append(number)
            if re.match(r"(?i)^\s*FROM\s+\S+:latest(?:\s|$)", stripped):
                matches["CLOUD-071"].append(number)
            if re.match(r"(?i)^\s*(?:ARG|ENV)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_KEY)\w*\s*=", stripped):
                matches["CLOUD-072"].append(number)
        if not any(re.match(r"(?i)^\s*USER\s+\S+", line) for line in lines):
            matches["CLOUD-070"].append(1)

    if is_terraform:
        for number, line in enumerate(lines, start=1):
            if re.search(r"""(?i)(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0/0|::/0)["']""", line):
                matches["CLOUD-073"].append(number)

    if is_kubernetes:
        for number, line in enumerate(lines, start=1):
            if re.search(r"(?i)^\s*privileged\s*:\s*true\b", line):
                matches["CLOUD-074"].append(number)
            if re.search(r"(?i)^\s*hostPath\s*:", line):
                matches["CLOUD-075"].append(number)
            if re.search(r"(?i)^\s*runAsNonRoot\s*:\s*false\b|^\s*runAsUser\s*:\s*0\b", line):
                matches["CLOUD-076"].append(number)

    docker_rules = {"CLOUD-069", "CLOUD-070", "CLOUD-071", "CLOUD-072"}
    terraform_rules = {"CLOUD-073"}
    results: list[CheckResult] = []
    for check_id in _RULES:
        applicable = (
            is_docker if check_id in docker_rules
            else is_terraform if check_id in terraform_rules
            else is_kubernetes
        )
        if not applicable:
            results.append(_result(check_id, CheckStatus.NOT_APPLICABLE, "Not applicable to this configuration type."))
        elif matches[check_id]:
            numbers = sorted(set(matches[check_id]))[:20]
            evidence = f"Potential issue found on line(s): {', '.join(map(str, numbers))}."
            results.append(_result(check_id, CheckStatus.FAIL, evidence))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching configuration pattern found."))
    return results

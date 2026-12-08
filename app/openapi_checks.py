from __future__ import annotations

import json
from pathlib import PurePath
from typing import Any

import yaml

from app.models import CheckResult, CheckStatus, Severity

MAX_SPEC_CHARS = 200_000
_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_SENSITIVE_PATH = ("admin", "auth", "login", "token", "user", "account", "payment", "billing")


_RULES = {
    "API-117": ("OpenAPI document has no security schemes", Severity.HIGH, "Define appropriate reusable securitySchemes and document the authentication mechanism expected by the API."),
    "API-118": ("No global API security requirement declared", Severity.MEDIUM, "Declare a top-level security requirement when authentication is intended by default; explicitly document public APIs."),
    "API-119": ("API operations have no effective security requirement", Severity.HIGH, "Add operation-level or inherited security requirements to protected operations; explicitly mark intentionally public operations."),
    "API-120": ("HTTP Basic authentication scheme declared", Severity.MEDIUM, "Prefer a modern token-based or federated authentication mechanism over HTTP Basic, and enforce TLS."),
    "API-121": ("API key accepted in query parameter", Severity.HIGH, "Transmit API keys in a header or request body over TLS; query strings are commonly retained in logs and histories."),
    "API-122": ("OpenAPI server uses plain HTTP", Severity.HIGH, "Use HTTPS server URLs for production API endpoints."),
    "API-123": ("Sensitive-looking operation path has no security requirement", Severity.HIGH, "Review the operation's intended access policy and declare an appropriate security requirement where access is restricted."),
    "API-124": ("Security requirement references an undefined scheme", Severity.HIGH, "Ensure every name in global and operation security requirements matches a defined securitySchemes entry."),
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


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def analyze_openapi_spec(filename: str, content: str) -> list[CheckResult]:
    """Inspect supplied OpenAPI JSON/YAML using bounded, non-executing static checks."""
    if len(content) > MAX_SPEC_CHARS:
        raise ValueError(f"OpenAPI document exceeds the {MAX_SPEC_CHARS}-character analysis limit.")
    suffix = PurePath(filename).suffix.lower()
    if suffix not in {".json", ".yaml", ".yml"}:
        raise ValueError("Supported files are OpenAPI .json, .yaml, or .yml documents.")
    if not content.strip():
        raise ValueError("OpenAPI document must not be empty.")

    try:
        document = json.loads(content) if suffix == ".json" else yaml.safe_load(content)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValueError("OpenAPI document is not valid JSON/YAML.") from exc
    if not isinstance(document, dict) or not isinstance(document.get("openapi"), str):
        raise ValueError("Document must be an OpenAPI 3.x object with an 'openapi' version field.")  # noqa: TRY004

    components = _mapping(_mapping(document.get("components")).get("securitySchemes"))
    global_security_present = "security" in document
    global_security = document.get("security")
    paths = _mapping(document.get("paths"))
    operations: list[tuple[str, str, dict, bool]] = []
    for path, path_item in paths.items():
        for method, operation in _mapping(path_item).items():
            if str(method).lower() not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            explicit = "security" in operation
            effective = operation.get("security") if explicit else global_security
            has_security = isinstance(effective, list) and len(effective) > 0
            operations.append((str(path), str(method).upper(), operation, has_security))

    findings: dict[str, list[str]] = {key: [] for key in _RULES}
    if not components:
        findings["API-117"].append("components.securitySchemes is missing or empty")
    if not global_security_present:
        findings["API-118"].append("Top-level security property is absent")
    for path, method, operation, has_security in operations:
        label = f"{method} {path}"
        if not has_security:
            findings["API-119"].append(label)
            if any(part in path.lower() for part in _SENSITIVE_PATH):
                findings["API-123"].append(label)

    for name, scheme in components.items():
        scheme = _mapping(scheme)
        if str(scheme.get("type", "")).lower() == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            findings["API-120"].append(str(name))
        if str(scheme.get("type", "")).lower() == "apikey" and str(scheme.get("in", "")).lower() == "query":
            findings["API-121"].append(str(name))

    for server in document.get("servers", []) if isinstance(document.get("servers", []), list) else []:
        url = _mapping(server).get("url")
        if isinstance(url, str) and url.lower().startswith("http://"):
            findings["API-122"].append(url[:160])

    defined_names = set(components)
    security_objects = []
    if isinstance(global_security, list):
        security_objects.extend(global_security)
    for _path, _method, operation, _has_security in operations:
        if isinstance(operation.get("security"), list):
            security_objects.extend(operation["security"])
    for requirement in security_objects:
        for scheme_name in _mapping(requirement):
            if scheme_name not in defined_names:
                findings["API-124"].append(str(scheme_name))

    results: list[CheckResult] = []
    for check_id in _RULES:
        evidence_items = findings[check_id]
        if evidence_items:
            sample = ", ".join(list(dict.fromkeys(evidence_items))[:10])
            results.append(_result(check_id, CheckStatus.FAIL, f"Potential issue: {sample}."))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching OpenAPI security pattern found."))
    return results

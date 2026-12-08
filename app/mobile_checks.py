from __future__ import annotations

import plistlib
import xml.etree.ElementTree as ET
from pathlib import PurePath
from typing import Any
from xml.parsers.expat import ExpatError

from app.models import CheckResult, CheckStatus, Severity

MAX_MOBILE_CHARS = 200_000
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_RULES = {
    "MOB-077": ("Android debugging enabled", Severity.HIGH, "Set android:debuggable=\"false\" in release builds."),
    "MOB-078": ("Android application backup enabled", Severity.MEDIUM, "Review backup exposure; disable backup or define explicit backup/data-extraction exclusions for sensitive data."),
    "MOB-079": ("Android cleartext traffic allowed", Severity.HIGH, "Disable cleartext traffic and use HTTPS; add narrowly scoped exceptions only when essential."),
    "MOB-080": ("Exported Android component lacks permission", Severity.HIGH, "Restrict exported components and require an appropriate permission where external access is intended."),
    "MOB-081": ("iOS App Transport Security broadly disabled", Severity.HIGH, "Keep App Transport Security enabled and remove NSAllowsArbitraryLoads unless a documented exception is essential."),
    "MOB-082": ("iOS web content permits arbitrary loads", Severity.MEDIUM, "Avoid NSAllowsArbitraryLoadsInWebContent; use secure HTTPS content and narrowly scoped exceptions."),
    "MOB-083": ("iOS domain exception permits insecure HTTP", Severity.MEDIUM, "Remove NSExceptionAllowsInsecureHTTPLoads and serve the affected domain over HTTPS."),
    "MOB-084": ("iOS document sharing enabled", Severity.MEDIUM, "Review whether app documents should be exposed through Files or file-sharing interfaces; exclude sensitive files."),
}


def _result(check_id: str, status: CheckStatus, evidence: str) -> CheckResult:
    _title, severity, remediation = _RULES[check_id]
    return CheckResult(
        check_id=check_id,
        status=status,
        severity=severity,
        evidence=evidence,
        remediation=remediation,
        confidence=0.65 if status == CheckStatus.FAIL else 0.4,
    )


def _android_checks(content: str) -> dict[str, bool]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError("AndroidManifest.xml is not well-formed XML.") from exc
    if root.tag != "manifest":
        raise ValueError("AndroidManifest.xml must have a manifest root element.")

    application = root.find("application")
    if application is None:
        return {check_id: False for check_id in _RULES if check_id <= "MOB-080"}

    application_permission = application.get(ANDROID_NS + "permission", "").strip()
    exported_without_permission = any(
        component.get(ANDROID_NS + "exported", "").lower() == "true"
        and not (component.get(ANDROID_NS + "permission", "").strip() or application_permission)
        for component in application
        if component.tag in {"activity", "activity-alias", "service", "receiver", "provider"}
    )
    return {
        "MOB-077": application.get(ANDROID_NS + "debuggable", "").lower() == "true",
        "MOB-078": application.get(ANDROID_NS + "allowBackup", "").lower() == "true",
        "MOB-079": application.get(ANDROID_NS + "usesCleartextTraffic", "").lower() == "true",
        "MOB-080": exported_without_permission,
    }


def _ios_checks(content: str) -> dict[str, bool]:
    try:
        value: Any = plistlib.loads(content.encode("utf-8"))
    except (plistlib.InvalidFileException, ExpatError, ValueError, TypeError) as exc:
        raise ValueError("Info.plist must contain a valid XML or binary property list.") from exc
    if not isinstance(value, dict):
        raise ValueError("Info.plist root must be a dictionary.")

    ats = value.get("NSAppTransportSecurity", {})
    if not isinstance(ats, dict):
        ats = {}
    exceptions = ats.get("NSExceptionDomains", {})
    insecure_domain = False
    if isinstance(exceptions, dict):
        insecure_domain = any(
            isinstance(settings, dict)
            and settings.get("NSExceptionAllowsInsecureHTTPLoads") is True
            for settings in exceptions.values()
        )

    return {
        "MOB-081": ats.get("NSAllowsArbitraryLoads") is True,
        "MOB-082": ats.get("NSAllowsArbitraryLoadsInWebContent") is True,
        "MOB-083": insecure_domain,
        "MOB-084": value.get("UIFileSharingEnabled") is True
        or value.get("LSSupportsOpeningDocumentsInPlace") is True,
    }


def analyze_mobile_config(filename: str, content: str) -> list[CheckResult]:
    """Analyze AndroidManifest.xml or iOS Info.plist text; never executes app code."""
    if len(content) > MAX_MOBILE_CHARS:
        raise ValueError(f"Mobile configuration exceeds the {MAX_MOBILE_CHARS}-character analysis limit.")

    name = PurePath(filename).name.lower()
    if name == "androidmanifest.xml":
        detected = _android_checks(content)
        applicable = set(detected)
    elif name == "info.plist".lower():
        detected = _ios_checks(content)
        applicable = set(detected)
    else:
        raise ValueError("Supported files are AndroidManifest.xml and Info.plist.")

    results: list[CheckResult] = []
    for check_id in _RULES:
        if check_id not in applicable:
            results.append(_result(check_id, CheckStatus.NOT_APPLICABLE, "Not applicable to this mobile platform manifest."))
        elif detected[check_id]:
            results.append(_result(check_id, CheckStatus.FAIL, "Potentially risky setting is explicitly enabled in the supplied manifest."))
        else:
            results.append(_result(check_id, CheckStatus.PASS, "No matching risky setting was found in the supplied manifest."))
    return results

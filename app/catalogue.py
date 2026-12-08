from __future__ import annotations

from app.models import CheckDefinition, Severity

# Initial checks are deliberately honest: implemented=True only where scanner.py
# contains corresponding executable logic. Remaining catalogue entries are roadmap
# definitions and are never reported as completed tests.
INITIAL_CHECKS = [
    CheckDefinition(
        id="WEB-001",
        title="HTTPS scheme",
        category="transport",
        description="Confirm the submitted target uses HTTPS.",
        severity=Severity.HIGH,
        implemented=True,
        remediation="Serve the application over HTTPS and redirect HTTP to HTTPS.",
    ),
    CheckDefinition(
        id="WEB-002",
        title="HTTP security headers",
        category="headers",
        description="Inspect common browser security response headers.",
        severity=Severity.MEDIUM,
        implemented=True,
        remediation="Set suitable CSP, HSTS, X-Content-Type-Options, Referrer-Policy and frame protections.",
    ),
    CheckDefinition(
        id="WEB-003",
        title="TLS certificate validation",
        category="transport",
        description="Verify that the TLS certificate validates successfully.",
        severity=Severity.HIGH,
        implemented=True,
        remediation="Renew or replace invalid, expired, or untrusted certificates.",
    ),
    CheckDefinition(
        id="WEB-004",
        title="Robots and security.txt presence",
        category="discovery",
        description="Check for standard public metadata files without crawling.",
        severity=Severity.INFO,
        implemented=True,
        remediation="Publish an accurate security.txt contact and disclosure policy where appropriate.",
    ),
]

ROADMAP_CATEGORIES = {
    "web": 180,
    "api": 160,
    "authentication": 100,
    "authorization": 90,
    "headers_tls": 80,
    "cookies_sessions": 70,
    "input_validation": 100,
    "dependencies": 80,
    "source_code": 70,
    "cloud_configuration": 70,
    "privacy": 40,
    "operations": 40,
}


def get_catalogue() -> list[CheckDefinition]:
    return INITIAL_CHECKS.copy()


def catalogue_summary() -> dict:
    return {
        "implemented": sum(check.implemented for check in INITIAL_CHECKS),
        "defined": len(INITIAL_CHECKS),
        "target": 1000,
        "roadmap_categories": ROADMAP_CATEGORIES,
        "note": "Roadmap counts are planning targets, not implemented checks. Only executable checks are listed as implemented.",
    }

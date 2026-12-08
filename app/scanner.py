from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime, timezone

import httpx

from app.catalogue import get_catalogue
from app.models import CheckResult, CheckStatus, Severity


TIMEOUT = 5.0
USER_AGENT = "SecurityCheck/0.1 (+authorized-security-assessment)"
SECURITY_HEADERS = {
    "content-security-policy": "Define a restrictive Content-Security-Policy.",
    "strict-transport-security": "Enable HSTS after confirming HTTPS works for the whole domain.",
    "x-content-type-options": "Set X-Content-Type-Options: nosniff.",
    "referrer-policy": "Set a privacy-preserving Referrer-Policy.",
    "permissions-policy": "Set Permissions-Policy for unused browser features.",
    "x-frame-options": "Set frame protections or use CSP frame-ancestors.",
}


def validate_public_target(url: str) -> str:
    """Resolve and reject non-public targets to prevent SSRF from user-submitted URLs."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid http:// or https:// URLs are accepted.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    host = parsed.hostname.rstrip(".").lower()
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            records = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            addresses = {ipaddress.ip_address(row[4][0]) for row in records}
        except socket.gaierror as exc:
            raise ValueError("Target hostname could not be resolved.") from exc
    if not addresses or any(not ip.is_global for ip in addresses):
        raise ValueError("Private, loopback, link-local, and reserved targets are blocked.")
    return host


async def run_passive_checks(url: str) -> list[CheckResult]:
    host = validate_public_target(url)
    results: list[CheckResult] = []
    parsed = urlparse(url)

    if parsed.scheme == "https":
        results.append(CheckResult(
            check_id="WEB-001", status=CheckStatus.PASS,
            severity=Severity.HIGH, evidence="Target URL uses HTTPS.",
            confidence=1.0,
        ))
        try:
            context = ssl.create_default_context()
            await asyncio.to_thread(
                lambda: context.wrap_socket(
                    socket.create_connection((host, parsed.port or 443), timeout=TIMEOUT),
                    server_hostname=host,
                ).close()
            )
            results.append(CheckResult(
                check_id="WEB-003", status=CheckStatus.PASS,
                severity=Severity.HIGH,
                evidence="TLS handshake and certificate validation succeeded.",
                confidence=0.95,
            ))
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            results.append(CheckResult(
                check_id="WEB-003", status=CheckStatus.FAIL,
                severity=Severity.HIGH, evidence=f"TLS validation failed: {type(exc).__name__}",
                remediation="Install a valid certificate and verify the complete certificate chain.",
                confidence=0.95,
            ))
    else:
        results.extend([
            CheckResult(check_id="WEB-001", status=CheckStatus.FAIL, severity=Severity.HIGH,
                        evidence="Target URL uses plain HTTP.",
                        remediation="Enable HTTPS and redirect all HTTP traffic.", confidence=1.0),
            CheckResult(check_id="WEB-003", status=CheckStatus.SKIPPED, severity=Severity.HIGH,
                        evidence="TLS check skipped because the submitted URL is HTTP."),
        ])

    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT, follow_redirects=False, verify=True,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            response = await client.get(url)
        headers = {key.lower(): value for key, value in response.headers.items()}
        missing = [header for header in SECURITY_HEADERS if header not in headers]
        results.append(CheckResult(
            check_id="WEB-002",
            status=CheckStatus.FAIL if missing else CheckStatus.PASS,
            severity=Severity.MEDIUM,
            evidence=("Missing headers: " + ", ".join(missing)) if missing
                     else "All configured baseline response headers are present.",
            remediation=" ".join(SECURITY_HEADERS[h] for h in missing),
            confidence=0.9,
        ))
    except httpx.HTTPError as exc:
        results.append(CheckResult(
            check_id="WEB-002", status=CheckStatus.ERROR,
            severity=Severity.MEDIUM,
            evidence=f"HTTP request failed: {type(exc).__name__}",
            remediation="Verify the URL and inspect network/TLS connectivity.",
            confidence=0.0,
        ))

    # Fetch only standard metadata paths; do not crawl or enumerate the application.
    for check_id, path in [("WEB-004", "/.well-known/security.txt")]:
        try:
            metadata_url = f"{parsed.scheme}://{parsed.netloc}{path}"
            async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
                response = await client.get(metadata_url, headers={"User-Agent": USER_AGENT})
            found = response.status_code == 200 and bool(response.text.strip())
            results.append(CheckResult(
                check_id=check_id,
                status=CheckStatus.PASS if found else CheckStatus.SKIPPED,
                severity=Severity.INFO,
                evidence="security.txt found." if found else "No security.txt detected at the standard path.",
                confidence=0.8,
            ))
        except httpx.HTTPError as exc:
            results.append(CheckResult(
                check_id=check_id, status=CheckStatus.ERROR, severity=Severity.INFO,
                evidence=f"Metadata request failed: {type(exc).__name__}",
            ))
    return results

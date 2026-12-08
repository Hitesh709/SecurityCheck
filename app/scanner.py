from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from urllib.parse import urlparse

import httpx

from app.models import CheckResult, CheckStatus, Severity

TIMEOUT = 5.0
USER_AGENT = "SecurityCheck/0.2 (+authorized-security-assessment)"
HEADERS = {
    "WEB-002": ("content-security-policy", "medium", "Define a restrictive Content-Security-Policy."),
    "WEB-005": ("strict-transport-security", "high", "Enable HSTS after confirming HTTPS works for the whole domain."),
    "WEB-006": ("x-content-type-options", "low", "Set X-Content-Type-Options: nosniff."),
    "WEB-007": ("referrer-policy", "low", "Set a privacy-preserving Referrer-Policy."),
    "WEB-008": ("permissions-policy", "low", "Set Permissions-Policy for unused browser features."),
}


def validate_public_target(url: str) -> str:
    """Reject non-public destinations before any network request (SSRF baseline)."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid http:// or https:// URLs are accepted.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    if parsed.port and not 1 <= parsed.port <= 65535:
        raise ValueError("Invalid target port.")
    host = parsed.hostname.rstrip(".").lower()
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            records = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            addresses = {ipaddress.ip_address(row[4][0]) for row in records}
        except socket.gaierror as exc:
            raise ValueError("Target hostname could not be resolved.") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Private, loopback, link-local, and reserved targets are blocked.")
    return host


def _result(check_id: str, status: str, severity: str, evidence: str, remediation: str = "") -> CheckResult:
    return CheckResult(
        check_id=check_id, status=CheckStatus(status), severity=Severity(severity),
        evidence=evidence, remediation=remediation,
        confidence=0.9 if status in {"pass", "fail"} else 0.0,
    )


async def run_passive_checks(url: str) -> list[CheckResult]:
    validate_public_target(url)
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    results: list[CheckResult] = []

    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT, follow_redirects=False, verify=True,
            headers={"User-Agent": USER_AGENT}, trust_env=False,
        ) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        return [_result("WEB-009", "error", "medium",
                         f"Initial HTTP request failed: {type(exc).__name__}",
                         "Verify DNS, network access, and TLS configuration.")]

    headers = {key.lower(): value for key, value in response.headers.items()}
    for check_id, (header, severity, fix) in HEADERS.items():
        present = bool(headers.get(header))
        results.append(_result(
            check_id, "pass" if present else "fail", severity,
            f"{header} is present." if present else f"{header} is missing.", "" if present else fix,
        ))

    csp = headers.get("content-security-policy", "")
    csp_lower = csp.lower()
    unsafe_csp = any(token in csp_lower for token in ("'unsafe-inline'", "'unsafe-eval'", "*"))
    results.append(_result(
        "WEB-009", "fail" if unsafe_csp else ("pass" if csp else "not_applicable"), "medium",
        "CSP contains broad or unsafe source expressions." if unsafe_csp else
        ("CSP is present without the basic unsafe-source patterns checked here." if csp else
         "CSP is absent; this separate policy-quality check cannot be evaluated."),
        "Remove unsafe-inline, unsafe-eval and broad wildcard sources; prefer nonces or hashes."
        if unsafe_csp else "",
    ))

    frame_protected = bool(headers.get("x-frame-options")) or "frame-ancestors" in csp.lower()
    results.append(_result(
        "WEB-010", "pass" if frame_protected else "fail", "medium",
        "Frame embedding protection detected." if frame_protected else "No X-Frame-Options or CSP frame-ancestors directive detected.",
        "" if frame_protected else "Set CSP frame-ancestors or an appropriate X-Frame-Options policy.",
    ))

    server_disclosure = bool(headers.get("server") or headers.get("x-powered-by"))
    results.append(_result(
        "WEB-011", "fail" if server_disclosure else "pass", "low",
        "Server technology header disclosure detected." if server_disclosure else "No common server technology disclosure headers detected.",
        "Remove or minimize Server and X-Powered-By response headers." if server_disclosure else "",
    ))

    content_type = headers.get("content-type", "").lower()
    results.append(_result(
        "WEB-012", "pass" if content_type else "fail", "low",
        f"Response Content-Type: {content_type or 'missing'}.",
        "Return an accurate Content-Type and X-Content-Type-Options: nosniff." if not content_type else "",
    ))

    cache_control = headers.get("cache-control", "").lower()
    sensitive_cache = any(token in cache_control for token in ("no-store", "private"))
    results.append(_result(
        "WEB-013", "pass" if sensitive_cache else "not_applicable", "medium",
        "Cache-Control includes private/no-store; content sensitivity cannot be inferred by this passive check."
        if sensitive_cache else "No private/no-store directive detected; verify whether this response contains sensitive data.",
        "Use Cache-Control: no-store for sensitive authenticated responses." if not sensitive_cache else "",
    ))

    cors = headers.get("access-control-allow-origin", "").strip()
    cors_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    cors_risky = cors == "*" and cors_credentials
    results.append(_result(
        "WEB-014", "fail" if cors_risky else "pass", "high" if cors_risky else "low",
        "Wildcard CORS origin combined with credentials detected." if cors_risky else
        f"Access-Control-Allow-Origin: {cors or 'not present'}; credentialed wildcard combination not detected.",
        "Use an explicit allowlist of trusted origins; never combine wildcard origin with credentials." if cors_risky else "",
    ))

    results.append(_result(
        "WEB-015", "pass" if parsed.scheme == "https" else "fail", "high",
        "Target URL uses HTTPS." if parsed.scheme == "https" else "Target URL uses plain HTTP.",
        "" if parsed.scheme == "https" else "Enable HTTPS and redirect HTTP traffic.",
    ))

    location = headers.get("location")
    redirect_status = response.status_code in {301, 302, 303, 307, 308}
    results.append(_result(
        "WEB-016", "not_applicable" if not redirect_status else "pass", "low",
        "No redirect returned by the initial request." if not redirect_status else
        f"Redirect response observed; destination was not followed: {location or 'Location header missing'}.",
    ))

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, verify=True,
                                     trust_env=False, headers={"User-Agent": USER_AGENT}) as client:
            metadata = await client.get(f"{base}/.well-known/security.txt")
        found = metadata.status_code == 200 and bool(metadata.text.strip())
        results.append(_result(
            "WEB-017", "pass" if found else "fail", "info",
            "security.txt found at the standard path." if found else "No non-empty security.txt at the standard path.",
            "" if found else "Publish a security.txt contact and vulnerability disclosure policy.",
        ))
    except httpx.HTTPError as exc:
        results.append(_result("WEB-017", "error", "info",
                               f"security.txt request failed: {type(exc).__name__}"))

    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            def verify_certificate():
                with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=TIMEOUT) as raw:
                    with context.wrap_socket(raw, server_hostname=parsed.hostname):
                        return True
            await asyncio.to_thread(verify_certificate)
            results.append(_result("WEB-018", "pass", "high",
                                   "TLS handshake and certificate chain validation succeeded."))
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            results.append(_result("WEB-018", "fail", "high",
                                   f"TLS validation failed: {type(exc).__name__}",
                                   "Install a valid certificate and verify the complete certificate chain."))
    else:
        results.append(_result("WEB-018", "not_applicable", "high",
                               "TLS certificate check is not applicable to an HTTP URL."))

    return results

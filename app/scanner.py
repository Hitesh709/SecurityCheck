from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urljoin, urlparse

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


_SESSION_COOKIE_HINTS = ("session", "sess", "sid", "auth", "token", "jwt")


def _parse_set_cookies(raw_headers: list[str]) -> list[dict[str, str | bool]]:
    """Parse cookie attributes without retaining or returning cookie values."""
    parsed: list[dict[str, str | bool]] = []
    for raw_header in raw_headers:
        cookie = SimpleCookie()
        try:
            cookie.load(raw_header)
        except (CookieError, TypeError, ValueError):
            continue
        for name, morsel in cookie.items():
            parsed.append({
                "name": name,
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"].lower(),
                "path": morsel["path"],
                "domain": morsel["domain"],
            })
    return parsed


def _is_session_cookie(cookie: dict[str, str | bool]) -> bool:
    name = str(cookie["name"]).lower()
    return any(hint in name for hint in _SESSION_COOKIE_HINTS)


def _database_cache_checks(
    status_code: int,
    headers: dict[str, str],
    has_set_cookie: bool,
    body: str,
) -> list[CheckResult]:
    """Inspect database disclosure and cache directives without probing a database."""
    cache_control = headers.get("cache-control", "").lower()
    shared_cache = "public" in cache_control or "s-maxage" in cache_control
    cookie_cache_risk = has_set_cookie and shared_cache
    cookie_cache_unprotected = has_set_cookie and not any(
        directive in cache_control for directive in ("no-store", "private")
    )

    database_headers = sorted(
        name for name in headers
        if name.startswith(("x-database", "x-db-", "x-sql-"))
    )
    database_markers = (
        "ora-009", "ora-010", "ora-017", "mysql_", "mysqli_",
        "postgresql error", "pg_query(", "sqlite3.operationalerror",
        "sqlite error", "mongodb\\\\driver\\\\exception",
        "sql syntax error", "invalid object name",
    )
    body_sample = body[:200_000].lower()
    database_error = status_code >= 400 and any(
        marker in body_sample for marker in database_markers
    )

    return [
        _result(
            "CACHE-049", "fail" if cookie_cache_risk else
            ("pass" if has_set_cookie and cache_control else "not_applicable"),
            "high",
            "Response sets a cookie and advertises shared/public caching."
            if cookie_cache_risk else
            ("Response sets a cookie without a shared-cache directive."
             if has_set_cookie else "No Set-Cookie header was observed."),
            "Do not allow shared caches to store responses that set cookies; use private or no-store."
            if cookie_cache_risk else "",
        ),
        _result(
            "CACHE-050", "fail" if cookie_cache_unprotected else
            ("pass" if has_set_cookie else "not_applicable"),
            "medium",
            "Response sets a cookie without Cache-Control: private or no-store."
            if cookie_cache_unprotected else
            ("Cookie-setting response declares private/no-store."
             if has_set_cookie else "No Set-Cookie header was observed."),
            "Use Cache-Control: no-store for responses that set authentication or user-specific cookies."
            if cookie_cache_unprotected else "",
        ),
        _result(
            "DB-051", "fail" if database_headers else "pass",
            "low",
            f"Database-related response headers: {', '.join(database_headers) or 'none detected'}.",
            "Remove database product/version details from externally visible response headers."
            if database_headers else "",
        ),
        _result(
            "DB-052", "fail" if database_error else
            ("pass" if status_code >= 400 else "not_applicable"),
            "high",
            "Error response contains a recognizable database-engine error signature."
            if database_error else
            ("Limited database-engine error signatures not detected in the error response."
             if status_code >= 400 else "No error response was returned; database-error disclosure is not assessed."),
            "Return generic client errors and keep database diagnostics in protected server logs."
            if database_error else "",
        ),
    ]


def _authorization_surface_checks(status_code: int, headers: dict[str, str]) -> list[CheckResult]:
    """Report passive authorization-related response indicators, not access-control proof."""
    results: list[CheckResult] = []
    challenge = headers.get("www-authenticate", "").strip()
    cache_control = headers.get("cache-control", "").lower()
    vary = {item.strip().lower() for item in headers.get("vary", "").split(",") if item.strip()}
    denied = status_code in {401, 403}

    results.append(_result(
        "AUTHZ-037", "pass" if denied else "not_applicable", "info",
        f"Submitted endpoint returned HTTP {status_code}; 401/403 denial response "
        f"{'observed' if denied else 'not observed'}.",
    ))
    challenge_missing = status_code == 401 and not challenge
    results.append(_result(
        "AUTHZ-038", "fail" if challenge_missing else
        ("pass" if status_code == 401 else "not_applicable"), "low",
        "HTTP 401 response did not include WWW-Authenticate." if challenge_missing else
        (f"WWW-Authenticate challenge advertised: {challenge}." if status_code == 401 else
         "Endpoint did not return HTTP 401; challenge behavior is not assessed."),
        "If this endpoint uses HTTP authentication, return an appropriate WWW-Authenticate challenge."
        if challenge_missing else "",
    ))

    publicly_cacheable_denial = denied and "public" in cache_control
    results.append(_result(
        "AUTHZ-039", "fail" if publicly_cacheable_denial else
        ("pass" if denied and cache_control else "not_applicable"), "medium",
        f"Denial response Cache-Control: {cache_control or 'not declared'}." if denied else
        "No 401/403 response; denial-response caching is not assessed.",
        "Avoid shared public caching of authorization-denial responses; use private or no-store where appropriate."
        if publicly_cacheable_denial else "",
    ))

    auth_context = bool(challenge or headers.get("set-cookie"))
    public_without_vary = "public" in cache_control and auth_context and not (
        "authorization" in vary or "cookie" in vary or "*" in vary
    )
    results.append(_result(
        "AUTHZ-040", "fail" if public_without_vary else
        ("pass" if auth_context and cache_control else "not_applicable"), "medium",
        "Response advertises authentication context and public caching without Vary: Authorization/Cookie."
        if public_without_vary else
        (f"Vary directives: {', '.join(sorted(vary)) or 'not declared'}; "
         "this response does not show the specific public-cache mismatch checked."),
        "Do not publicly cache user-specific responses; configure private/no-store or correct cache variation."
        if public_without_vary else "",
    ))

    allowed = {method.strip().upper() for method in headers.get("allow", "").split(",") if method.strip()}
    risky = allowed.intersection({"TRACE", "CONNECT"})
    results.append(_result(
        "AUTHZ-041", "fail" if risky else ("pass" if allowed else "not_applicable"), "medium",
        f"Methods advertised by Allow: {', '.join(sorted(allowed)) or 'not declared' }.",
        "Disable TRACE and CONNECT unless there is a documented, necessary use case."
        if risky else "",
    ))
    return results


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, object]] = []
        self._current: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag.lower() == "form":
            self._current = {"attrs": values, "password_fields": 0, "file_fields": 0}
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            input_type = values.get("type", "").lower()
            if input_type == "password":
                self._current["password_fields"] = int(self._current["password_fields"]) + 1
            elif input_type == "file":
                self._current["file_fields"] = int(self._current["file_fields"]) + 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def _inspect_password_forms(html: str, page_url: str) -> list[CheckResult]:
    """Passively inspect password form destinations; never submits form data."""
    parser = _FormParser()
    parser.feed(html)
    password_forms = [
        form for form in parser.forms if int(form["password_fields"]) > 0
    ]
    if not password_forms:
        return [
            _result(check_id, "not_applicable", severity,
                    "No HTML form containing a password input was observed.")
            for check_id, severity in (
                ("INP-042", "high"), ("INP-043", "high"), ("INP-044", "medium")
            )
        ]

    get_forms = [
        form for form in password_forms
        if str(form["attrs"].get("method", "get")).lower() == "get"
    ]
    results = [
        _result(
            "INP-042", "fail" if get_forms else "pass", "high",
            f"Password forms using GET (including the HTML default): {len(get_forms)} of {len(password_forms)}.",
            "Submit password credentials using POST over HTTPS; never place credentials in query strings."
            if get_forms else "",
        )
    ]

    insecure_actions: list[str] = []
    external_actions: list[str] = []
    page = urlparse(page_url)
    for form in password_forms:
        attrs = form["attrs"]
        action = urljoin(page_url, str(attrs.get("action", "")).strip() or page_url)
        target = urlparse(action)
        if page.scheme == "https" and target.scheme != "https":
            insecure_actions.append(target.netloc or action[:80])
        if target.netloc and target.netloc.lower() != page.netloc.lower():
            external_actions.append(target.netloc)

    results.append(_result(
        "INP-043", "fail" if insecure_actions else "pass", "high",
        f"Password forms with non-HTTPS destinations on an HTTPS page: {len(insecure_actions)}.",
        "Send password forms only to HTTPS endpoints; verify redirects and destination ownership."
        if insecure_actions else "",
    ))
    results.append(_result(
        "INP-044", "fail" if external_actions else "pass", "medium",
        f"Password forms submitting to a different host: {', '.join(sorted(set(external_actions))) or 'none'}.",
        "Review every cross-origin password form destination and confirm it is an approved identity provider."
        if external_actions else "",
    ))
    return results


def _inspect_file_forms(html: str, page_url: str) -> list[CheckResult]:
    """Passively inspect file-upload form metadata; never uploads or reads local files."""
    parser = _FormParser()
    parser.feed(html)
    upload_forms = [
        form for form in parser.forms if int(form.get("file_fields", 0)) > 0
    ]
    check_specs = (
        ("FILE-045", "high"),
        ("FILE-046", "medium"),
        ("FILE-047", "high"),
        ("FILE-048", "medium"),
    )
    if not upload_forms:
        return [
            _result(check_id, "not_applicable", severity,
                    "No HTML form containing a file input was observed.")
            for check_id, severity in check_specs
        ]

    non_post = [
        form for form in upload_forms
        if str(form["attrs"].get("method", "get")).lower() != "post"
    ]
    missing_multipart = [
        form for form in upload_forms
        if str(form["attrs"].get("enctype", "application/x-www-form-urlencoded")).lower()
        != "multipart/form-data"
    ]
    page = urlparse(page_url)
    insecure_actions: list[str] = []
    external_actions: list[str] = []
    for form in upload_forms:
        attrs = form["attrs"]
        action = urljoin(page_url, str(attrs.get("action", "")).strip() or page_url)
        target = urlparse(action)
        if page.scheme == "https" and target.scheme != "https":
            insecure_actions.append(target.netloc or target.scheme or "relative")
        if target.netloc and target.netloc.lower() != page.netloc.lower():
            external_actions.append(target.netloc)

    total = len(upload_forms)
    return [
        _result(
            "FILE-045", "fail" if non_post else "pass", "high",
            f"File-upload forms not using POST (including HTML's GET default): {len(non_post)} of {total}.",
            "Use POST for file uploads and enforce authorization and size limits on the server."
            if non_post else "",
        ),
        _result(
            "FILE-046", "fail" if missing_multipart else "pass", "medium",
            f"File-upload forms missing enctype=multipart/form-data: {len(missing_multipart)} of {total}.",
            "Set enctype=multipart/form-data on browser file-upload forms."
            if missing_multipart else "",
        ),
        _result(
            "FILE-047", "fail" if insecure_actions else "pass", "high",
            f"File-upload forms on HTTPS pages with non-HTTPS destinations: {len(insecure_actions)}.",
            "Send uploaded files only to HTTPS endpoints and verify destination ownership."
            if insecure_actions else "",
        ),
        _result(
            "FILE-048", "fail" if external_actions else "pass", "medium",
            "File-upload forms submitting to a different host: "
            f"{', '.join(sorted(set(external_actions))) or 'none'}.",
            "Review cross-origin upload destinations and confirm they are approved and intended."
            if external_actions else "",
        ),
    ]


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

    # Input and upload checks inspect HTML metadata only; no payloads or files are submitted.
    if "text/html" in content_type:
        html_sample = response.text[:200_000]
        results.extend(_inspect_password_forms(html_sample, url))
        results.extend(_inspect_file_forms(html_sample, url))
    else:
        results.extend(_inspect_password_forms("", url))
        results.extend(_inspect_file_forms("", url))

    # Database/cache checks inspect this response only; no database connection is attempted.
    results.extend(_database_cache_checks(
        response.status_code, headers, bool(response.headers.get_list("set-cookie")),
        response.text[:200_000],
    ))

    # Authorization surface checks are indicators from this response, not access-control proof.
    results.extend(_authorization_surface_checks(response.status_code, headers))

    # API-focused checks use only the already-fetched response; no endpoint discovery.
    is_json = "application/json" in content_type or "+json" in content_type
    results.append(_result(
        "API-019", "pass" if is_json else "not_applicable", "info",
        f"Response media type is {content_type or 'missing'}; JSON API behavior was"
        f" {'detected' if is_json else 'not established'}.",
    ))

    cors_null = cors.lower() == "null"
    results.append(_result(
        "API-020", "fail" if cors_null else "pass", "medium",
        "CORS explicitly trusts the opaque null origin." if cors_null else
        f"Null-origin CORS trust not detected (origin: {cors or 'not present'}).",
        "Remove null from the CORS origin allowlist unless a documented use case requires it."
        if cors_null else "",
    ))

    wildcard_origin = cors == "*"
    results.append(_result(
        "API-021", "fail" if wildcard_origin and not cors_credentials else
        ("pass" if cors else "not_applicable"), "low",
        "Wildcard Access-Control-Allow-Origin is configured." if wildcard_origin else
        "Wildcard CORS origin not observed.",
        "Prefer an explicit origin allowlist when API responses contain non-public data."
        if wildcard_origin else "",
    ))

    results.append(_result(
        "API-022", "fail" if cors_credentials and cors and cors != "*" else
        ("pass" if cors_credentials else "not_applicable"), "medium",
        "Credentialed cross-origin requests are enabled; review the exact origin allowlist."
        if cors_credentials else "Credentialed CORS is not enabled in this response.",
        "Allow credentials only for explicitly trusted origins and verify origin validation."
        if cors_credentials else "",
    ))

    allow_methods = {method.strip().upper() for method in headers.get("access-control-allow-methods", "").split(",") if method.strip()}
    risky_methods = allow_methods.intersection({"TRACE", "CONNECT"})
    results.append(_result(
        "API-023", "fail" if risky_methods else
        ("pass" if allow_methods else "not_applicable"), "medium",
        f"CORS allowed methods: {', '.join(sorted(allow_methods)) or 'not declared'}.",
        "Remove TRACE and CONNECT from cross-origin allowed methods." if risky_methods else "",
    ))

    allow_headers = headers.get("access-control-allow-headers", "").strip()
    wildcard_headers = "*" in {item.strip() for item in allow_headers.split(",")}
    results.append(_result(
        "API-024", "fail" if wildcard_headers else
        ("pass" if allow_headers else "not_applicable"), "low",
        f"CORS allowed headers: {allow_headers or 'not declared'}.",
        "Replace wildcard allowed headers with the minimum required request-header allowlist."
        if wildcard_headers else "",
    ))

    exposed_headers = headers.get("access-control-expose-headers", "")
    exposed_names = {item.strip().lower() for item in exposed_headers.split(",") if item.strip()}
    sensitive_names = exposed_names.intersection({
        "set-cookie", "authorization", "proxy-authorization", "x-auth-token",
    })
    results.append(_result(
        "API-025", "fail" if sensitive_names else
        ("pass" if exposed_names else "not_applicable"), "medium",
        f"Potentially sensitive exposed response headers: {', '.join(sorted(sensitive_names)) or 'none detected'}.",
        "Do not expose authentication or cookie-related response headers to browser scripts."
        if sensitive_names else "",
    ))

    public_cache = "public" in cache_control
    api_cache_risk = is_json and public_cache
    results.append(_result(
        "API-026", "fail" if api_cache_risk else
        ("pass" if cache_control else "not_applicable"), "medium",
        f"API-like JSON response Cache-Control: {cache_control or 'not declared'}.",
        "Review whether this response can contain user-specific data before using public caching."
        if api_cache_risk else "",
    ))

    body_sample = response.text[:200_000].lower()
    error_response = response.status_code >= 400
    stack_markers = ("traceback (most recent call last)", " at /var/www/", " at /app/",
                     "sqlstate[", "exception in thread", "stack trace:")
    stack_leak = error_response and any(marker in body_sample for marker in stack_markers)
    results.append(_result(
        "API-027", "fail" if stack_leak else
        ("pass" if error_response else "not_applicable"), "high",
        "Error response contains a recognizable stack-trace or internal-path marker."
        if stack_leak else
        ("Error response did not contain the limited stack-trace markers checked."
         if error_response else "No error response was returned; error-detail leakage is not assessed."),
        "Return generic client errors; keep stack traces and internal paths in protected server logs."
        if stack_leak else "",
    ))

    debug_markers = ("debug=true", "werkzeug debugger", "whitelabel error page",
                     "you have an error in your sql syntax", "django settings")
    debug_leak = error_response and any(marker in body_sample for marker in debug_markers)
    results.append(_result(
        "API-028", "fail" if debug_leak else
        ("pass" if error_response else "not_applicable"), "high",
        "Error response contains a recognizable debug-page or verbose database-error marker."
        if debug_leak else
        ("Limited debug markers not detected in the error response."
         if error_response else "No error response was returned; debug disclosure is not assessed."),
        "Disable debug mode in deployed environments and return generic error responses."
        if debug_leak else "",
    ))

    # Cookie checks inspect only Set-Cookie attributes from the submitted endpoint.
    # Cookie values are deliberately discarded and never included in evidence.
    raw_cookies = response.headers.get_list("set-cookie")
    cookies = _parse_set_cookies(raw_cookies)
    session_cookies = [cookie for cookie in cookies if _is_session_cookie(cookie)]

    if cookies:
        insecure_cookies = [str(cookie["name"]) for cookie in cookies if not cookie["secure"]]
        results.append(_result(
            "AUTH-029", ("not_applicable" if parsed.scheme != "https" else ("fail" if insecure_cookies else "pass")),
            "high", f"Cookies missing Secure: {', '.join(insecure_cookies) or 'none'}.",
            "Set Secure on cookies served over HTTPS." if insecure_cookies and parsed.scheme == "https" else "",
        ))

        non_httponly = [str(cookie["name"]) for cookie in session_cookies if not cookie["httponly"]]
        results.append(_result(
            "AUTH-030", "fail" if non_httponly else ("pass" if session_cookies else "not_applicable"),
            "high", f"Session-like cookies missing HttpOnly: {', '.join(non_httponly) or 'none'}.",
            "Set HttpOnly on session and authentication cookies unless script access is explicitly required."
            if non_httponly else "",
        ))

        missing_samesite = [str(cookie["name"]) for cookie in session_cookies if not cookie["samesite"]]
        results.append(_result(
            "AUTH-031", "fail" if missing_samesite else ("pass" if session_cookies else "not_applicable"),
            "medium", f"Session-like cookies missing SameSite: {', '.join(missing_samesite) or 'none'}.",
            "Set an intentional SameSite policy (usually Lax or Strict) for session cookies."
            if missing_samesite else "",
        ))

        invalid_none = [str(cookie["name"]) for cookie in cookies
                        if cookie["samesite"] == "none" and not cookie["secure"]]
        results.append(_result(
            "AUTH-032", "fail" if invalid_none else "pass", "high",
            f"SameSite=None cookies missing Secure: {', '.join(invalid_none) or 'none'}.",
            "Cookies with SameSite=None must also set Secure." if invalid_none else "",
        ))

        host_prefix_violations = [str(cookie["name"]) for cookie in cookies
                                  if str(cookie["name"]).startswith("__Host-")
                                  and (not cookie["secure"] or cookie["path"] != "/" or cookie["domain"])]
        results.append(_result(
            "AUTH-033", "fail" if host_prefix_violations else "pass", "high",
            f"__Host- prefix rule violations: {', '.join(host_prefix_violations) or 'none'}.",
            "__Host- cookies require Secure, Path=/, and no Domain attribute."
            if host_prefix_violations else "",
        ))

        secure_prefix_violations = [str(cookie["name"]) for cookie in cookies
                                    if str(cookie["name"]).startswith("__Secure-") and not cookie["secure"]]
        results.append(_result(
            "AUTH-034", "fail" if secure_prefix_violations else "pass", "high",
            f"__Secure- prefix rule violations: {', '.join(secure_prefix_violations) or 'none'}.",
            "Cookies using the __Secure- prefix must set Secure." if secure_prefix_violations else "",
        ))

        cookie_names = [str(cookie["name"]) for cookie in cookies]
        duplicate_names = sorted({name for name in cookie_names if cookie_names.count(name) > 1})
        results.append(_result(
            "AUTH-035", "fail" if duplicate_names else "pass", "medium",
            f"Duplicate Set-Cookie names: {', '.join(duplicate_names) or 'none'}.",
            "Avoid issuing duplicate cookie names with potentially conflicting attributes."
            if duplicate_names else "",
        ))

        session_cache_risk = bool(session_cookies) and not any(
            directive in cache_control for directive in ("no-store", "private")
        )
        results.append(_result(
            "AUTH-036", "fail" if session_cache_risk else "pass", "medium",
            "Session-like cookie was set without a private/no-store Cache-Control directive."
            if session_cache_risk else "Session-like cookie cache directive is present, or no session-like cookie was set.",
            "Use Cache-Control: no-store on responses that establish or refresh authenticated sessions."
            if session_cache_risk else "",
        ))
    else:
        for check_id, severity, description in (
            ("AUTH-029", "high", "No Set-Cookie headers were observed."),
            ("AUTH-030", "high", "No Set-Cookie headers were observed."),
            ("AUTH-031", "medium", "No Set-Cookie headers were observed."),
            ("AUTH-032", "high", "No Set-Cookie headers were observed."),
            ("AUTH-033", "high", "No Set-Cookie headers were observed."),
            ("AUTH-034", "high", "No Set-Cookie headers were observed."),
            ("AUTH-035", "medium", "No Set-Cookie headers were observed."),
            ("AUTH-036", "medium", "No Set-Cookie headers were observed."),
        ):
            results.append(_result(check_id, "not_applicable", severity, description))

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
                with (
                    socket.create_connection(
                        (parsed.hostname, parsed.port or 443), timeout=TIMEOUT
                    ) as raw,
                    context.wrap_socket(raw, server_hostname=parsed.hostname),
                ):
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

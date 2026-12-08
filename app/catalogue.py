from __future__ import annotations

from app.models import CheckDefinition, Severity

# Only checks with matching executable logic and tests are marked implemented.
_ROWS = [
    ("WEB-002", "Content security policy header", "headers", "medium", "Inspect CSP response header."),
    ("WEB-005", "HTTP strict transport security header", "transport", "high", "Inspect HSTS response header."),
    ("WEB-006", "MIME sniffing protection header", "headers", "low", "Inspect X-Content-Type-Options."),
    ("WEB-007", "Referrer policy header", "privacy", "low", "Inspect Referrer-Policy."),
    ("WEB-008", "Permissions policy header", "headers", "low", "Inspect Permissions-Policy."),
    ("WEB-009", "Unsafe content security policy directives", "headers", "medium", "Flag basic unsafe CSP source expressions such as unsafe-inline, unsafe-eval, or wildcard sources."),
    ("WEB-010", "Clickjacking protection header", "headers", "medium", "Check X-Frame-Options or CSP frame-ancestors."),
    ("WEB-011", "Server technology disclosure", "information_disclosure", "low", "Inspect Server and X-Powered-By."),
    ("WEB-012", "Response content type present", "headers", "low", "Check response Content-Type."),
    ("WEB-013", "Sensitive response cache directive", "cache", "medium", "Inspect Cache-Control for private/no-store."),
    ("WEB-014", "Credentialed wildcard CORS", "api", "high", "Check wildcard origin combined with credentials."),
    ("WEB-015", "HTTPS scheme", "transport", "high", "Check submitted target scheme."),
    ("WEB-016", "Redirect response handling", "transport", "low", "Observe redirect without following it."),
    ("WEB-017", "security.txt presence", "disclosure", "info", "Request only the standard security.txt path."),
    ("WEB-018", "TLS certificate validation", "transport", "high", "Validate TLS handshake and certificate chain."),
    ("API-019", "JSON API response media type", "api", "info", "Identify JSON response media types on the submitted endpoint."),
    ("API-020", "Null-origin CORS trust", "api", "medium", "Flag Access-Control-Allow-Origin: null."),
    ("API-021", "Wildcard CORS origin policy", "api", "low", "Flag wildcard CORS origins for contextual review."),
    ("API-022", "Credentialed CORS configuration", "api", "medium", "Flag credentialed cross-origin access for allowlist review."),
    ("API-023", "Risky CORS methods", "api", "medium", "Flag TRACE or CONNECT in Access-Control-Allow-Methods."),
    ("API-024", "Wildcard CORS request headers", "api", "low", "Flag wildcard Access-Control-Allow-Headers."),
    ("API-025", "Sensitive exposed response headers", "api", "medium", "Flag exposure of authentication and cookie-related response headers."),
    ("API-026", "Public caching of JSON API responses", "api", "medium", "Flag public Cache-Control on JSON-like responses for sensitivity review."),
    ("API-027", "Stack trace leakage in error response", "api", "high", "Inspect error bodies for a small set of stack-trace and internal-path markers."),
    ("API-028", "Debug detail leakage in error response", "api", "high", "Inspect error bodies for common debug-page and verbose database-error markers."),
    ("AUTH-029", "Secure cookie attribute", "authentication", "high", "Check Secure on cookies set over HTTPS."),
    ("AUTH-030", "HttpOnly on session cookies", "authentication", "high", "Check HttpOnly on session-like cookies."),
    ("AUTH-031", "SameSite on session cookies", "authentication", "medium", "Check SameSite on session-like cookies."),
    ("AUTH-032", "SameSite=None requires Secure", "authentication", "high", "Check Secure when SameSite=None is used."),
    ("AUTH-033", "__Host- cookie prefix rules", "authentication", "high", "Check Secure, Path=/, and absence of Domain for __Host- cookies."),
    ("AUTH-034", "__Secure- cookie prefix rule", "authentication", "high", "Check Secure on cookies using the __Secure- prefix."),
    ("AUTH-035", "Duplicate cookie names", "authentication", "medium", "Flag duplicate Set-Cookie names that may cause ambiguous handling."),
    ("AUTH-036", "Session establishment cache policy", "authentication", "medium", "Check private/no-store cache directives when a session-like cookie is set."),
    ("AUTHZ-037", "Access-denial response recognition", "authorization", "info", "Record whether the submitted endpoint returned HTTP 401 or 403; this is not proof of access-control correctness."),
    ("AUTHZ-038", "WWW-Authenticate challenge on 401", "authorization", "low", "Check for a challenge header on HTTP 401 responses."),
    ("AUTHZ-039", "Public caching of denial responses", "authorization", "medium", "Flag public Cache-Control on HTTP 401/403 responses."),
    ("AUTHZ-040", "Public cache variation for auth context", "authorization", "medium", "Flag public caching of responses advertising authentication context without Vary: Authorization/Cookie."),
    ("AUTHZ-041", "Risky advertised HTTP methods", "authorization", "medium", "Flag TRACE or CONNECT in the Allow response header."),
    ("INP-042", "Password form using GET", "input_validation", "high", "Flag password forms that use GET or omit the method (HTML defaults to GET)."),
    ("INP-043", "Password form insecure destination", "input_validation", "high", "Flag password forms on HTTPS pages that submit to a non-HTTPS destination."),
    ("INP-044", "Cross-origin password form destination", "input_validation", "medium", "Flag password forms that submit to a different host for explicit review."),
    ("FILE-045", "File upload form uses POST", "file_handling", "high", "Flag file-input forms using GET or omitting the method (HTML defaults to GET)."),
    ("FILE-046", "File upload form multipart encoding", "file_handling", "medium", "Check that file-input forms declare enctype=multipart/form-data."),
    ("FILE-047", "Insecure file upload destination", "file_handling", "high", "Flag file-input forms on HTTPS pages that submit to a non-HTTPS destination."),
    ("FILE-048", "Cross-origin file upload destination", "file_handling", "medium", "Flag file-input forms that submit to a different host for explicit review."),
    ("CACHE-049", "Shared caching of cookie-setting responses", "database_and_cache", "high", "Flag Set-Cookie responses that advertise public or shared caching."),
    ("CACHE-050", "Cache policy on cookie-setting responses", "database_and_cache", "medium", "Check that responses setting cookies declare private or no-store caching."),
    ("DB-051", "Database technology response header disclosure", "database_and_cache", "low", "Flag database-related response headers that may disclose product or version details."),
    ("DB-052", "Database engine error disclosure", "database_and_cache", "high", "Inspect HTTP error bodies for a limited set of database-engine error signatures."),
    ("CODE-053", "Possible hard-coded credential", "source_code", "high", "Search supplied source text for credential-like literal assignments."),
    ("CODE-054", "TLS certificate verification disabled", "source_code", "high", "Search supplied source text for common disabled TLS verification options."),
    ("CODE-055", "Dynamic code execution primitive", "source_code", "medium", "Search supplied source text for eval and exec calls."),
    ("CODE-056", "Shell command execution pattern", "source_code", "high", "Search supplied source text for shell=True and os.system calls."),
    ("CODE-057", "Potentially unsafe deserialization", "source_code", "high", "Search supplied source text for pickle and yaml unsafe loading calls."),
    ("CODE-058", "Potential SQL string interpolation", "source_code", "medium", "Search supplied source text for common interpolated SQL execute patterns."),
    ("CODE-059", "Weak cryptographic hash primitive", "source_code", "medium", "Search supplied source text for MD5 and SHA-1 calls."),
    ("CODE-060", "Debug mode enabled in source", "source_code", "low", "Search supplied source text for debug=True assignments."),
    ("DEP-061", "Unpinned Python dependency", "dependencies_and_supply_chain", "medium", "Flag requirements entries without an explicit version constraint."),
    ("DEP-062", "Open-ended Python version constraint", "dependencies_and_supply_chain", "medium", "Flag Python version constraints without an upper bound."),
    ("DEP-063", "Direct URL or VCS dependency", "dependencies_and_supply_chain", "high", "Flag direct-source dependencies in requirements manifests."),
    ("DEP-064", "Editable Python dependency", "dependencies_and_supply_chain", "medium", "Flag editable requirements entries that are unsuitable for reproducible production installs."),
    ("DEP-065", "Insecure HTTP package index", "dependencies_and_supply_chain", "high", "Flag package index directives using plain HTTP."),
    ("DEP-066", "Wildcard or latest npm dependency", "dependencies_and_supply_chain", "medium", "Flag npm dependencies using wildcard or latest versions."),
    ("DEP-067", "npm lifecycle script present", "dependencies_and_supply_chain", "medium", "Flag install-time npm lifecycle scripts for manual review."),
    ("DEP-068", "Direct-source npm dependency", "dependencies_and_supply_chain", "high", "Flag npm dependencies sourced from Git or remote URLs."),
    ("CLOUD-069", "Privileged container enabled", "cloud_and_infrastructure", "high", "Flag privileged mode in Docker build configuration."),
    ("CLOUD-070", "Container may run as root", "cloud_and_infrastructure", "medium", "Flag Dockerfiles without an explicit USER instruction."),
    ("CLOUD-071", "Mutable latest container image tag", "cloud_and_infrastructure", "medium", "Flag Docker base images explicitly tagged latest."),
    ("CLOUD-072", "Possible secret in container build configuration", "cloud_and_infrastructure", "high", "Flag secret-like ARG or ENV declarations in Dockerfiles."),
    ("CLOUD-073", "World-accessible cloud ingress rule", "cloud_and_infrastructure", "high", "Flag Terraform ingress CIDRs open to all IPv4 or IPv6 sources."),
    ("CLOUD-074", "Privileged Kubernetes container security context", "cloud_and_infrastructure", "high", "Flag privileged: true in Kubernetes YAML."),
    ("CLOUD-075", "Kubernetes hostPath volume", "cloud_and_infrastructure", "high", "Flag hostPath volume declarations in Kubernetes YAML."),
    ("CLOUD-076", "Kubernetes workload may run as root", "cloud_and_infrastructure", "medium", "Flag runAsNonRoot: false or runAsUser: 0 in Kubernetes YAML."),
    ("MOB-077", "Android debugging enabled", "mobile", "high", "Flag android:debuggable=true in the application manifest."),
    ("MOB-078", "Android application backup enabled", "mobile", "medium", "Flag android:allowBackup=true for contextual backup-exposure review."),
    ("MOB-079", "Android cleartext traffic allowed", "mobile", "high", "Flag android:usesCleartextTraffic=true."),
    ("MOB-080", "Exported Android component lacks permission", "mobile", "high", "Flag explicitly exported Android components without an application permission."),
    ("MOB-081", "iOS App Transport Security broadly disabled", "mobile", "high", "Flag NSAllowsArbitraryLoads=true in Info.plist."),
    ("MOB-082", "iOS web content permits arbitrary loads", "mobile", "medium", "Flag NSAllowsArbitraryLoadsInWebContent=true."),
    ("MOB-083", "iOS domain exception permits insecure HTTP", "mobile", "medium", "Flag ATS exception domains allowing insecure HTTP loads."),
    ("MOB-084", "iOS document sharing enabled", "mobile", "medium", "Flag document sharing or in-place document access for contextual review."),
    ("PRIV-085", "Email address exposure", "privacy", "medium", "Find email-address patterns in supplied text without returning matched values."),
    ("PRIV-086", "Phone number exposure", "privacy", "medium", "Find phone-number-like patterns in supplied text without returning matched values."),
    ("PRIV-087", "Aadhaar-like identifier exposure", "privacy", "high", "Find 12-digit Aadhaar-like identifiers in supplied text without returning matched values."),
    ("PRIV-088", "PAN-like identifier exposure", "privacy", "high", "Find Indian PAN-like identifiers in supplied text without returning matched values."),
    ("PRIV-089", "JWT-like token exposure", "privacy", "high", "Find JWT-shaped token strings in supplied text without returning matched values."),
    ("PRIV-090", "Private key material exposure", "privacy", "critical", "Find PEM private-key boundary markers in supplied text."),
    ("PRIV-091", "Sensitive personal-data field names", "privacy", "medium", "Find common personal-data field names in supplied text for minimization review."),
    ("PRIV-092", "Payment-card number exposure", "privacy", "critical", "Find candidate payment-card numbers using length and Luhn validation without returning matched values."),
]

def get_catalogue() -> list[CheckDefinition]:
    return [
        CheckDefinition(
            id=check_id, title=title, category=category,
            description=description, severity=Severity(severity),
            mode=(
                "static" if category == "source_code"
                else "dependency" if category == "dependencies_and_supply_chain"
                else "cloud_static" if category == "cloud_and_infrastructure"
                else "mobile_static" if category == "mobile"
                else "privacy_static" if check_id.startswith("PRIV-")
                else "passive"
            ),
            implemented=True,
            remediation="Review the evidence and apply the recommended secure configuration.",
        )
        for check_id, title, category, severity, description in _ROWS
    ]

def catalogue_summary() -> dict:
    return {
        "implemented": len(_ROWS),
        "defined": len(_ROWS),
        "target": 1400,
        "roadmap_categories": {
            "web_and_transport": 180, "api": 160, "authentication": 100,
            "authorization": 90, "cookies_and_sessions": 70, "input_and_output": 100,
            "file_handling": 60, "database_and_cache": 80, "source_code": 70,
            "dependencies_and_supply_chain": 80, "cloud_and_infrastructure": 140,
            "mobile": 80, "privacy": 60, "operations_and_monitoring": 90,
            "email_and_dns": 40,
        },
        "note": "Only checks with executable scanner logic are counted as implemented. Remaining catalogue entries are roadmap work.",
    }

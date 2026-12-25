# SecurityCheck

SecurityCheck is an authorization-first application security assessment platform for owners and explicitly authorized testers. It currently provides a small passive web baseline scanner and a transparent score/coverage report.

> **Use only on assets you own or are explicitly authorized to assess.** The initial scanner makes a bounded HTTP GET to the submitted URL and a request to the standard `/.well-known/security.txt` path. It does not crawl, fuzz, brute-force, exploit, or follow redirects. Safe active scanning is disabled.

## Current implementation

- FastAPI backend with asset registration and explicit authorization-reference matching.
- 49 executable passive web/API/authentication/form/upload/database/cache checks, plus 8 static source-code checks, 8 dependency-manifest checks, 8 cloud-configuration checks, 8 mobile-manifest checks, 8 privacy-content checks, and 8 operations/monitoring configuration checks, and 8 email/DNS security checks, plus 8 static CI/CD workflow checks, and 8 OpenAPI contract-security checks, plus 8 authentication/JWT/session configuration checks.
- Evidence, severity, remediation, confidence, and result status for each check.
- Score excludes errored, skipped, and not-applicable checks; coverage is displayed separately.
- SSRF baseline blocks non-public DNS/IP destinations and embedded URL credentials.
- GitHub Actions CI runs Ruff and pytest.

Authentication checks inspect only Set-Cookie attributes returned by the submitted endpoint; authorization-surface checks inspect only the submitted response status and headers, and do not establish whether object- or function-level access control is correct; they do not attempt logins, brute force, MFA bypass, password reset, token replay, or account enumeration. They are passive heuristics based on one response. Input and file-upload checks inspect HTML form metadata only; they do not submit payloads, upload files, inspect local files, or prove server-side validation. Upload-form findings do not assess server-side file type validation, malware scanning, storage isolation, filename handling, or size limits. Database/cache checks inspect only response headers and a bounded error-body sample; they do not connect to databases, enumerate schemas, or prove that database credentials or data are protected. Cache findings are conservative configuration indicators and should be validated against the application's intended caching behavior. API checks are passive heuristics based on the single submitted endpoint response. They do not prove exploitability; error-body checks use a small marker list and may miss framework-specific disclosures.

The 1,400-entry CSV is a **planning catalogue**, not 1,400 implemented tests. A check is counted as implemented only when executable logic and tests exist. Do not advertise the roadmap count as scan coverage.

## Source-code analysis

`POST /api/v1/source-analysis` accepts source text up to 200,000 characters and runs eight regex-only checks (CODE-053–CODE-060). It never executes, imports, stores, or forwards submitted code. Findings report line numbers rather than matched source text. This is a narrow heuristic review: it can miss vulnerabilities and produce false positives, and it does not replace a language-aware SAST tool, dependency review, or human code review.

## Dependency manifest analysis

`POST /api/v1/dependency-analysis` accepts `requirements.txt`, `requirements-dev.txt`, `.requirements`, or `package.json` content up to 200,000 characters. It runs eight static checks for unpinned/open-ended Python requirements, direct-source and editable dependencies, insecure package indexes, wildcard npm versions, npm lifecycle scripts, and remote npm dependencies. It does not install, resolve, download, or execute packages. It is not a CVE/vulnerability database scan and does not verify package provenance or lockfile integrity.

## Cloud and infrastructure configuration analysis

`POST /api/v1/cloud-analysis` accepts Dockerfiles, Terraform `.tf` files, and Kubernetes `.yaml`/`.yml` content up to 200,000 characters. It checks common container privilege, image-tag, build-secret, public-ingress, and Kubernetes security-context patterns. It does not parse every configuration construct, contact cloud providers, deploy resources, or prove the effective permissions of an environment.

## Mobile application manifest analysis

`POST /api/v1/mobile-analysis` accepts Android `AndroidManifest.xml` or XML-formatted iOS `Info.plist` text up to 200,000 characters. It runs eight static checks (MOB-077–MOB-084) for Android debug mode, backup, cleartext traffic, exported components without permissions, iOS App Transport Security exceptions, and document-sharing settings. It does not unpack APK/IPA files, reverse engineer binaries, execute app code, contact devices, or test runtime behavior. Some settings (notably backups and document sharing) are contextual indicators, not automatic vulnerabilities.

## Privacy and personal-data exposure analysis

`POST /api/v1/privacy-analysis` accepts supplied text up to 200,000 characters and runs eight heuristic checks (PRIV-085–PRIV-092) for email/phone patterns, Aadhaar-like and PAN-like identifiers, JWT-shaped tokens, PEM private-key markers, sensitive field names, and Luhn-valid payment-card candidates. Findings contain line numbers only; matched values are not returned. Use synthetic or appropriately authorized, minimized samples. This does not establish legal compliance, discover data across a live system, or guarantee that all personal data is detected. Pattern matches can be false positives or miss formatted/encoded values.

## Operations and monitoring configuration analysis

`POST /api/v1/operations-analysis` accepts supplied configuration or source text up to 200,000 characters and runs eight bounded static heuristics (OPS-093–OPS-100) for debug logging, sensitive values in log statements, request-header logging, disabled audit/security alerting, zero log retention, disabled metrics/monitoring, and verbose error exposure. Findings contain line numbers only, not source lines or matched values. This does not inspect live log streams, verify alert delivery, measure retention enforcement, contact monitoring providers, or establish operational readiness; patterns may be missed or flagged out of context.

## Email and DNS security analysis

`POST /api/v1/email-dns-analysis` accepts a domain, user-supplied DNS record output, and optional sanitized email headers (each input is limited to 200,000 characters). It runs eight static checks (EMAIL-101–EMAIL-108) for MX presence, SPF presence and multiplicity, permissive SPF mechanisms, DMARC presence and monitoring-only policy, DKIM selector presence, and SPF/DKIM/DMARC results in supplied `Authentication-Results` headers.

This endpoint does **not** perform DNS lookups, SMTP connections, message delivery, mailbox access, or DNS changes. Results depend on the completeness and freshness of the supplied records and headers. DKIM presence means at least one selector record was supplied; it does not verify the key, selector coverage, or cryptographic signatures. A passing SPF/DMARC policy indicator does not establish alignment or delivery success. Use sanitized message headers and avoid submitting personal data.

## OpenAPI contract security analysis

`POST /api/v1/openapi-analysis` accepts an OpenAPI 3.x JSON/YAML document up to 200,000 characters. It runs eight static checks (API-117–API-124) for missing security schemes or requirements, operations without effective security, HTTP Basic, query-string API keys, plain-HTTP server URLs, sensitive-looking unsecured paths, and references to undefined security schemes.

The document is parsed with JSON or safe YAML loading. No described API is contacted, credentials are not tested, and no services or settings are changed. Findings are heuristic: a specification may intentionally expose public operations, and path-name matching is only a review hint. This does not validate the full OpenAPI schema, prove runtime enforcement, or replace API authorization testing.

## CI/CD workflow security analysis

`POST /api/v1/ci-cd-analysis` accepts a supplied YAML file under `.github/workflows/` up to 200,000 characters. It runs eight bounded static checks (CICD-109–CICD-116) for non-SHA-pinned actions, write-all permissions, `pull_request_target`, persisted checkout credentials, secret or untrusted event-data interpolation in run scripts, self-hosted runners, and common secret-printing commands.

This endpoint does **not** parse YAML into an execution model, run workflows, access repositories or secrets, contact GitHub, or change CI/CD settings. It is a line-pattern heuristic: it may miss equivalent syntax, aliases, multiline constructs, or indirect script execution, and may flag safe context-specific configurations. Review each result manually. A clean result is not proof that a pipeline is secure.

## Current passive web, API, form, upload, database, cache, source, dependency, cloud, mobile, privacy, operations, email/DNS, and CI/CD checks

| ID | Check |
|---|---|
| WEB-002 | Content-Security-Policy header presence |
| WEB-005 | Strict-Transport-Security header |
| WEB-006 | X-Content-Type-Options header |
| WEB-007 | Referrer-Policy header |
| WEB-008 | Permissions-Policy header |
| WEB-009 | Basic unsafe CSP source expressions |
| WEB-010 | Clickjacking frame protection |
| WEB-011 | Server technology header disclosure |
| WEB-012 | Response Content-Type presence |
| WEB-013 | Cache-Control private/no-store hint |
| WEB-014 | Wildcard CORS with credentials |
| WEB-015 | HTTPS scheme |
| WEB-016 | Redirect observed without following it |
| WEB-017 | Standard security.txt presence |
| WEB-018 | TLS certificate chain validation |
| API-019 | JSON API response media type |
| API-020 | Null-origin CORS trust |
| API-021 | Wildcard CORS origin policy |
| API-022 | Credentialed CORS configuration |
| API-023 | Risky CORS methods |
| API-024 | Wildcard CORS request headers |
| API-025 | Sensitive exposed response headers |
| API-026 | Public caching of JSON API responses |
| API-027 | Stack trace leakage in error response |
| API-028 | Debug detail leakage in error response |
| AUTH-029 | Secure cookie attribute |
| AUTH-030 | HttpOnly on session cookies |
| AUTH-031 | SameSite on session cookies |
| AUTH-032 | SameSite=None requires Secure |
| AUTH-033 | __Host- cookie prefix rules |
| AUTH-034 | __Secure- cookie prefix rule |
| AUTH-035 | Duplicate cookie names |
| AUTH-036 | Session establishment cache policy |
| AUTHZ-037 | Access-denial response recognition |
| AUTHZ-038 | WWW-Authenticate challenge on 401 |
| AUTHZ-039 | Public caching of denial responses |
| AUTHZ-040 | Public cache variation for auth context |
| AUTHZ-041 | Risky advertised HTTP methods |
| INP-042 | Password form using GET |
| INP-043 | Password form insecure destination |
| INP-044 | Cross-origin password form destination |
| FILE-045 | File upload form uses POST |
| FILE-046 | File upload form multipart encoding |
| FILE-047 | Insecure file upload destination |
| FILE-048 | Cross-origin file upload destination |
| CACHE-049 | Shared caching of cookie-setting responses |
| CACHE-050 | Cache policy on cookie-setting responses |
| DB-051 | Database technology response header disclosure |
| DB-052 | Database engine error disclosure |
| CODE-053 | Possible hard-coded credential |
| CODE-054 | TLS certificate verification disabled |
| CODE-055 | Dynamic code execution primitive |
| CODE-056 | Shell command execution pattern |
| CODE-057 | Potentially unsafe deserialization |
| CODE-058 | Potential SQL string interpolation |
| CODE-059 | Weak cryptographic hash primitive |
| CODE-060 | Debug mode enabled in source |
| DEP-061 | Unpinned Python dependency |
| DEP-062 | Open-ended Python version constraint |
| DEP-063 | Direct URL or VCS dependency |
| DEP-064 | Editable Python dependency |
| DEP-065 | Insecure HTTP package index |
| DEP-066 | Wildcard or latest npm dependency |
| DEP-067 | npm lifecycle script present |
| DEP-068 | Direct-source npm dependency |
| CLOUD-069 | Privileged container enabled |
| CLOUD-070 | Container may run as root |
| CLOUD-071 | Mutable latest container image tag |
| CLOUD-072 | Possible secret in container build configuration |
| CLOUD-073 | World-accessible cloud ingress rule |
| CLOUD-074 | Privileged Kubernetes container security context |
| CLOUD-075 | Kubernetes hostPath volume |
| CLOUD-076 | Kubernetes workload may run as root |
| MOB-077 | Android debugging enabled |
| MOB-078 | Android application backup enabled |
| MOB-079 | Android cleartext traffic allowed |
| MOB-080 | Exported Android component lacks permission |
| MOB-081 | iOS App Transport Security broadly disabled |
| MOB-082 | iOS web content permits arbitrary loads |
| MOB-083 | iOS domain exception permits insecure HTTP |
| MOB-084 | iOS document sharing enabled |\n| PRIV-085 | Email address exposure |\n| PRIV-086 | Phone number exposure |\n| PRIV-087 | Aadhaar-like identifier exposure |\n| PRIV-088 | PAN-like identifier exposure |\n| PRIV-089 | JWT-like token exposure |\n| PRIV-090 | Private key material exposure |\n| PRIV-091 | Sensitive personal-data field names |\n| PRIV-092 | Payment-card number exposure |
| OPS-093 | Debug logging or debug mode enabled |
| OPS-094 | Sensitive value referenced in a log statement |
| OPS-095 | Full request headers written to logs |
| OPS-096 | Audit logging explicitly disabled |
| OPS-097 | Security alerting explicitly disabled |
| OPS-098 | Log retention disabled or set to zero |
| OPS-099 | Monitoring or metrics explicitly disabled |
| OPS-100 | Verbose error or stack-trace exposure enabled |

Some checks are heuristic indicators. For example, a public landing page may not need private cache directives, and a missing header is not always exploitable. Findings must be reviewed in context.

## Authentication, JWT, and session configuration analysis

`POST /api/v1/auth-analysis` accepts supplied source/configuration text up to 200,000 characters (`.py`, `.js`, `.ts`, `.json`, `.yaml`, `.yml`, `.toml`, `.ini`, `.env`, or `.cfg`). It runs eight bounded static heuristics (AUTH-125–AUTH-132) for unsigned JWT algorithms, disabled or unobserved expiry validation, disabled issuer/audience validation, possible hard-coded signing secrets, weak password-hash patterns, disabled session-cookie flags, disabled session rotation, and disabled session timeouts.

Findings contain line numbers, not source lines or matched secret values. This is a regex-based review of only the submitted text: it may miss framework-specific or indirect configuration, and absence of a finding does not prove secure runtime behavior. It does not authenticate users, validate credentials, decode or replay tokens, inspect live sessions, access secret stores, or change authentication settings. Use synthetic or redacted snippets; never submit live credentials or signing keys.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e ".[dev]"
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for API documentation and `/health` for health status.

## API flow

1. Register an asset with `POST /api/v1/assets`, confirming authorization and providing an authorization reference.
2. Start a passive assessment with `POST /api/v1/assessments` using the same asset ID and authorization reference.
3. Retrieve assessment details from `GET /api/v1/assessments/{assessment_id}`.
4. Retrieve the score and findings from `GET /api/v1/assessments/{assessment_id}/report`.

## Roadmap

1. Harden network egress and DNS pinning to close DNS-rebinding/SSRF gaps.
2. Add deterministic scanner unit tests with mocked HTTP/TLS responses.
3. Add more passive web, API, file-handling, database-disclosure, and cache-configuration checks.
4. Expand authenticated, user-approved repository analysis and add lockfile/CVE intelligence.
5. Add isolated workers, persistent storage, accounts, frontend, report exports, and audit trails.
6. Expand the catalogue incrementally toward 1,400 distinct, tested checks.

## Limitations

This is an early development build, not a penetration-testing suite, certification, or guarantee of security. It has no production authentication, durable database, job queue, frontend, or production-grade egress controls yet. Do not expose it publicly or use it for sensitive production assessments until those controls are implemented and independently reviewed.


### Phase 15 email/DNS catalogue entries

| ID | Check |
|---|---|
| EMAIL-101 | Mail exchanger record present |
| EMAIL-102 | SPF record present |
| EMAIL-103 | Multiple SPF records |
| EMAIL-104 | Permissive SPF all mechanism |
| EMAIL-105 | DMARC record present |
| EMAIL-106 | DMARC monitoring-only policy |
| EMAIL-107 | DKIM selector record present |
| EMAIL-108 | Email authentication result failures |

## Phase 20 — API abuse protection and resource-exhaustion analysis

`POST /api/v1/rate-limit-analysis` accepts source/config text up to 200,000 characters and runs eight bounded static heuristics (RATE-141–RATE-148) for rate limiting, authentication throttling, request/upload bounds, concurrency/timeouts, pagination/batch caps, untrusted-input parsing, retry amplification, and forwarded-IP trust.

This endpoint does not generate traffic, load-test or attack live endpoints, contact infrastructure, or change settings. It is a line-pattern heuristic that may miss alternate syntax or flag safe code. Findings need manual review; a clean result is not proof of resilience. Production controls should be enforced at app, gateway/CDN, and infrastructure layers and validated with authorized testing.


## Phase 21 — SSRF and server-side URL-fetch configuration analysis

`POST /api/v1/ssrf-analysis` accepts supplied source/configuration text up to 200,000 characters and runs eight bounded static heuristics (SSRF-149–SSRF-156) for user-controlled fetches, weak URL validation, private destination blocking, redirects, DNS rebinding, unsafe schemes, response resource bounds, and proxy/metadata endpoint exposure.

This endpoint never fetches URLs, resolves DNS, or contacts services. It is a line-pattern heuristic that can miss alternate implementations or flag safe code; review findings in context. A clean result does not prove SSRF safety. Production fetchers need strict scheme/host allowlists, validated and pinned DNS/IP destinations, redirect-hop checks, egress filtering, timeouts, and response-size caps.

 
## Phase 22 — Secrets and credential lifecycle static analysis

`POST /api/v1/secrets-analysis` accepts redacted source/config text and runs SECR-157–SECR-164 heuristics for hard-coded secrets, secret logging, weak generation, plaintext handling, URL/CLI credential leakage, rotation, untrusted CI events, and environment/config exposure. It does not validate or store credentials. Pattern matches can be false positives; never submit real production secrets.

## Phase 23 — Cryptography and TLS configuration static analysis

`POST /api/v1/crypto-analysis` runs CRYPTO-165–CRYPTO-172 heuristics for weak hashes/ciphers, disabled TLS verification, obsolete protocols, short keys, predictable randomness, repeated IV/nonce indicators, and unauthenticated encryption. It does not perform cryptographic operations or prove implementation safety; use expert review and current standards.

## Phase 24 — HTTP security headers and browser policy analysis

`POST /api/v1/headers-analysis` accepts supplied header/config text and runs HDR-173–HDR-180 heuristics for CSP, HSTS, frame protection, MIME sniffing, referrer and permissions policies, sensitive caching, and mixed content. It does not contact a site or verify actual response headers. Context-specific policies can produce false positives.


 
## Phase 22 — Secrets and credential lifecycle static analysis

`POST /api/v1/secrets-analysis` accepts redacted source/config text and runs SECR-157–SECR-164 heuristics for hard-coded secrets, secret logging, weak generation, plaintext handling, URL/CLI credential leakage, rotation, untrusted CI events, and environment/config exposure. It does not validate or store credentials. Pattern matches can be false positives; never submit real production secrets.

## Phase 23 — Cryptography and TLS configuration static analysis

`POST /api/v1/crypto-analysis` runs CRYPTO-165–CRYPTO-172 heuristics for weak hashes/ciphers, disabled TLS verification, obsolete protocols, short keys, predictable randomness, repeated IV/nonce indicators, and unauthenticated encryption. It does not perform cryptographic operations or prove implementation safety; use expert review and current standards.

## Phase 24 — HTTP security headers and browser policy analysis

`POST /api/v1/headers-analysis` accepts supplied header/config text and runs HDR-173–HDR-180 heuristics for CSP, HSTS, frame protection, MIME sniffing, referrer and permissions policies, sensitive caching, and mixed content. It does not contact a site or verify actual response headers. Context-specific policies can produce false positives.

 
## Phase 25 — Input validation and injection risk static analysis

`POST /api/v1/input-validation-analysis` accepts source/config text up to 200,000 characters and runs INPUT-181–INPUT-188 heuristics for SQL construction, shell execution, unsafe HTML sinks, path traversal, unsafe deserialization, disabled validation, regex backtracking risk, and client-trusted upload metadata. It does not execute code or send attack payloads. These line-pattern checks can miss dataflow and framework-specific patterns; findings require manual review and a clean result is not proof of safety.

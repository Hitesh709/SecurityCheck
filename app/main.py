from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.auth_checks import analyze_auth_config
from app.authorization_checks import analyze_authorization_config
from app.catalogue import catalogue_summary, get_catalogue
from app.ci_cd_checks import analyze_ci_cd_workflow
from app.cloud_checks import analyze_cloud_config
from app.code_checks import analyze_source
from app.crypto_checks import analyze_crypto_config
from app.dependency_checks import analyze_manifest
from app.email_dns_checks import analyze_email_dns
from app.headers_checks import analyze_headers_config
from app.input_validation_checks import analyze_input_validation_config
from app.mobile_checks import analyze_mobile_config
from app.models import (
    Assessment,
    AssessmentCreate,
    Asset,
    AssetCreate,
    AuthAnalysisRequest,
    AuthorizationAnalysisRequest,
    CiCdAnalysisRequest,
    CloudAnalysisRequest,
    CryptoAnalysisRequest,
    DependencyAnalysisRequest,
    EmailDnsAnalysisRequest,
    HeadersAnalysisRequest,
    InputValidationAnalysisRequest,
    MobileAnalysisRequest,
    OpenApiAnalysisRequest,
    OperationsAnalysisRequest,
    PrivacyAnalysisRequest,
    RateLimitAnalysisRequest,
    SecretsAnalysisRequest,
    SourceAnalysisRequest,
    SsrfAnalysisRequest,
)
from app.openapi_checks import analyze_openapi_spec
from app.operations_checks import analyze_operations_config
from app.privacy_checks import analyze_privacy_content
from app.rate_limit_checks import analyze_rate_limit_config
from app.scanner import run_passive_checks, validate_public_target
from app.scoring import calculate_score
from app.secrets_checks import analyze_secrets_config
from app.ssrf_checks import analyze_ssrf_config

app = FastAPI(
    title="SecurityCheck API",
    version="0.1.0",
    description="Authorization-first application security assessment API.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

ASSETS: dict[str, Asset] = {}
ASSESSMENTS: dict[str, Assessment] = {}


def now() -> str:
    return datetime.now(UTC).isoformat()


@app.get("/", include_in_schema=False)
async def homepage():
    """Simple landing page for the SecurityCheck API and static scanner."""
    from fastapi.responses import HTMLResponse

    return HTMLResponse("""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecurityCheck | Application Security Scanner</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131c32;--line:#283653;--text:#eef3ff;--muted:#aab8d2;--accent:#61e6bd}
*{box-sizing:border-box}body{margin:0;font:16px system-ui,Segoe UI,sans-serif;background:radial-gradient(circle at 80% 0,#1c3152,var(--bg) 45%);color:var(--text)}
main{max-width:980px;margin:0 auto;padding:48px 22px}header{display:flex;align-items:center;gap:12px;font-weight:750;font-size:20px}.logo{background:var(--accent);color:#071a17;border-radius:12px;padding:10px;font-weight:900}
.hero{padding:64px 0 36px}.tag{color:var(--accent);font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:13px}h1{font-size:clamp(36px,6vw,60px);line-height:1.06;margin:14px 0}p{color:var(--muted);line-height:1.65;max-width:720px}.actions{display:flex;gap:12px;flex-wrap:wrap;margin:26px 0}.btn{display:inline-block;padding:12px 18px;border-radius:10px;text-decoration:none;font-weight:700;background:var(--accent);color:#081a17}.btn.secondary{background:var(--panel);color:var(--text);border:1px solid var(--line)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:26px 0}.card{background:#111a2d;border:1px solid var(--line);border-radius:15px;padding:20px}.card h2{font-size:18px;margin:0 0 8px}.card p{font-size:14px;margin:0}.status{display:inline-flex;align-items:center;gap:8px;color:var(--accent);font-size:14px}.dot{width:8px;height:8px;background:var(--accent);border-radius:50%}footer{border-top:1px solid var(--line);margin-top:36px;padding-top:20px;color:var(--muted);font-size:13px}a{color:var(--accent)}
</style>
</head>
<body><main>
<header><span class="logo">SC</span> SecurityCheck <span style="color:#aab8d2;font-weight:500">Application Security Scanner</span></header>
<section class="hero"><div class="tag">Static security analysis · API-first</div>
<h1>Find security risks.<br>Build with confidence.</h1>
<p>SecurityCheck offers a growing catalogue of application security checks and analysis endpoints for source snippets, dependency manifests, cloud and mobile configuration, CI/CD workflows, OpenAPI documents, authentication settings, and more.</p>
<div class="actions"><a class="btn" href="/docs">Open API Scanner Docs ↗</a><a class="btn secondary" href="/api/v1/catalogue">Browse Security Checks</a><a class="btn secondary" href="/health">Service Health</a></div>
<div class="status"><span class="dot"></span> API service online</div></section>
<section class="grid">
<div class="card"><h2>Source & Dependencies</h2><p>Static heuristics for code snippets and dependency manifests. No submitted code is executed.</p></div>
<div class="card"><h2>Cloud, Mobile & CI/CD</h2><p>Review configuration text for common security misconfigurations and risky workflow patterns.</p></div>
<div class="card"><h2>API & Authentication</h2><p>Inspect OpenAPI documents and supplied JWT/session/password-auth configuration for potential weaknesses.</p></div>
<div class="card"><h2>Authorized Assessments</h2><p>Assessment APIs require explicit authorization. Use only assets you own or have permission to test.</p></div>
</section>
<footer>SecurityCheck · API-first preview · Static checks are heuristic and do not replace a full professional security assessment.</footer>
</main></body></html>""")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "SecurityCheck"}


@app.get("/api/v1/catalogue")
async def catalogue():
    return {"summary": catalogue_summary(), "checks": [c.model_dump() for c in get_catalogue()]}


@app.post("/api/v1/source-analysis")
async def source_analysis(payload: SourceAnalysisRequest):
    """Analyze user-supplied source text using bounded regex heuristics only."""
    try:
        results = analyze_source(payload.source)
    except ValueError as exc:
        raise HTTPException(413, str(exc)) from exc
    return {
        "mode": "static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Heuristic source review only; no code is executed, imported, stored, or sent elsewhere.",
    }


@app.post("/api/v1/dependency-analysis")
async def dependency_analysis(payload: DependencyAnalysisRequest):
    """Inspect a supported dependency manifest without installing packages."""
    try:
        results = analyze_manifest(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "dependency",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static manifest heuristics only; dependencies are not installed, resolved, downloaded, or executed.",
    }


@app.post("/api/v1/cloud-analysis")
async def cloud_analysis(payload: CloudAnalysisRequest):
    """Inspect supported cloud configuration text without deploying or executing it."""
    try:
        results = analyze_cloud_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "cloud_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static configuration heuristics only; no cloud APIs are called and no resources are changed.",
    }



@app.post("/api/v1/mobile-analysis")
async def mobile_analysis(payload: MobileAnalysisRequest):
    """Inspect Android/iOS manifest text using bounded static checks only."""
    try:
        results = analyze_mobile_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "mobile_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Manifest-only heuristics; no APK/IPA is unpacked, no app code is executed, and no device or mobile service is contacted.",
    }


@app.post("/api/v1/privacy-analysis")
async def privacy_analysis(payload: PrivacyAnalysisRequest):
    """Scan supplied text for common personal-data and token exposure patterns."""
    try:
        results = analyze_privacy_content(payload.content)
    except ValueError as exc:
        raise HTTPException(413, str(exc)) from exc
    return {
        "mode": "privacy_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Heuristic text inspection only; matched values are never included in findings. This is not a compliance or data-discovery audit.",
    }


@app.post("/api/v1/operations-analysis")
async def operations_analysis(payload: OperationsAnalysisRequest):
    """Inspect supplied operational configuration text using bounded static heuristics."""
    try:
        results = analyze_operations_config(payload.content)
    except ValueError as exc:
        raise HTTPException(413, str(exc)) from exc
    return {
        "mode": "operations_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Heuristic text/configuration review only; no logs, monitoring services, alerts, or infrastructure are contacted or changed.",
    }


@app.post("/api/v1/email-dns-analysis")
async def email_dns_analysis(payload: EmailDnsAnalysisRequest):
    """Inspect user-supplied DNS records and mail headers; no DNS/SMTP requests are made."""
    try:
        results = analyze_email_dns(payload.domain, payload.dns_records, payload.email_headers)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "email_dns_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static analysis of supplied DNS output and optional email headers only; SecurityCheck performs no DNS lookup, SMTP connection, message delivery, or DNS change.",
    }



@app.post("/api/v1/ci-cd-analysis")
async def ci_cd_analysis(payload: CiCdAnalysisRequest):
    """Inspect supplied GitHub Actions workflow YAML using static heuristics only."""
    try:
        results = analyze_ci_cd_workflow(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "ci_cd_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static workflow-text heuristics only; no workflow is executed, no repository or secrets are accessed, and no CI/CD settings are changed.",
    }


@app.post("/api/v1/openapi-analysis")
async def openapi_analysis(payload: OpenApiAnalysisRequest):
    """Inspect supplied OpenAPI JSON/YAML using bounded static heuristics only."""
    try:
        results = analyze_openapi_spec(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "openapi_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static OpenAPI document analysis only; described APIs are not contacted, no credentials are tested, and no services or settings are changed.",
    }

@app.post("/api/v1/auth-analysis")
async def auth_analysis(payload: AuthAnalysisRequest):
    """Inspect supplied authentication source/config text using static heuristics only."""
    try:
        results = analyze_auth_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "auth_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static authentication source/configuration heuristics only; no login, credential validation, token replay, account access, or live settings changes are performed.",
    }




@app.post("/api/v1/authorization-analysis")
async def authorization_analysis(payload: AuthorizationAnalysisRequest):
    """Inspect supplied authorization source/config text using bounded static heuristics."""
    try:
        results = analyze_authorization_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "authorization_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static authorization/RBAC/IDOR heuristics only; no login, object access, role changes, or live requests are performed. Findings do not prove exploitability or correctness.",
    }



@app.post("/api/v1/rate-limit-analysis")
async def rate_limit_analysis(payload: RateLimitAnalysisRequest):
    """Review supplied source/config for abuse controls using bounded static heuristics."""
    try:
        results = analyze_rate_limit_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "rate_limit_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Static rate-limit/resource-abuse heuristics only. No traffic is generated, endpoints are not attacked, and no infrastructure is contacted or changed. Findings are not proof of exploitability or resilience.",
    }

@app.post("/api/v1/assets", response_model=Asset, status_code=201)
async def create_asset(payload: AssetCreate):
    if not payload.authorization_confirmed:
        raise HTTPException(400, "You must confirm authorization to assess this asset.")
    try:
        validate_public_target(str(payload.url))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    asset = Asset(id=str(uuid4()), created_at=now(), **payload.model_dump())
    ASSETS[asset.id] = asset
    return asset


@app.get("/api/v1/assets")
async def list_assets():
    return list(ASSETS.values())


@app.post("/api/v1/assessments", response_model=Assessment, status_code=201)
async def create_assessment(payload: AssessmentCreate):
    asset = ASSETS.get(payload.asset_id)
    if not asset:
        raise HTTPException(404, "Asset not found.")
    if not payload.authorization_confirmed:
        raise HTTPException(400, "Explicit authorization confirmation is required.")
    if payload.authorization_reference.strip() != asset.authorization_reference.strip():
        raise HTTPException(403, "Authorization reference does not match the registered asset.")
    assessment = Assessment(
        id=str(uuid4()), asset_id=asset.id, status="queued",
        mode=payload.mode, created_at=now(),
    )
    ASSESSMENTS[assessment.id] = assessment

    if payload.mode == "safe_active":
        assessment.status = "blocked"
        raise HTTPException(
            501,
            "Safe active scanning is not enabled in this initial release. Use passive assessment.",
        )

    try:
        results = await run_passive_checks(str(asset.url))
        score = calculate_score(
            results,
            eligible_checks=sum(check.mode == "passive" for check in get_catalogue()),
        )
    except ValueError as exc:
        assessment.status = "failed"
        raise HTTPException(400, str(exc)) from exc

    assessment.status = "completed"
    assessment.completed_at = now()
    assessment.results = results
    assessment.score = score.score
    assessment.coverage_percent = score.coverage_percent
    assessment.counts = score.counts
    return assessment


@app.get("/api/v1/assessments")
async def list_assessments():
    return list(ASSESSMENTS.values())


@app.get("/api/v1/assessments/{assessment_id}")
async def get_assessment(assessment_id: str):
    assessment = ASSESSMENTS.get(assessment_id)
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    return assessment


@app.get("/api/v1/assessments/{assessment_id}/report")
async def assessment_report(assessment_id: str):
    assessment = ASSESSMENTS.get(assessment_id)
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    score = calculate_score(
        assessment.results,
        eligible_checks=sum(check.mode == "passive" for check in get_catalogue()),
    )
    return {
        "assessment": assessment,
        "score": score.model_dump(),
        "findings": [
            result.model_dump() for result in assessment.results
            if result.status in {"fail", "error"}
        ],
        "notice": "This automated assessment is not a penetration test, certification, or guarantee of security.",
    }


@app.post("/api/v1/ssrf-analysis")
async def ssrf_analysis(payload: SsrfAnalysisRequest):
    """Review supplied source/config text for SSRF risks without making requests."""
    try:
        results = analyze_ssrf_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "mode": "ssrf_static",
        "executed": False,
        "results": [result.model_dump() for result in results],
        "notice": "Passive SSRF source/config heuristics only; no URLs are fetched, DNS is not queried, and no services or settings are changed.",
    }

@app.post("/api/v1/secrets-analysis")
async def secrets_analysis(payload: SecretsAnalysisRequest):
    try:
        results = analyze_secrets_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"secrets_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static secret-handling heuristics only; no secrets are validated, stored, transmitted, or changed. Use redacted samples."}

@app.post("/api/v1/crypto-analysis")
async def crypto_analysis(payload: CryptoAnalysisRequest):
    try:
        results = analyze_crypto_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"crypto_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static cryptography configuration heuristics only; no cryptographic operations, credentials, or remote systems are tested."}

@app.post("/api/v1/headers-analysis")
async def headers_analysis(payload: HeadersAnalysisRequest):
    try:
        results = analyze_headers_config(payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"headers_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static header and browser-policy text heuristics only; no website is contacted and actual response behavior is not verified."}

@app.post("/api/v1/secrets-analysis")
async def secrets_analysis(payload: SecretsAnalysisRequest):
    try:
        results = analyze_secrets_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"secrets_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static secret-handling heuristics only; no secrets are validated, stored, transmitted, or changed. Use redacted samples."}

@app.post("/api/v1/crypto-analysis")
async def crypto_analysis(payload: CryptoAnalysisRequest):
    try:
        results = analyze_crypto_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"crypto_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static cryptography configuration heuristics only; no cryptographic operations, credentials, or remote systems are tested."}

@app.post("/api/v1/headers-analysis")
async def headers_analysis(payload: HeadersAnalysisRequest):
    try:
        results = analyze_headers_config(payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"headers_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static header and browser-policy text heuristics only; no website is contacted and actual response behavior is not verified."}

@app.post("/api/v1/input-validation-analysis")
async def input_validation_analysis(payload: InputValidationAnalysisRequest):
    try:
        results = analyze_input_validation_config(payload.filename, payload.content)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"mode":"input_validation_static","executed":False,"results":[r.model_dump() for r in results],"notice":"Static input-validation and injection heuristics only; no payloads are sent to live systems, no code is executed, and no services are contacted."}

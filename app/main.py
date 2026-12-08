from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.auth_checks import analyze_auth_config
from app.catalogue import catalogue_summary, get_catalogue
from app.ci_cd_checks import analyze_ci_cd_workflow
from app.cloud_checks import analyze_cloud_config
from app.code_checks import analyze_source
from app.dependency_checks import analyze_manifest
from app.email_dns_checks import analyze_email_dns
from app.mobile_checks import analyze_mobile_config
from app.models import (
    Assessment,
    AuthAnalysisRequest,
    AssessmentCreate,
    Asset,
    AssetCreate,
    CiCdAnalysisRequest,
    CloudAnalysisRequest,
    DependencyAnalysisRequest,
    EmailDnsAnalysisRequest,
    MobileAnalysisRequest,
    OpenApiAnalysisRequest,
    OperationsAnalysisRequest,
    PrivacyAnalysisRequest,
    SourceAnalysisRequest,
)
from app.openapi_checks import analyze_openapi_spec
from app.operations_checks import analyze_operations_config
from app.privacy_checks import analyze_privacy_content
from app.scanner import run_passive_checks, validate_public_target
from app.scoring import calculate_score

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

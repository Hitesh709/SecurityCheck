from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, HttpUrl, field_validator


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"
    SKIPPED = "skipped"
    NOT_APPLICABLE = "not_applicable"
    NOT_RUN = "not_run"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: HttpUrl
    authorization_confirmed: bool
    authorization_reference: str = Field(min_length=5, max_length=500)

    @field_validator("authorization_reference")
    @classmethod
    def nonempty_reference(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 5:
            raise ValueError("Provide a meaningful authorization reference.")
        return value


class Asset(AssetCreate):
    id: str
    created_at: str


class SourceAnalysisRequest(BaseModel):
    source: str = Field(min_length=1, max_length=200_000)


class DependencyAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=200_000)


class CloudAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=200_000)


class MobileAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=200_000)


class PrivacyAnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


class OperationsAnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


class EmailDnsAnalysisRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    dns_records: str = Field(min_length=1, max_length=200_000)
    email_headers: str = Field(default="", max_length=200_000)


class CiCdAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class OpenApiAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class AuthAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class AuthorizationAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class RateLimitAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class InputValidationAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class SecretsAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class SecretsAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class CryptoAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class HeadersAnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


class SsrfAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class CryptoAnalysisRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=200_000)


class HeadersAnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


class AssessmentCreate(BaseModel):
    asset_id: str
    mode: str = Field(default="passive", pattern="^(passive|safe_active)$")
    authorization_confirmed: bool
    authorization_reference: str = Field(min_length=5, max_length=500)


class CheckDefinition(BaseModel):
    id: str
    title: str
    category: str
    description: str
    severity: Severity
    mode: str = "passive"
    implemented: bool = False
    rationale: str = ""
    remediation: str = ""


class CheckResult(BaseModel):
    check_id: str
    status: CheckStatus
    severity: Severity
    evidence: str = ""
    remediation: str = ""
    confidence: float = Field(default=0.0, ge=0, le=1)


class Assessment(BaseModel):
    id: str
    asset_id: str
    status: str
    mode: str
    created_at: str
    completed_at: str | None = None
    score: int | None = None
    coverage_percent: float = 0
    counts: dict[str, int] = Field(default_factory=dict)
    results: list[CheckResult] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    score: int
    coverage_percent: float
    eligible_checks: int
    completed_checks: int
    counts: dict[str, int]
    status: str
    methodology: str
    limitations: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)

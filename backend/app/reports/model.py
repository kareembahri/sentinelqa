"""The content of a report. JSON reports are exactly this model; its JSON Schema is
published at GET /api/reports/schema and in backend/report.schema.json."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION: Literal["1.0"] = "1.0"


class ReportTarget(BaseModel):
    name: str
    base_url: str
    is_lab: bool


class ReportScan(BaseModel):
    id: str
    type: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    settings: dict[str, Any]
    notes: list[str]


class ReportFinding(BaseModel):
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    status: Literal["confirmed", "suspected", "informational", "false_positive"]
    confidence: str
    found_by: str
    category: str
    url: str | None
    parameter: str | None
    cwe: str | None
    owasp_category: str | None
    evidence: dict[str, Any] = Field(description="Proof stored by the tool; cookies, tokens and passwords removed")
    reproduction_steps: str | None
    remediation: str | None
    verification_guidance: str | None
    verified_at: datetime | None


class ReportFindings(BaseModel):
    confirmed: list[ReportFinding]
    suspected: list[ReportFinding]
    informational: list[ReportFinding]
    false_positive: list[ReportFinding]


class ReportTest(BaseModel):
    description: str
    module: str
    kind: str
    outcome: Literal["passed", "failed", "skipped", "error"]
    duration_ms: int | None
    failure_message: str | None


class ReportTests(BaseModel):
    total: int
    passed: int
    failed: int
    skipped: int
    error: int
    pass_rate: float | None = Field(description="passed / (passed + failed + error); null when nothing ran")
    results: list[ReportTest]


class ReportLink(BaseModel):
    source_url: str
    target_url: str
    status_code: int | None
    result: str
    detail: str | None


class ReportCrawl(BaseModel):
    pages: int
    error_pages: int
    avg_response_ms: int | None
    accessibility_issues: int
    problem_links: list[ReportLink]


class ReportSummary(BaseModel):
    findings_by_severity: dict[str, int] = Field(description="Excludes false positives")
    findings_by_status: dict[str, int]
    tests_passed: int
    tests_total: int
    pass_rate: float | None
    pages_crawled: int
    problem_links: int
    highlights: list[str] = Field(description="Plain-language summary written by SentinelQA from the numbers (not AI)")


class ReportAiSummary(BaseModel):
    ai_generated: Literal[True] = True
    label: str = "AI-generated · not checked by a person"
    model: str
    created_at: datetime
    content: str


class Report(BaseModel):
    schema_version: Literal["1.0"] = SCHEMA_VERSION
    title: str
    generated_at: datetime
    generated_by: str
    tool: str
    target: ReportTarget
    scans: list[ReportScan]
    summary: ReportSummary
    findings: ReportFindings
    tests: ReportTests | None
    crawl: ReportCrawl | None
    ai_summaries: list[ReportAiSummary]
    limitations: list[str]

"""Request and response models.

Every request body is validated here before any code touches it:
types, lengths and allowed values. `extra="forbid"` rejects unknown fields,
so a client cannot sneak in something like {"role": "admin"} where it does
not belong (mass assignment).
"""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, ValidationError, model_validator

from app.models import (
    Confidence,
    FindingStatus,
    InsightKind,
    LinkResult,
    Role,
    ScanStatus,
    ScanType,
    ScheduleFrequency,
    Severity,
    TestKind,
    TestOutcome,
)

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128  # long enough for passphrases, short enough to stop hashing DoS

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- auth


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)


class CsrfOut(BaseModel):
    csrf_token: str


class RegisterRequest(StrictModel):
    """Ask for an account. It starts switched off, with the viewer role, until an admin approves it."""

    display_name: Name
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)


class MessageOut(BaseModel):
    detail: str


class TwoFactorChallenge(BaseModel):
    """Answer to a correct password when the account uses two-factor login."""

    two_factor_required: Literal[True] = True
    challenge: str


class TwoFactorLogin(StrictModel):
    challenge: str = Field(min_length=10, max_length=2048)
    code: str = Field(min_length=6, max_length=20, description="6-digit code from the app, or a recovery code")


class TotpSetupOut(BaseModel):
    secret: str
    otpauth_uri: str


class TotpCode(StrictModel):
    code: str = Field(min_length=6, max_length=20)


class TotpDisable(StrictModel):
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)
    code: str = Field(min_length=6, max_length=20)


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


# ---------------------------------------------------------------- users


class UserCreate(StrictModel):
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)
    role: Role = Role.VIEWER


class ProfileUpdate(StrictModel):
    """Your own profile. An empty name removes it."""

    display_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=100)] | None = None


class UserUpdate(StrictModel):
    role: Role | None = None
    is_active: bool | None = None
    unlock: bool = False
    reset_two_factor: bool = False  # for a lost phone: the person can log in with the password again


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str | None = None
    role: Role
    is_active: bool
    locked_until: datetime | None
    totp_enabled: bool = False
    created_at: datetime


# ---------------------------------------------------------------- targets


class TargetCreate(StrictModel):
    name: Name
    base_url: str = Field(min_length=1, max_length=2048, examples=["http://juice-shop:3000"])
    is_lab: bool = False


class TargetUpdate(StrictModel):
    name: Name | None = None
    is_lab: bool | None = None


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    base_url: str
    host: str
    is_lab: bool
    created_by: uuid.UUID
    created_at: datetime


# ---------------------------------------------------------------- audit


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: uuid.UUID | None
    action: str
    object_type: str | None
    object_id: str | None
    ip: str | None
    details: dict[str, Any]
    created_at: datetime


# ---------------------------------------------------------------- scans

DEFAULT_EXCLUDE_PATTERNS = ["logout", "signout", "sign-out", "delete"]

ExcludePattern = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class CrawlOptions(StrictModel):
    """Limits for a crawl. The upper bounds are enforced server-side and cannot be raised by clients."""

    max_pages: int = Field(150, ge=1, le=500, description="Pages to fetch and analyse")
    max_depth: int = Field(5, ge=0, le=10, description="Clicks away from the start page")
    max_duration_s: int = Field(900, ge=10, le=1800, description="Hard time limit for the whole scan")
    timeout_s: int = Field(10, ge=1, le=30, description="Timeout for a single request")
    delay_ms: int = Field(100, ge=0, le=5000, description="Pause between requests")
    max_links: int = Field(500, ge=1, le=2000, description="Extra link targets to check")
    use_robots: bool = Field(True, description="Use robots.txt and sitemaps to discover pages")
    exclude_patterns: list[ExcludePattern] = Field(
        default_factory=lambda: list(DEFAULT_EXCLUDE_PATTERNS),
        max_length=20,
        description="URLs containing any of these texts are never requested",
    )


class QaOptions(StrictModel):
    """Options for a browser QA run (Playwright + Pytest)."""

    profile: Literal["generic", "juice_shop"] = Field(
        "generic",
        description="generic: read-only checks for any site. juice_shop: also logs in and registers users (lab targets only)",
    )
    max_duration_s: int = Field(900, ge=60, le=1800, description="Hard time limit for the whole test run")
    timeout_s: int = Field(15, ge=2, le=60, description="Timeout for a single browser action")


class SecurityOptions(StrictModel):
    """Options for a security scan."""

    active: bool = Field(
        False,
        description="Also run OWASP ZAP's spider and active scan (attack payloads). Lab targets only.",
    )
    timeout_s: int = Field(10, ge=1, le=30, description="Timeout for a single request")
    zap_spider_minutes: int = Field(3, ge=1, le=15, description="Time limit for ZAP's spider")
    zap_active_scan_minutes: int = Field(10, ge=1, le=60, description="Time limit for ZAP's active scan")
    zap_ajax_spider: bool = Field(
        False,
        description="Also run ZAP's AJAX spider (a real browser inside ZAP) to find pages built by JavaScript. Slower.",
    )


OPTION_MODELS: dict[ScanType, type[StrictModel]] = {
    ScanType.CRAWL: CrawlOptions,
    ScanType.QA: QaOptions,
    ScanType.SECURITY: SecurityOptions,
}


class ScanCreate(StrictModel):
    target_id: uuid.UUID
    type: ScanType = ScanType.CRAWL
    options: dict[str, Any] = Field(
        default_factory=dict,
        description="CrawlOptions for type=crawl, QaOptions for type=qa. Missing values use the defaults.",
    )

    @model_validator(mode="after")
    def _validate_options_for_type(self) -> "ScanCreate":
        model = OPTION_MODELS.get(self.type)
        if model is not None:  # unsupported types are refused by the endpoint with a clear message
            try:
                self.options = model.model_validate(self.options).model_dump()
            except ValidationError as exc:
                problems = "; ".join(
                    f"{'.'.join(str(part) for part in error['loc']) or 'options'}: {error['msg']}" for error in exc.errors()
                )
                raise ValueError(f"Invalid options for a {self.type.value} scan: {problems}") from None
        return self


class ScanStep(BaseModel):
    """One line of a scan's live log: when, and what the worker did."""

    at: datetime
    text: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    started_by: uuid.UUID
    type: ScanType
    status: ScanStatus
    progress_pct: int
    config: dict[str, Any]
    error_message: str | None
    notes: list[str] | None
    current_step: str | None = None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanSummary(BaseModel):
    pages: int
    http_error_pages: int
    avg_response_ms: int | None
    max_response_ms: int | None
    links_total: int
    links_by_result: dict[str, int]
    accessibility_issues: int


class ReconForm(BaseModel):
    page: str
    action: str
    method: str
    fields: list[str]


class ReconParameter(BaseModel):
    url: str
    parameters: list[str]


class ReconSummary(BaseModel):
    """Surface Reconnaissance: what the site is built with and where it accepts input."""

    technologies: list[str]
    forms: list[ReconForm]
    parameters: list[ReconParameter]
    duplicate_titles: dict[str, list[str]]
    missing_descriptions: list[str]
    slow_pages: list[str]
    long_redirect_chains: list[str]


class ScanDetail(ScanOut):
    summary: ScanSummary
    tests: "TestSummary"
    findings: "FindingSummary"
    recon: ReconSummary | None = None
    activity: list[ScanStep] = Field(default_factory=list)


class PageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    status_code: int | None
    response_ms: int | None
    depth: int
    title: str | None
    meta: dict[str, Any]
    a11y_issues: list[Any]


class LinkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_url: str
    target_url: str
    internal: bool
    status_code: int | None
    redirect_chain: list[Any]
    result: LinkResult
    detail: str | None


class TestResultOut(BaseModel):
    __test__ = False  # not a pytest test class

    id: uuid.UUID
    key: str
    module: str
    kind: TestKind
    description: str
    outcome: TestOutcome
    duration_ms: int | None
    failure_message: str | None
    has_screenshot: bool
    has_video: bool = False
    diagnostics: dict[str, Any]


class TestSummary(BaseModel):
    __test__ = False

    total: int
    passed: int
    failed: int
    skipped: int
    error: int


# ---------------------------------------------------------------- findings


class FindingSummary(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_status: dict[str, int]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    source: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    url: str | None
    parameter: str | None
    evidence: dict[str, Any]
    reproduction_steps: str | None
    remediation: str | None
    verification_guidance: str | None
    cwe: str | None
    owasp_category: str | None
    verified_by: uuid.UUID | None
    verified_at: datetime | None
    # True when the evidence and reproduction steps were left out because the reader is a viewer.
    details_hidden: bool = False


NOTE_REQUIRED = frozenset({FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE})
MIN_VERDICT_NOTE = 5


class FindingUpdate(StrictModel):
    """A person's verdict after checking a finding by hand."""

    status: FindingStatus
    note: str | None = Field(None, max_length=1000, description="Why: what you checked and what you saw")

    @model_validator(mode="after")
    def _settling_verdicts_need_a_note(self) -> "FindingUpdate":
        # "Confirmed" and "false positive" settle the question, so the audit log must say why.
        # The dashboard asks for this too; checking it here means no client can skip it.
        if self.status in NOTE_REQUIRED and len((self.note or "").strip()) < MIN_VERDICT_NOTE:
            raise ValueError(
                f"A note of at least {MIN_VERDICT_NOTE} characters is required to mark a finding {self.status.value}"
            )
        return self


ScanDetail.model_rebuild()  # resolve the forward references to TestSummary and FindingSummary


# ---------------------------------------------------------------- dashboard overview


class OverviewScans(BaseModel):
    total: int
    by_status: dict[str, int]
    by_type: dict[str, int]


class OverviewFindings(BaseModel):
    scans_counted: int  # latest completed security scan of each target
    total: int
    open: int  # suspected + confirmed
    by_severity: dict[str, int]
    by_status: dict[str, int]


class OverviewTests(BaseModel):
    __test__ = False

    scans_counted: int  # latest completed QA scan of each target
    total: int
    passed: int
    failed: int
    skipped: int
    error: int
    pass_rate: float | None  # passed / (passed + failed + error); None when nothing ran


class OverviewOut(BaseModel):
    targets: int
    scans: OverviewScans
    findings: OverviewFindings
    tests: OverviewTests
    recent_scans: list[ScanOut]


# ---------------------------------------------------------------- AI insights (Phase 7)


class AiStatus(BaseModel):
    enabled: bool
    model: str | None  # shown so people know which AI wrote an answer; never the key


class AiInsightOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    finding_id: uuid.UUID | None
    kind: InsightKind
    content: str
    model: str
    created_at: datetime


# ---------------------------------------------------------------- security grades


class TargetScore(BaseModel):
    """The A-F grade of one website, from its latest completed security scan."""

    target_id: uuid.UUID
    target_name: str
    grade: str | None  # None until the website has had a security scan
    score: int | None
    scan_id: uuid.UUID | None
    scanned_at: datetime | None
    open_by_severity: dict[str, int]


# ---------------------------------------------------------------- live activity


class ActivityEvent(BaseModel):
    """One line of the Overview's live activity feed. Never contains evidence or emails."""

    kind: Literal[
        "scan_queued", "scan_running", "scan_completed", "scan_failed", "scan_cancelled",
        "finding_confirmed", "finding_false_positive",
    ]
    at: datetime
    text: str
    link: str
    severity: Severity | None = None


# ---------------------------------------------------------------- scheduled scans


class ScheduleCreate(StrictModel):
    target_id: uuid.UUID
    type: ScanType
    frequency: ScheduleFrequency
    options: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_options(self) -> "ScheduleCreate":
        # Same rules as a scan started by hand (ScanCreate checks the options for this type).
        checked = ScanCreate(target_id=self.target_id, type=self.type, options=self.options)
        self.options = checked.options
        return self


class ScheduleUpdate(StrictModel):
    enabled: bool


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    target_name: str = ""
    type: ScanType
    frequency: ScheduleFrequency
    options: dict[str, Any]
    enabled: bool
    next_run_at: datetime
    last_run_at: datetime | None
    last_scan_id: uuid.UUID | None
    last_error: str | None
    created_at: datetime



# ---------------------------------------------------------------- comparing two scans


class ComparedFinding(BaseModel):
    id: uuid.UUID
    title: str
    severity: Severity
    status: FindingStatus
    url: str | None


class ScanComparison(BaseModel):
    """What changed since the previous completed security scan of the same website."""

    scan_id: uuid.UUID
    previous_scan_id: uuid.UUID | None  # None when this is the first security scan
    previous_finished_at: datetime | None
    new: list[ComparedFinding]  # open now, not seen before
    fixed: list[ComparedFinding]  # open before, gone now (taken from the previous scan)
    still_open: list[ComparedFinding]  # open in both

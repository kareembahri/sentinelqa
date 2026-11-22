"""Scans: start, follow, cancel, and read results.

POST /api/scans only *queues* a scan (HTTP 202 Accepted). The worker process
runs it; the dashboard polls GET /api/scans/{id} for progress.
"""

import uuid
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import func, select

from app.audit import client_ip, record
from app.config import get_settings
from app.models import (
    Finding,
    FindingStatus,
    Job,
    JobState,
    Link,
    LinkResult,
    Page,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
    Target,
    TestCase,
    TestOutcome,
    TestResult,
)
from app.schemas import (
    ComparedFinding,
    FindingSummary,
    LinkOut,
    PageOut,
    ReconForm,
    ReconParameter,
    ReconSummary,
    ScanComparison,
    ScanCreate,
    ScanDetail,
    ScanOut,
    ScanSummary,
    TestResultOut,
    TestSummary,
)
from app.security.deps import CSRF_DOC, DbSession, TesterUser, ViewerUser
from app.security.rate_limit import limiter
from app.security.target_guard import TargetValidationError, validate_target

router = APIRouter(prefix="/scans", tags=["scans"])

AVAILABLE_TYPES = frozenset({ScanType.CRAWL, ScanType.QA, ScanType.SECURITY})
# QA profiles that create accounts or other data on the target.
STATE_CHANGING_QA_PROFILES = frozenset({"juice_shop"})
MAX_ACTIVE_SCANS_PER_USER = 3
ACTIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def _get_scan(db: DbSession, scan_id: uuid.UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


def _summary(db: DbSession, scan_id: uuid.UUID) -> ScanSummary:
    pages = db.scalar(select(func.count()).select_from(Page).where(Page.scan_id == scan_id)) or 0
    http_errors = (
        db.scalar(
            select(func.count()).select_from(Page).where(Page.scan_id == scan_id, Page.status_code >= 400)
        )
        or 0
    )
    avg_ms, max_ms = db.execute(
        select(func.avg(Page.response_ms), func.max(Page.response_ms)).where(Page.scan_id == scan_id)
    ).one()
    by_result = {
        result.value: count
        for result, count in db.execute(
            select(Link.result, func.count()).where(Link.scan_id == scan_id).group_by(Link.result)
        ).all()
    }
    issues = sum(len(row or []) for row in db.scalars(select(Page.a11y_issues).where(Page.scan_id == scan_id)))
    return ScanSummary(
        pages=pages,
        http_error_pages=http_errors,
        avg_response_ms=round(avg_ms) if avg_ms is not None else None,
        max_response_ms=max_ms,
        links_total=sum(by_result.values()),
        links_by_result={result.value: by_result.get(result.value, 0) for result in LinkResult},
        accessibility_issues=issues,
    )


SLOW_PAGE_MS = 3000
RECON_LIST_LIMIT = 100


def _recon(db: DbSession, scan_id: uuid.UUID) -> ReconSummary:
    """Surface Reconnaissance: technologies, the input points (forms and URL parameters) and page quality."""
    pages = db.execute(
        select(Page.url, Page.title, Page.meta, Page.response_ms, Page.status_code).where(Page.scan_id == scan_id).order_by(Page.depth)
    ).all()
    technologies: dict[str, None] = {}
    forms: list[ReconForm] = []
    titles: dict[str, list[str]] = defaultdict(list)
    missing_descriptions: list[str] = []
    slow: list[str] = []
    long_chains: list[str] = []
    parameters: dict[str, set[str]] = defaultdict(set)
    for url, title, meta, response_ms, status_code in pages:
        meta = meta or {}
        for name in meta.get("technologies", []):
            technologies.setdefault(str(name), None)
        for form in meta.get("forms", [])[:10]:
            if len(forms) < RECON_LIST_LIMIT:
                forms.append(ReconForm(page=url, action=str(form.get("action") or url)[:300], method=str(form.get("method", "get"))[:10],
                                       fields=[str(field)[:100] for field in form.get("fields", [])][:30]))
        ok_html = status_code is not None and 200 <= status_code < 300 and "html" in str(meta.get("content_type", ""))
        if ok_html and title:
            titles[title].append(url)
        if ok_html and not str(meta.get("description", "")).strip():
            missing_descriptions.append(url)
        if response_ms is not None and response_ms > SLOW_PAGE_MS:
            slow.append(f"{url} ({response_ms / 1000:.1f} s)")
        if int(meta.get("redirects", 0) or 0) > 3:
            long_chains.append(url)
        query = urlsplit(url).query
        if query:
            parameters[url.split("?", 1)[0]].update(name for name, _ in parse_qsl(query, keep_blank_values=True))
    for target_url in db.scalars(select(Link.target_url).where(Link.scan_id == scan_id, Link.internal.is_(True))):
        query = urlsplit(target_url).query
        if query:
            parameters[target_url.split("?", 1)[0]].update(name for name, _ in parse_qsl(query, keep_blank_values=True))
    return ReconSummary(
        technologies=sorted(technologies),
        forms=forms,
        parameters=[ReconParameter(url=url, parameters=sorted(names)[:30]) for url, names in sorted(parameters.items()) if names][:RECON_LIST_LIMIT],
        duplicate_titles={title: urls[:10] for title, urls in titles.items() if len(urls) > 1},
        missing_descriptions=missing_descriptions[:RECON_LIST_LIMIT],
        slow_pages=slow[:RECON_LIST_LIMIT],
        long_redirect_chains=long_chains[:RECON_LIST_LIMIT],
    )


def _finding_summary(db: DbSession, scan_id: uuid.UUID) -> FindingSummary:
    severity_rows = db.execute(
        select(Finding.severity, func.count()).where(Finding.scan_id == scan_id).group_by(Finding.severity)
    ).all()
    status_rows = db.execute(
        select(Finding.status, func.count()).where(Finding.scan_id == scan_id).group_by(Finding.status)
    ).all()
    by_severity = {key: count for key, count in severity_rows}
    by_status = {key: count for key, count in status_rows}
    return FindingSummary(
        total=sum(by_severity.values()),
        by_severity={level.value: by_severity.get(level, 0) for level in Severity},
        by_status={state.value: by_status.get(state, 0) for state in FindingStatus},
    )


def _test_summary(db: DbSession, scan_id: uuid.UUID) -> TestSummary:
    rows = db.execute(
        select(TestResult.outcome, func.count()).where(TestResult.scan_id == scan_id).group_by(TestResult.outcome)
    ).all()
    counts = {key: count for key, count in rows}
    return TestSummary(
        total=sum(counts.values()),
        passed=counts.get(TestOutcome.PASSED, 0),
        failed=counts.get(TestOutcome.FAILED, 0),
        skipped=counts.get(TestOutcome.SKIPPED, 0),
        error=counts.get(TestOutcome.ERROR, 0),
    )


def check_scan_allowed(target: Target, scan_type: ScanType, options: dict[str, Any]) -> None:
    """Rules for every scan, started by hand or by a schedule. Raises a 400 with the reason."""
    if scan_type not in AVAILABLE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scan type '{scan_type.value}' is not available yet. Supported now: crawl, qa, security.",
        )
    if scan_type == ScanType.QA and options.get("profile") in STATE_CHANGING_QA_PROFILES and not target.is_lab:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This QA profile registers users and logs in, so it is only allowed on lab targets",
        )
    if scan_type == ScanType.SECURITY and options.get("active"):
        if not target.is_lab:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active security testing sends attack payloads, so it is only allowed on lab targets",
            )
        if not get_settings().zap_url:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active scanning needs OWASP ZAP, which is not configured on this server",
            )


@router.post("", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED, dependencies=[CSRF_DOC])
@limiter.limit("10/minute")
def create_scan(request: Request, payload: ScanCreate, actor: TesterUser, db: DbSession) -> Scan:
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    check_scan_allowed(target, payload.type, payload.options)

    active = db.scalar(
        select(func.count()).select_from(Scan).where(Scan.started_by == actor.id, Scan.status.in_(ACTIVE))
    )
    if (active or 0) >= MAX_ACTIVE_SCANS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"You already have {MAX_ACTIVE_SCANS_PER_USER} scans queued or running",
        )

    # Checked again now (and again by the worker), because DNS or the allowlist may have changed.
    try:
        validate_target(target.base_url, get_settings(), is_lab=target.is_lab)
    except TargetValidationError as exc:
        record(
            db,
            "scan.rejected",
            user_id=actor.id,
            object_type="target",
            object_id=str(target.id),
            ip=client_ip(request),
            details={"reason": str(exc)},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None

    scan = Scan(
        target_id=target.id,
        started_by=actor.id,
        type=payload.type,
        status=ScanStatus.QUEUED,
        config=payload.options,
    )
    db.add(scan)
    db.flush()
    db.add(Job(scan_id=scan.id))
    record(
        db,
        "scan.created",
        user_id=actor.id,
        object_type="scan",
        object_id=str(scan.id),
        ip=client_ip(request),
        details={"target_id": str(target.id), "type": payload.type.value, "options": scan.config},
    )
    db.commit()
    return scan


@router.get("", response_model=list[ScanOut])
def list_scans(
    _: ViewerUser,
    db: DbSession,
    target_id: uuid.UUID | None = None,
    scan_status: ScanStatus | None = Query(None, alias="status"),
    scan_type: ScanType | None = Query(None, alias="type"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[Scan]:
    query = select(Scan).order_by(Scan.queued_at.desc())
    if target_id is not None:
        query = query.where(Scan.target_id == target_id)
    if scan_type is not None:
        query = query.where(Scan.type == scan_type)
    if scan_status is not None:
        query = query.where(Scan.status == scan_status)
    return list(db.scalars(query.limit(limit).offset(offset)))


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: uuid.UUID, _: ViewerUser, db: DbSession) -> ScanDetail:
    scan = _get_scan(db, scan_id)
    return ScanDetail.model_validate(
        {
            **ScanOut.model_validate(scan).model_dump(),
            "summary": _summary(db, scan.id),
            "tests": _test_summary(db, scan.id),
            "findings": _finding_summary(db, scan.id),
            "recon": _recon(db, scan.id) if scan.type == ScanType.CRAWL else None,
            "activity": scan.activity or [],
        }
    )


@router.post("/{scan_id}/cancel", response_model=ScanOut, dependencies=[CSRF_DOC])
def cancel_scan(scan_id: uuid.UUID, request: Request, actor: TesterUser, db: DbSession) -> Scan:
    scan = _get_scan(db, scan_id)
    if scan.status not in ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Only queued or running scans can be cancelled"
        )
    previous = scan.status
    scan.status = ScanStatus.CANCELLED
    if previous == ScanStatus.QUEUED:
        # Not started yet: finish it now so no worker ever picks it up.
        scan.finished_at = datetime.now(UTC)
        job = db.scalar(select(Job).where(Job.scan_id == scan.id))
        if job is not None and job.state == JobState.PENDING:
            job.state = JobState.DONE
    record(
        db,
        "scan.cancelled",
        user_id=actor.id,
        object_type="scan",
        object_id=str(scan.id),
        ip=client_ip(request),
        details={"previous_status": previous.value},
    )
    db.commit()
    return scan


@router.get("/{scan_id}/pages", response_model=list[PageOut])
def list_pages(
    scan_id: uuid.UUID,
    _: ViewerUser,
    db: DbSession,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> list[Page]:
    _get_scan(db, scan_id)
    query = select(Page).where(Page.scan_id == scan_id).order_by(Page.depth, Page.url)
    return list(db.scalars(query.limit(limit).offset(offset)))


@router.get("/{scan_id}/links", response_model=list[LinkOut])
def list_links(
    scan_id: uuid.UUID,
    _: ViewerUser,
    db: DbSession,
    result: LinkResult | None = None,
    internal: bool | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[Link]:
    _get_scan(db, scan_id)
    query = select(Link).where(Link.scan_id == scan_id).order_by(Link.target_url, Link.source_url)
    if result is not None:
        query = query.where(Link.result == result)
    if internal is not None:
        query = query.where(Link.internal == internal)
    return list(db.scalars(query.limit(limit).offset(offset)))


@router.get("/{scan_id}/tests", response_model=list[TestResultOut])
def list_test_results(
    scan_id: uuid.UUID,
    _: ViewerUser,
    db: DbSession,
    outcome: TestOutcome | None = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[TestResultOut]:
    _get_scan(db, scan_id)
    query = (
        select(TestResult, TestCase)
        .join(TestCase, TestCase.id == TestResult.test_case_id)
        .where(TestResult.scan_id == scan_id)
        .order_by(TestCase.module, TestCase.key)
    )
    if outcome is not None:
        query = query.where(TestResult.outcome == outcome)
    return [
        TestResultOut(
            id=result.id,
            key=case.key,
            module=case.module,
            kind=case.kind,
            description=case.description,
            outcome=result.outcome,
            duration_ms=result.duration_ms,
            failure_message=result.failure_message,
            has_screenshot=result.screenshot_path is not None,
            has_video=result.video_path is not None,
            diagnostics=result.diagnostics or {},
        )
        for result, case in db.execute(query.limit(limit).offset(offset)).all()
    ]


@router.get("/{scan_id}/tests/{result_id}/screenshot", response_class=FileResponse)
def get_test_screenshot(scan_id: uuid.UUID, result_id: uuid.UUID, _: ViewerUser, db: DbSession) -> FileResponse:
    """Screenshot taken when a test failed. The stored path is checked so it can never leave the artifacts folder."""
    not_found = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Screenshot not found")
    result = db.get(TestResult, result_id)
    if result is None or result.scan_id != scan_id or not result.screenshot_path:
        raise not_found
    root = Path(get_settings().artifacts_dir).resolve()
    path = (root / result.screenshot_path).resolve()
    if not path.is_relative_to(root / str(scan_id)) or path.suffix != ".png" or not path.is_file():
        raise not_found
    return FileResponse(path, media_type="image/png")


@router.get("/{scan_id}/tests/{result_id}/video", response_class=FileResponse)
def get_test_video(scan_id: uuid.UUID, result_id: uuid.UUID, _: ViewerUser, db: DbSession) -> FileResponse:
    """Video of the browser during a failed test. Same path checks as the screenshot."""
    not_found = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Video not found")
    result = db.get(TestResult, result_id)
    if result is None or result.scan_id != scan_id or not result.video_path:
        raise not_found
    root = Path(get_settings().artifacts_dir).resolve()
    path = (root / result.video_path).resolve()
    if not path.is_relative_to(root / str(scan_id)) or path.suffix != ".webm" or not path.is_file():
        raise not_found
    return FileResponse(path, media_type="video/webm")


OPEN_STATUSES = (FindingStatus.SUSPECTED, FindingStatus.CONFIRMED)


def _fingerprint(finding: Finding) -> tuple[str, str, str, str]:
    """The same problem in two scans: same tool, title, parameter and address (without the query)."""
    path = (finding.url or "").split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return (finding.source, finding.title.strip().lower(), (finding.parameter or "").lower(), path.lower())


def _open_findings(db: DbSession, scan_id: uuid.UUID) -> dict[tuple[str, str, str, str], Finding]:
    rows = db.scalars(
        select(Finding).where(Finding.scan_id == scan_id, Finding.status.in_(OPEN_STATUSES)).order_by(Finding.title)
    )
    found: dict[tuple[str, str, str, str], Finding] = {}
    for finding in rows:
        found.setdefault(_fingerprint(finding), finding)
    return found


def _compared(finding: Finding) -> ComparedFinding:
    return ComparedFinding(
        id=finding.id, title=finding.title, severity=finding.severity, status=finding.status, url=finding.url
    )


def _by_severity(items: list[ComparedFinding]) -> list[ComparedFinding]:
    rank = {level: index for index, level in enumerate(Severity)}
    return sorted(items, key=lambda item: (rank[item.severity], item.title))


@router.get("/{scan_id}/compare", response_model=ScanComparison)
def compare_scan(scan_id: uuid.UUID, _: ViewerUser, db: DbSession) -> ScanComparison:
    """New, fixed and still-open problems compared with the previous completed security scan."""
    scan = _get_scan(db, scan_id)
    if scan.type != ScanType.SECURITY or scan.status != ScanStatus.COMPLETED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Only completed security scans can be compared"
        )
    previous = db.scalars(
        select(Scan)
        .where(
            Scan.target_id == scan.target_id, Scan.type == ScanType.SECURITY, Scan.status == ScanStatus.COMPLETED,
            Scan.id != scan.id, Scan.queued_at < scan.queued_at,
        )
        .order_by(Scan.queued_at.desc())
        .limit(1)
    ).first()

    now = _open_findings(db, scan.id)
    before = _open_findings(db, previous.id) if previous is not None else {}
    return ScanComparison(
        scan_id=scan.id,
        previous_scan_id=previous.id if previous else None,
        previous_finished_at=previous.finished_at if previous else None,
        new=_by_severity([_compared(f) for key, f in now.items() if key not in before]) if previous else [],
        fixed=_by_severity([_compared(f) for key, f in before.items() if key not in now]),
        still_open=_by_severity([_compared(f) for key, f in now.items() if key in before]),
    )

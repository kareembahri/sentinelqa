"""Numbers for the dashboard's overview page, computed by the server.

Findings and test results are counted from the *latest completed* scan of each
target, so re-running a scan does not double the numbers on the charts.
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from app.models import (
    Finding,
    FindingStatus,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
    Target,
    TestOutcome,
    TestResult,
    ensure_utc,
)
from app.schemas import (
    ActivityEvent,
    OverviewFindings,
    OverviewOut,
    OverviewScans,
    OverviewTests,
    ScanOut,
    TargetScore,
)
from app.scoring import grade_for
from app.security.deps import DbSession, ViewerUser

router = APIRouter(prefix="/stats", tags=["stats"])


def _latest_completed(db: DbSession, scan_type: ScanType) -> list[uuid.UUID]:
    rows = db.execute(
        select(Scan.target_id, Scan.id)
        .where(Scan.type == scan_type, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.target_id, Scan.finished_at.desc(), Scan.queued_at.desc())
    ).all()
    latest: dict[uuid.UUID, uuid.UUID] = {}
    for target_id, scan_id in rows:
        latest.setdefault(target_id, scan_id)
    return list(latest.values())


@router.get("/overview", response_model=OverviewOut)
def overview(_: ViewerUser, db: DbSession) -> OverviewOut:
    by_status = {key: count for key, count in db.execute(select(Scan.status, func.count()).group_by(Scan.status)).all()}
    by_type = {key: count for key, count in db.execute(select(Scan.type, func.count()).group_by(Scan.type)).all()}

    security_scans = _latest_completed(db, ScanType.SECURITY)
    severity_counts: dict[object, int] = {}
    status_counts: dict[object, int] = {}
    if security_scans:
        severity_counts = {key: count for key, count in db.execute(
                select(Finding.severity, func.count())
                .where(Finding.scan_id.in_(security_scans), Finding.status != FindingStatus.FALSE_POSITIVE)
                .group_by(Finding.severity)
            ).all()}
        status_counts = {key: count for key, count in db.execute(
                select(Finding.status, func.count())
                .where(Finding.scan_id.in_(security_scans))
                .group_by(Finding.status)
            ).all()}

    qa_scans = _latest_completed(db, ScanType.QA)
    outcomes: dict[object, int] = {}
    if qa_scans:
        outcomes = {key: count for key, count in db.execute(
                select(TestResult.outcome, func.count())
                .where(TestResult.scan_id.in_(qa_scans))
                .group_by(TestResult.outcome)
            ).all()}
    passed = outcomes.get(TestOutcome.PASSED, 0)
    failed = outcomes.get(TestOutcome.FAILED, 0)
    errors = outcomes.get(TestOutcome.ERROR, 0)
    decided = passed + failed + errors

    recent = db.scalars(select(Scan).order_by(Scan.queued_at.desc()).limit(5)).all()
    return OverviewOut(
        targets=db.scalar(select(func.count()).select_from(Target)) or 0,
        scans=OverviewScans(
            total=sum(by_status.values()),
            by_status={state.value: by_status.get(state, 0) for state in ScanStatus},
            by_type={kind.value: by_type.get(kind, 0) for kind in ScanType},
        ),
        findings=OverviewFindings(
            scans_counted=len(security_scans),
            # false positives are not real problems, so they are left out of the totals and the chart
            total=sum(severity_counts.values()),
            open=status_counts.get(FindingStatus.SUSPECTED, 0) + status_counts.get(FindingStatus.CONFIRMED, 0),
            by_severity={level.value: severity_counts.get(level, 0) for level in Severity},
            by_status={state.value: status_counts.get(state, 0) for state in FindingStatus},
        ),
        tests=OverviewTests(
            scans_counted=len(qa_scans),
            total=sum(outcomes.values()),
            passed=passed,
            failed=failed,
            skipped=outcomes.get(TestOutcome.SKIPPED, 0),
            error=errors,
            pass_rate=round(passed / decided, 4) if decided else None,
        ),
        recent_scans=[ScanOut.model_validate(scan) for scan in recent],
    )


@router.get("/scores", response_model=list[TargetScore])
def scores(_: ViewerUser, db: DbSession) -> list[TargetScore]:
    """The A-F security grade of every website, from its latest completed security scan."""
    latest: dict[uuid.UUID, Scan] = {}
    for scan in db.scalars(
        select(Scan)
        .where(Scan.type == ScanType.SECURITY, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.target_id, Scan.finished_at.desc(), Scan.queued_at.desc())
    ):
        latest.setdefault(scan.target_id, scan)

    results: list[TargetScore] = []
    for target in db.scalars(select(Target).order_by(Target.name)):
        latest_scan = latest.get(target.id)
        if latest_scan is None:
            results.append(TargetScore(
                target_id=target.id, target_name=target.name, grade=None, score=None, scan_id=None,
                scanned_at=None, open_by_severity={level.value: 0 for level in Severity},
            ))
            continue
        rows = db.execute(select(Finding.severity, Finding.status).where(Finding.scan_id == latest_scan.id)).all()
        grade = grade_for([(severity, finding_status) for severity, finding_status in rows])
        open_counts = {level.value: 0 for level in Severity}
        for severity, finding_status in rows:
            if finding_status in (FindingStatus.CONFIRMED, FindingStatus.SUSPECTED):
                open_counts[severity.value] += 1
        results.append(TargetScore(
            target_id=target.id, target_name=target.name, grade=grade.letter, score=grade.score,
            scan_id=latest_scan.id, scanned_at=latest_scan.finished_at, open_by_severity=open_counts,
        ))
    return results


SCAN_LABELS = {ScanType.CRAWL: "Surface Reconnaissance", ScanType.QA: "Functional Assurance",
               ScanType.SECURITY: "Vulnerability Assessment", ScanType.FULL: "Full Assessment"}


@router.get("/activity", response_model=list[ActivityEvent])
def activity(_: ViewerUser, db: DbSession, limit: int = Query(15, ge=1, le=50)) -> list[ActivityEvent]:
    """What happened recently: scans starting and finishing, and findings verified by a person.

    Only titles, severities and times: no evidence and no email addresses, so every role may see it.
    """
    names = dict(db.execute(select(Target.id, Target.name)).tuples().all())
    events: list[ActivityEvent] = []

    for scan in db.scalars(select(Scan).order_by(Scan.queued_at.desc()).limit(limit)):
        label = f"{SCAN_LABELS[scan.type]} of {names.get(scan.target_id, 'a target')}"
        link = f"/scans/{scan.id}"
        when: datetime = scan.finished_at or scan.started_at or scan.queued_at
        if scan.status == ScanStatus.COMPLETED:
            events.append(ActivityEvent(kind="scan_completed", at=when, text=f"{label} finished", link=link))
        elif scan.status == ScanStatus.FAILED:
            events.append(ActivityEvent(kind="scan_failed", at=when, text=f"{label} failed", link=link))
        elif scan.status == ScanStatus.CANCELLED:
            events.append(ActivityEvent(kind="scan_cancelled", at=when, text=f"{label} was cancelled", link=link))
        elif scan.status == ScanStatus.RUNNING:
            events.append(ActivityEvent(
                kind="scan_running", at=when, text=f"{label} is running ({scan.progress_pct}%)", link=link,
            ))
        else:
            events.append(ActivityEvent(kind="scan_queued", at=when, text=f"{label} is waiting to start", link=link))

    verified = db.scalars(
        select(Finding)
        .where(Finding.verified_at.is_not(None))
        .order_by(Finding.verified_at.desc())
        .limit(limit)
    )
    for finding in verified:
        if finding.verified_at is None:  # for the type checker; filtered in the query
            continue
        if finding.status == FindingStatus.CONFIRMED:
            events.append(ActivityEvent(
                kind="finding_confirmed", at=finding.verified_at, text=f"{finding.title} confirmed",
                link=f"/findings/{finding.id}", severity=finding.severity,
            ))
        elif finding.status == FindingStatus.FALSE_POSITIVE:
            events.append(ActivityEvent(
                kind="finding_false_positive", at=finding.verified_at,
                text=f"{finding.title} marked as a false positive", link=f"/findings/{finding.id}",
                severity=finding.severity,
            ))

    events.sort(key=lambda event: ensure_utc(event.at), reverse=True)
    return events[:limit]

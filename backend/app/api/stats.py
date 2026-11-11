"""Numbers for the dashboard's overview page, computed by the server.

Findings and test results are counted from the *latest completed* scan of each
target, so re-running a scan does not double the numbers on the charts.
"""

import uuid

from fastapi import APIRouter
from sqlalchemy import func, select

from app.models import Finding, FindingStatus, Scan, ScanStatus, ScanType, Severity, Target, TestOutcome, TestResult
from app.schemas import OverviewFindings, OverviewOut, OverviewScans, OverviewTests, ScanOut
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

"""Security findings: browse, filter, and record a person's verification verdict.

Status meanings:
- suspected      a tool reported it; not yet proven
- confirmed      reproduced (automatically, on an independent second run) or verified by a person
- informational  useful observation, not a vulnerability
- false_positive a person checked it and it is not a real issue
Every status change by a person is written to the audit log with their note.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import case, or_, select

from app.audit import client_ip, record
from app.models import Finding, FindingStatus, Role, Severity, User
from app.schemas import FindingOut, FindingUpdate
from app.security.deps import CSRF_DOC, DbSession, TesterUser, ViewerUser

router = APIRouter(prefix="/findings", tags=["findings"])

SEVERITY_RANK = case(
    {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4},
    value=Finding.severity,
    else_=5,
)


def _for_reader(finding: Finding, reader: User) -> FindingOut:
    """Viewers see what was found and how bad it is, but not the evidence or the steps to
    reproduce it: those are attack instructions, meant for testers and admins."""
    out = FindingOut.model_validate(finding)
    if reader.role == Role.VIEWER:
        out = out.model_copy(
            update={"evidence": {}, "reproduction_steps": None, "verification_guidance": None, "details_hidden": True}
        )
    return out


def _get_finding(db: DbSession, finding_id: uuid.UUID) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


@router.get("", response_model=list[FindingOut])
def list_findings(
    reader: ViewerUser,
    db: DbSession,
    scan_id: uuid.UUID | None = None,
    severity: Severity | None = None,
    finding_status: FindingStatus | None = Query(None, alias="status"),
    category: str | None = Query(None, max_length=100),
    source: str | None = Query(None, max_length=50),
    q: str | None = Query(None, max_length=100, description="Text search in title, URL and CWE"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> list[FindingOut]:
    query = select(Finding).order_by(SEVERITY_RANK, Finding.title, Finding.url)
    if scan_id is not None:
        query = query.where(Finding.scan_id == scan_id)
    if severity is not None:
        query = query.where(Finding.severity == severity)
    if finding_status is not None:
        query = query.where(Finding.status == finding_status)
    if category:
        query = query.where(Finding.category == category)
    if source:
        query = query.where(Finding.source == source)
    if q:
        pattern = f"%{q}%"  # bound as a parameter: no SQL injection through the search box
        query = query.where(or_(Finding.title.ilike(pattern), Finding.url.ilike(pattern), Finding.cwe.ilike(pattern)))
    return [_for_reader(finding, reader) for finding in db.scalars(query.limit(limit).offset(offset))]


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, reader: ViewerUser, db: DbSession) -> FindingOut:
    return _for_reader(_get_finding(db, finding_id), reader)


@router.patch("/{finding_id}", response_model=FindingOut, dependencies=[CSRF_DOC])
def verify_finding(
    finding_id: uuid.UUID, payload: FindingUpdate, request: Request, actor: TesterUser, db: DbSession
) -> Finding:
    finding = _get_finding(db, finding_id)
    previous = finding.status
    finding.status = payload.status
    if payload.status in (FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE):
        finding.verified_by = actor.id
        finding.verified_at = datetime.now(UTC)
    else:
        finding.verified_by = None
        finding.verified_at = None
    record(
        db,
        "finding.status_changed",
        user_id=actor.id,
        object_type="finding",
        object_id=str(finding.id),
        ip=client_ip(request),
        details={"from": previous.value, "to": payload.status.value, "note": payload.note},
    )
    db.commit()
    return finding

"""Download reports. Testers and admins only, because reports contain the evidence and
reproduction steps; viewers see the results in the dashboard. Every download is audited.

- /reports/scans/{id}      one scan
- /reports/targets/{id}    the latest completed crawl, QA run and security scan of a target
- /reports/schema          the JSON Schema of JSON reports
"""

import uuid
from enum import StrEnum
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import select

from app.audit import client_ip, record
from app.models import Scan, ScanStatus, ScanType, Target, User
from app.reports import pdf as pdf_renderer
from app.reports.build import build_report, report_filename
from app.reports.html import render_html
from app.reports.schema import report_schema
from app.security.deps import DbSession, TesterUser, ViewerUser
from app.security.rate_limit import limiter

router = APIRouter(prefix="/reports", tags=["reports"])


class Format(StrEnum):
    HTML = "html"
    PDF = "pdf"
    JSON = "json"


MEDIA_TYPES = {
    Format.HTML: "text/html; charset=utf-8",
    Format.PDF: "application/pdf",
    Format.JSON: "application/json",
}


def _respond(
    request: Request, db: DbSession, user: User, target: Target, scans: list[Scan], fmt: Format, scope: dict[str, Any]
) -> Response:
    report = build_report(db, target, scans, user)
    if fmt == Format.JSON:
        body: bytes = report.model_dump_json(indent=2).encode()
    elif fmt == Format.HTML:
        body = render_html(report).encode()
    else:
        try:
            body = pdf_renderer.html_to_pdf(render_html(report))
        except Exception as exc:  # the browser could not start or print
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="The PDF could not be created. Try the HTML report, or check 'docker compose logs api'.",
            ) from exc
    filename = report_filename(target, scans, fmt.value)
    record(
        db, "report.downloaded", user_id=user.id, object_type="target", object_id=str(target.id), ip=client_ip(request),
        details={"format": fmt.value, "scan_ids": [str(scan.id) for scan in scans], **scope},
    )
    db.commit()
    return Response(
        content=body,
        media_type=MEDIA_TYPES[fmt],
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-Content-Type-Options": "nosniff"},
    )


@router.get("/schema")
def get_schema(_: ViewerUser) -> dict[str, Any]:
    return report_schema()


@router.get("/scans/{scan_id}")
@limiter.limit("20/minute")
def scan_report(
    request: Request, scan_id: uuid.UUID, user: TesterUser, db: DbSession, format: Format = Query(Format.HTML)  # noqa: A002
) -> Response:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reports are available once a scan has completed")
    target = db.get(Target, scan.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return _respond(request, db, user, target, [scan], format, {"scope": "scan"})


@router.get("/targets/{target_id}")
@limiter.limit("20/minute")
def target_report(
    request: Request, target_id: uuid.UUID, user: TesterUser, db: DbSession, format: Format = Query(Format.HTML)  # noqa: A002
) -> Response:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    scans: list[Scan] = []
    for kind in (ScanType.CRAWL, ScanType.QA, ScanType.SECURITY):
        latest = db.scalars(
            select(Scan)
            .where(Scan.target_id == target.id, Scan.type == kind, Scan.status == ScanStatus.COMPLETED)
            .order_by(Scan.finished_at.desc(), Scan.queued_at.desc())
            .limit(1)
        ).first()
        if latest is not None:
            scans.append(latest)
    if not scans:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="This target has no completed scans yet")
    return _respond(request, db, user, target, scans, format, {"scope": "target"})



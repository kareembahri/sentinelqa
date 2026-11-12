"""Write the sample reports for the README from real, stored scans.

Builds the same "whole target" report as the dashboard's download button (latest
completed crawl, QA run and security scan of one target), in HTML, PDF and JSON.
Nothing is invented: it only reads what is already in the database.

    docker compose exec api python -m scripts.export_samples --target "Juice Shop"

The files are written to backend/sample-reports/ (inside the project folder), to be
reviewed and then moved to samples/reports/.
"""

import argparse
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record
from app.db import get_engine
from app.models import Role, Scan, ScanStatus, ScanType, Target, User
from app.reports.build import build_report
from app.reports.html import render_html
from app.reports.pdf import html_to_pdf

OUT_DIR = Path(__file__).resolve().parent.parent / "sample-reports"


def latest_scans(db: Session, target: Target) -> list[Scan]:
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
    return scans


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scripts.export_samples")
    parser.add_argument("--target", default="Juice Shop", help="name of the target (default: Juice Shop)")
    args = parser.parse_args(argv)

    with Session(get_engine()) as db:
        targets = db.scalars(select(Target).where(Target.name == args.target).order_by(Target.created_at)).all()
        if not targets:
            print(f"No target named {args.target!r}.", file=sys.stderr)
            return 1
        # Several targets can share a name: use the one with the most completed scan types.
        target, scans = max(((t, latest_scans(db, t)) for t in targets), key=lambda pair: len(pair[1]))
        if not scans:
            print(f"No target named {args.target!r} has a completed scan yet.", file=sys.stderr)
            return 1
        # The report shows the author's display name (never the email), so use an admin who has one.
        author = db.scalars(
            select(User).where(User.role == Role.ADMIN, User.display_name.is_not(None)).order_by(User.created_at)
        ).first()
        if author is None:
            print("Set your name first (dashboard: Settings, Your name).", file=sys.stderr)
            return 1

        report = build_report(db, target, scans, author)
        html = render_html(report)
        OUT_DIR.mkdir(exist_ok=True)
        (OUT_DIR / "sample-report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
        (OUT_DIR / "sample-report.html").write_text(html, encoding="utf-8")
        (OUT_DIR / "sample-report.pdf").write_bytes(html_to_pdf(html))

        record(
            db, "report.exported", user_id=author.id, object_type="target", object_id=str(target.id),
            details={"via": "cli", "scan_ids": [str(scan.id) for scan in scans]},
        )
        summary = [f"  {scan.type.value:<9} {scan.id}  finished {scan.finished_at:%d %b %Y %H:%M}" for scan in scans]
        db.commit()

    print("\n".join(summary))
    print(f"Sample reports written to backend/{OUT_DIR.name}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())

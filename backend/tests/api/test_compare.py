"""API tests for comparing a security scan with the previous one."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import Confidence, Finding, FindingStatus, Role, Scan, ScanStatus, ScanType, Severity, Target, User

START = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)


def security_scan(db: Session, target: Target, user: User, days: int, status: ScanStatus = ScanStatus.COMPLETED) -> Scan:
    when = START + timedelta(days=days)
    scan = Scan(target_id=target.id, started_by=user.id, type=ScanType.SECURITY, status=status, config={},
                queued_at=when, finished_at=when + timedelta(minutes=5))
    db.add(scan)
    db.flush()
    return scan


def finding(db: Session, scan: Scan, title: str, url: str, status: FindingStatus = FindingStatus.SUSPECTED,
            severity: Severity = Severity.MEDIUM, parameter: str | None = None) -> None:
    db.add(Finding(scan_id=scan.id, source="zap", title=title, category="dast", severity=severity,
                   confidence=Confidence.MEDIUM, status=status, url=url, parameter=parameter, evidence={}))


def test_new_fixed_and_still_open(client: TestClient, db_session: Session, login_as: Callable[[Role], User]) -> None:
    user = login_as(Role.VIEWER)
    target = Target(name="Juice", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=user.id)
    db_session.add(target)
    db_session.flush()

    before = security_scan(db_session, target, user, days=0)
    finding(db_session, before, "SQL Injection", "http://juice-shop:3000/rest/search?q=1", FindingStatus.CONFIRMED, Severity.HIGH, "q")
    finding(db_session, before, "Missing CSP", "http://juice-shop:3000/")
    finding(db_session, before, "Old false alarm", "http://juice-shop:3000/x", FindingStatus.FALSE_POSITIVE)

    after = security_scan(db_session, target, user, days=7)
    finding(db_session, after, "SQL Injection", "http://juice-shop:3000/rest/search?q=2", FindingStatus.SUSPECTED, Severity.HIGH, "q")
    finding(db_session, after, "Cookie without HttpOnly", "http://juice-shop:3000/login")
    finding(db_session, after, "Old false alarm", "http://juice-shop:3000/x", FindingStatus.FALSE_POSITIVE)
    security_scan(db_session, target, user, days=8, status=ScanStatus.FAILED)  # failed scans are never compared
    db_session.commit()

    body = client.get(f"/api/scans/{after.id}/compare").json()
    assert body["previous_scan_id"] == str(before.id)
    assert [item["title"] for item in body["new"]] == ["Cookie without HttpOnly"]
    assert [item["title"] for item in body["fixed"]] == ["Missing CSP"]
    assert [item["title"] for item in body["still_open"]] == ["SQL Injection"]  # same problem, different query value
    assert "evidence" not in str(body)


def test_first_scan_has_nothing_to_compare_and_other_types_are_refused(
    client: TestClient, db_session: Session, login_as: Callable[[Role], User]
) -> None:
    user = login_as(Role.VIEWER)
    target = Target(name="Juice", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=user.id)
    db_session.add(target)
    db_session.flush()
    first = security_scan(db_session, target, user, days=0)
    finding(db_session, first, "Missing CSP", "http://juice-shop:3000/")
    crawl = Scan(target_id=target.id, started_by=user.id, type=ScanType.CRAWL, status=ScanStatus.COMPLETED, config={})
    db_session.add(crawl)
    db_session.commit()

    body = client.get(f"/api/scans/{first.id}/compare").json()
    assert body["previous_scan_id"] is None and body["new"] == [] and body["fixed"] == []
    assert len(body["still_open"]) == 0
    assert client.get(f"/api/scans/{crawl.id}/compare").status_code == 400

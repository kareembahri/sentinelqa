"""API tests for the dashboard overview numbers."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import (
    Confidence,
    Finding,
    FindingStatus,
    Role,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
    Target,
    TestCase,
    TestKind,
    TestOrigin,
    TestOutcome,
    TestResult,
    User,
)

NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)


def make_target(db: Session, owner: User, name: str = "Juice") -> Target:
    target = Target(name=name, base_url=f"http://{name.lower()}:3000/", host=name.lower(), is_lab=True, created_by=owner.id)
    db.add(target)
    db.flush()
    return target


def make_scan(
    db: Session, target: Target, owner: User, scan_type: ScanType, status: ScanStatus, minutes_ago: int
) -> Scan:
    when = NOW - timedelta(minutes=minutes_ago)
    scan = Scan(
        target_id=target.id, started_by=owner.id, type=scan_type, status=status, config={},
        queued_at=when, finished_at=when if status == ScanStatus.COMPLETED else None,
    )
    db.add(scan)
    db.flush()
    return scan


def add_finding(db: Session, scan: Scan, severity: Severity, status: FindingStatus) -> None:
    db.add(Finding(
        scan_id=scan.id, source="sentinelqa", title=f"{severity.value} issue", category="headers",
        severity=severity, confidence=Confidence.HIGH, status=status, evidence={},
    ))


def add_result(db: Session, scan: Scan, key: str, outcome: TestOutcome) -> None:
    case = TestCase(key=key, module="m", kind=TestKind.POSITIVE, description="d", origin=TestOrigin.BUILTIN)
    db.add(case)
    db.flush()
    db.add(TestResult(scan_id=scan.id, test_case_id=case.id, outcome=outcome))


def test_requires_login(client: TestClient) -> None:
    assert client.get("/api/stats/overview").status_code == 401


def test_empty_database(client: TestClient, login_as: Callable[[Role], User]) -> None:
    login_as(Role.VIEWER)
    data = client.get("/api/stats/overview").json()
    assert data["targets"] == 0
    assert data["scans"]["total"] == 0
    assert data["findings"] == {
        "scans_counted": 0, "total": 0, "open": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "by_status": {"suspected": 0, "confirmed": 0, "informational": 0, "false_positive": 0},
    }
    assert data["tests"]["pass_rate"] is None  # nothing ran: no fake 0% or 100%
    assert data["recent_scans"] == []


def test_counts_only_the_latest_completed_scan_per_target(
    client: TestClient, db_session: Session, login_as: Callable[[Role], User]
) -> None:
    user = login_as(Role.VIEWER)
    juice = make_target(db_session, user)
    other = make_target(db_session, user, "Other")

    old = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.COMPLETED, 60)
    add_finding(db_session, old, Severity.HIGH, FindingStatus.SUSPECTED)  # replaced by the newer scan
    latest = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.COMPLETED, 10)
    add_finding(db_session, latest, Severity.HIGH, FindingStatus.CONFIRMED)
    add_finding(db_session, latest, Severity.MEDIUM, FindingStatus.SUSPECTED)
    add_finding(db_session, latest, Severity.LOW, FindingStatus.FALSE_POSITIVE)
    add_finding(db_session, latest, Severity.INFO, FindingStatus.INFORMATIONAL)
    failed_scan = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.FAILED, 1)
    add_finding(db_session, failed_scan, Severity.CRITICAL, FindingStatus.SUSPECTED)  # failed scans are ignored
    other_scan = make_scan(db_session, other, user, ScanType.SECURITY, ScanStatus.COMPLETED, 30)
    add_finding(db_session, other_scan, Severity.MEDIUM, FindingStatus.CONFIRMED)

    qa = make_scan(db_session, juice, user, ScanType.QA, ScanStatus.COMPLETED, 5)
    for index, outcome in enumerate([TestOutcome.PASSED] * 3 + [TestOutcome.FAILED, TestOutcome.SKIPPED]):
        add_result(db_session, qa, f"t{index}", outcome)
    make_scan(db_session, juice, user, ScanType.CRAWL, ScanStatus.RUNNING, 0)
    db_session.commit()

    data = client.get("/api/stats/overview").json()
    assert data["targets"] == 2
    assert data["scans"]["total"] == 6
    assert data["scans"]["by_status"]["completed"] == 4
    assert data["scans"]["by_type"] == {"crawl": 1, "qa": 1, "security": 4, "full": 0}

    findings = data["findings"]
    assert findings["scans_counted"] == 2
    assert findings["by_severity"] == {"critical": 0, "high": 1, "medium": 2, "low": 0, "info": 1}
    assert findings["total"] == 4  # the false positive is not counted as a problem
    assert findings["open"] == 3
    assert findings["by_status"]["false_positive"] == 1

    tests = data["tests"]
    assert (tests["total"], tests["passed"], tests["failed"], tests["skipped"]) == (5, 3, 1, 1)
    assert tests["pass_rate"] == 0.75  # skipped tests do not count either way

    assert len(data["recent_scans"]) == 5
    assert data["recent_scans"][0]["type"] == "crawl"  # newest first


def test_security_grade_per_target(client: TestClient, db_session: Session, login_as: Callable[[Role], User]) -> None:
    user = login_as(Role.VIEWER)
    juice = make_target(db_session, user)
    make_target(db_session, user, "Fresh")  # never scanned
    old = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.COMPLETED, 60)
    add_finding(db_session, old, Severity.CRITICAL, FindingStatus.CONFIRMED)  # replaced by the newer scan
    latest = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.COMPLETED, 10)
    add_finding(db_session, latest, Severity.HIGH, FindingStatus.CONFIRMED)  # -20
    add_finding(db_session, latest, Severity.MEDIUM, FindingStatus.SUSPECTED)  # -3
    add_finding(db_session, latest, Severity.LOW, FindingStatus.FALSE_POSITIVE)  # 0
    db_session.commit()

    data = {item["target_name"]: item for item in client.get("/api/stats/scores").json()}
    assert data["Juice"]["score"] == 77 and data["Juice"]["grade"] == "C"
    assert data["Juice"]["scan_id"] == str(latest.id)
    assert data["Juice"]["open_by_severity"] == {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0}
    assert data["Fresh"]["grade"] is None and data["Fresh"]["score"] is None  # no fake grade without a scan


def test_live_activity_shows_scans_and_verdicts_without_evidence(
    client: TestClient, db_session: Session, login_as: Callable[[Role], User]
) -> None:
    user = login_as(Role.VIEWER)
    juice = make_target(db_session, user)
    done = make_scan(db_session, juice, user, ScanType.SECURITY, ScanStatus.COMPLETED, 30)
    make_scan(db_session, juice, user, ScanType.QA, ScanStatus.RUNNING, 1)
    db_session.add(Finding(
        scan_id=done.id, source="zap", title="SQL Injection", category="dast", severity=Severity.HIGH,
        confidence=Confidence.MEDIUM, status=FindingStatus.CONFIRMED, evidence={"secret": "proof"},
        verified_at=NOW,
    ))
    db_session.commit()

    events = client.get("/api/stats/activity").json()
    kinds = [event["kind"] for event in events]
    assert set(kinds) == {"scan_running", "scan_completed", "finding_confirmed"}
    confirmed = next(event for event in events if event["kind"] == "finding_confirmed")
    assert confirmed["text"] == "SQL Injection confirmed" and confirmed["severity"] == "high"
    assert confirmed["link"].startswith("/findings/")
    assert "proof" not in str(events) and "@" not in str(events)  # no evidence, no email addresses
    assert [event["at"] for event in events] == sorted((event["at"] for event in events), reverse=True)

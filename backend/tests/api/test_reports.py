"""Reports: content, the three formats, safety (escaping, redaction) and access rules."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.api.reports as reports_api
from app.models import (
    AIInsight,
    AuditLog,
    Confidence,
    Finding,
    FindingStatus,
    InsightKind,
    Link,
    LinkResult,
    Page,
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
from app.reports.model import Report
from app.reports.schema import schema_text

NOW = datetime(2026, 11, 11, 20, 0, tzinfo=UTC)
XSS = "<script>alert(1)</script>"


def _scan(db: Session, target: Target, owner: User, kind: ScanType, status: ScanStatus, minutes_ago: int, **extra: object) -> Scan:
    when = NOW - timedelta(minutes=minutes_ago)
    scan = Scan(target_id=target.id, started_by=owner.id, type=kind, status=status, config=extra.pop("config", {}),
                notes=["note"], queued_at=when, started_at=when,
                finished_at=when + timedelta(minutes=1) if status == ScanStatus.COMPLETED else None)
    db.add(scan)
    db.flush()
    return scan


def _finding(db: Session, scan: Scan, title: str, severity: Severity, status: FindingStatus, **extra: object) -> None:
    db.add(Finding(scan_id=scan.id, source=str(extra.pop("source", "zap")), title=title, category="dast", severity=severity,
                   confidence=Confidence.MEDIUM, status=status, url="http://juice-shop:3000/x", evidence=extra.pop("evidence", {}),
                   reproduction_steps="1. Send GET", remediation="Fix it.", verification_guidance="Repeat it.", **extra))


@pytest.fixture
def site(db_session: Session, create_user: Callable[..., User]) -> dict[str, object]:
    owner = create_user(role=Role.ADMIN, email="report-owner@sentinelqa.io")
    target = Target(name="Juice Shop", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=owner.id)
    db_session.add(target)
    db_session.flush()

    old_security = _scan(db_session, target, owner, ScanType.SECURITY, ScanStatus.COMPLETED, 120)
    _finding(db_session, old_security, "Old finding from an earlier scan", Severity.HIGH, FindingStatus.SUSPECTED)
    security = _scan(db_session, target, owner, ScanType.SECURITY, ScanStatus.COMPLETED, 30,
                     config={"active": True, "zap_api_key": "SHOULD-NOT-APPEAR"})
    _finding(db_session, security, "SQL Injection", Severity.HIGH, FindingStatus.CONFIRMED,
             verified_at=NOW, evidence={"request": "GET /search?q=' HTTP/1.1\r\nCookie: token=SECRET-COOKIE\r\n", "attack": "'("})
    _finding(db_session, security, f"Reflected {XSS}", Severity.MEDIUM, FindingStatus.SUSPECTED, evidence={"evidence": XSS})
    _finding(db_session, security, "Server header", Severity.INFO, FindingStatus.INFORMATIONAL, source="sentinelqa")
    _finding(db_session, security, "Dismissed thing", Severity.LOW, FindingStatus.FALSE_POSITIVE)
    _scan(db_session, target, owner, ScanType.SECURITY, ScanStatus.RUNNING, 1)  # unfinished: never in a report

    qa = _scan(db_session, target, owner, ScanType.QA, ScanStatus.COMPLETED, 20)
    for index, outcome in enumerate([TestOutcome.PASSED, TestOutcome.PASSED, TestOutcome.FAILED, TestOutcome.SKIPPED]):
        case = TestCase(key=f"report_t{index}", module="juice_shop", kind=TestKind.POSITIVE,
                        description=f"Test number {index}", origin=TestOrigin.BUILTIN)
        db_session.add(case)
        db_session.flush()
        db_session.add(TestResult(scan_id=qa.id, test_case_id=case.id, outcome=outcome,
                                  failure_message="Start page threw an error" if outcome == TestOutcome.FAILED else None))

    crawl = _scan(db_session, target, owner, ScanType.CRAWL, ScanStatus.COMPLETED, 10)
    db_session.add_all([
        Page(scan_id=crawl.id, url="http://juice-shop:3000/", status_code=200, response_ms=100, depth=0, meta={}, a11y_issues=[{"t": 1}]),
        Page(scan_id=crawl.id, url="http://juice-shop:3000/missing", status_code=404, response_ms=300, depth=1, meta={}, a11y_issues=[]),
        Link(scan_id=crawl.id, source_url="http://juice-shop:3000/", target_url="http://juice-shop:3000/missing", internal=True,
             status_code=404, redirect_chain=[], result=LinkResult.BROKEN, detail="HTTP 404"),
        Link(scan_id=crawl.id, source_url="http://juice-shop:3000/", target_url="http://juice-shop:3000/ok", internal=True,
             status_code=200, redirect_chain=[], result=LinkResult.OK),
    ])
    db_session.add(AIInsight(scan_id=security.id, finding_id=None, kind=InsightKind.SUMMARY, content="AI says: fix SQLi.", model="fake-model"))
    db_session.commit()
    return {"target": target, "security": security, "qa": qa, "crawl": crawl}


def get(client: TestClient, path: str, fmt: str = "json"):  # type: ignore[no-untyped-def]
    return client.get(f"/api/reports/{path}", params={"format": fmt})


def test_reports_require_login(client: TestClient, site: dict[str, object]) -> None:
    security = site["security"]
    assert get(client, f"scans/{security.id}").status_code == 401  # type: ignore[attr-defined]


def test_viewers_cannot_download_reports(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object]
) -> None:
    login_as(Role.VIEWER)  # reports contain evidence and reproduction steps
    security = site["security"]
    assert get(client, f"scans/{security.id}").status_code == 403  # type: ignore[attr-defined]


def test_json_report_of_one_security_scan(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object], db_session: Session
) -> None:
    viewer = login_as(Role.TESTER)
    security = site["security"]
    response = get(client, f"scans/{security.id}")  # type: ignore[attr-defined]
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert response.headers["content-disposition"].startswith('attachment; filename="sentinelqa-juice-shop-security-')
    data = Report.model_validate(response.json())  # matches the published model

    assert [f.title for f in data.findings.confirmed] == ["SQL Injection"]
    assert [f.title for f in data.findings.suspected] == [f"Reflected {XSS}"]
    assert [f.title for f in data.findings.informational] == ["Server header"]
    assert [f.title for f in data.findings.false_positive] == ["Dismissed thing"]
    assert "Old finding from an earlier scan" not in response.text
    assert data.summary.findings_by_severity == {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1}
    assert data.summary.findings_by_status["false_positive"] == 1
    assert data.tests is None and data.crawl is None
    assert data.ai_summaries[0].content == "AI says: fix SQLi." and data.ai_summaries[0].ai_generated is True
    assert data.generated_by == "a SentinelQA user"  # no name set: a neutral label, never the email
    assert viewer.email not in response.text
    assert "SECRET-COOKIE" not in response.text  # cookies are removed from the evidence
    assert "Cookie: [removed]" in data.findings.confirmed[0].evidence["request"]
    assert "SHOULD-NOT-APPEAR" not in response.text  # secrets in settings are removed too

    audit = db_session.scalars(select(AuditLog).where(AuditLog.action == "report.downloaded")).one()
    assert audit.user_id == viewer.id
    assert audit.details["format"] == "json"


def test_html_report_escapes_everything_from_scanned_sites(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    response = get(client, f"scans/{site['security'].id}", "html")  # type: ignore[attr-defined]
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    html = response.text
    assert XSS not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html.lower()
    assert "default-src 'none'" in html
    for heading in ("Confirmed findings (1)", "Suspected findings (1)", "Informational notes (1)", "Checked and dismissed"):
        assert heading in html
    assert "AI-generated · not checked by a person" in html


def test_target_report_uses_the_latest_completed_scan_of_each_type(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    response = get(client, f"targets/{site['target'].id}")  # type: ignore[attr-defined]
    assert response.status_code == 200, response.text
    data = Report.model_validate(response.json())
    assert sorted(scan.type for scan in data.scans) == ["crawl", "qa", "security"]
    assert all(scan.status == "completed" for scan in data.scans)
    assert "Old finding from an earlier scan" not in response.text

    assert data.tests is not None
    assert (data.tests.total, data.tests.passed, data.tests.failed, data.tests.skipped) == (4, 2, 1, 1)
    assert data.tests.pass_rate == pytest.approx(0.6667, abs=1e-4)
    assert data.crawl is not None
    assert (data.crawl.pages, data.crawl.error_pages, data.crawl.accessibility_issues, data.crawl.avg_response_ms) == (2, 1, 1, 200)
    assert [link.target_url for link in data.crawl.problem_links] == ["http://juice-shop:3000/missing"]
    assert any("1 confirmed critical/high" in line for line in data.summary.highlights)
    assert any("2 of 3 browser tests passed" in line for line in data.summary.highlights)
    assert response.headers["content-disposition"].startswith('attachment; filename="sentinelqa-juice-shop-all-')


def test_unfinished_and_unknown_scans(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object], db_session: Session,
    create_user: Callable[..., User],
) -> None:
    login_as(Role.TESTER)
    running = db_session.scalars(select(Scan).where(Scan.status == ScanStatus.RUNNING)).one()
    assert get(client, f"scans/{running.id}").status_code == 400
    assert get(client, "scans/00000000-0000-0000-0000-000000000000").status_code == 404
    assert get(client, f"scans/{site['security'].id}", "docx").status_code == 422  # type: ignore[attr-defined]

    owner = create_user(role=Role.ADMIN, email="empty@sentinelqa.io")
    empty = Target(name="Empty", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=owner.id)
    db_session.add(empty)
    db_session.commit()
    response = get(client, f"targets/{empty.id}")
    assert response.status_code == 404
    assert "no completed scans" in response.json()["detail"]


def test_pdf_is_printed_from_the_html(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    printed: list[str] = []

    def fake_pdf(html: str) -> bytes:
        printed.append(html)
        return b"%PDF-1.7 fake"

    monkeypatch.setattr(reports_api.pdf_renderer, "html_to_pdf", fake_pdf)
    login_as(Role.TESTER)
    response = get(client, f"scans/{site['qa'].id}", "pdf")  # type: ignore[attr-defined]
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content == b"%PDF-1.7 fake"
    assert "Functional Assurance" in printed[0] and "Start page threw an error" in printed[0]


def test_pdf_failure_is_explained(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(html: str) -> bytes:
        raise RuntimeError("browser crashed")

    monkeypatch.setattr(reports_api.pdf_renderer, "html_to_pdf", broken)
    login_as(Role.TESTER)
    response = get(client, f"scans/{site['qa'].id}", "pdf")  # type: ignore[attr-defined]
    assert response.status_code == 500
    assert "Try the HTML report" in response.json()["detail"]


def test_real_pdf_with_the_installed_browser() -> None:
    """Uses the real Chromium from the Docker image, offline, with JavaScript off."""
    from app.reports.pdf import html_to_pdf

    pdf = html_to_pdf("<html><body><h1>SentinelQA</h1><img src='http://example.com/x.png'></body></html>")
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 500


def test_published_schema_matches_the_report_model(client: TestClient, login_as: Callable[[Role], User]) -> None:
    login_as(Role.TESTER)
    served = client.get("/api/reports/schema").json()
    assert served["properties"]["schema_version"]["const"] == "1.0"
    published = Path(__file__).resolve().parents[2] / "report.schema.json"
    assert published.exists(), "Run: docker compose run --rm api python -m app.reports.schema report.schema.json"
    assert published.read_text(encoding="utf-8") == schema_text(), (
        "The report model changed. Regenerate: docker compose run --rm api python -m app.reports.schema report.schema.json"
    )
    assert json.loads(published.read_text(encoding="utf-8"))["title"] == "Report"


def test_report_shows_the_display_name_never_the_email(
    client: TestClient, login_as: Callable[[Role], User], csrf: Callable[[TestClient], dict[str, str]], site: dict[str, object]
) -> None:
    user = login_as(Role.TESTER)
    assert client.patch("/api/auth/me", json={"display_name": "  Kareem Bahri  "}, headers=csrf(client)).status_code == 200
    html = get(client, f"scans/{site['security'].id}", "html").text  # type: ignore[attr-defined]
    assert "by Kareem Bahri" in html
    assert user.email not in html


def test_reports_only_show_what_was_scanned(
    client: TestClient, login_as: Callable[[Role], User], site: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    qa_html = get(client, f"scans/{site['qa'].id}", "html").text  # type: ignore[attr-defined]
    assert "Tests passed" in qa_html
    assert "Vulnerability Assessment" not in qa_html and ">Confirmed<" not in qa_html and "Pages crawled" not in qa_html
    assert "open security finding" not in qa_html

    security_html = get(client, f"scans/{site['security'].id}", "html").text  # type: ignore[attr-defined]
    assert "Vulnerability Assessment" in security_html
    assert "Tests passed" not in security_html and "Pages crawled" not in security_html

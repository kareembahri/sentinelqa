"""Integration tests: security scans run through the worker and findings are stored with honest statuses."""

from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Finding, FindingStatus, Job, JobState, Role, Scan, ScanStatus, ScanType, Severity, Target, User
from app.schemas import SecurityOptions
from tests.fake_zap import SQLI_ALERT, FakeZap, header_alert
from tests.fakes import BASE, FakeFetcher, FakePage
from worker.jobs import run_scan_job

SITE = {
    f"{BASE}/": FakePage(
        body='<html><head><title>Shop</title><script src="//cdn.example/jquery.js"></script></head></html>',
        headers={"x-powered-by": "Express", "access-control-allow-origin": "*"},
    ),
    f"{BASE}/robots.txt": FakePage(body="Disallow: /ftp\n", content_type="text/plain"),
    f"{BASE}/ftp": FakePage(body='<title>listing directory /ftp</title><a href="/ftp/a.md">a.md</a>'),
}


@pytest.fixture
def owner(create_user: Callable[..., User]) -> User:
    return create_user(role=Role.TESTER)


@pytest.fixture
def make_scan(db_session: Session, owner: User) -> Callable[..., tuple[Scan, Job]]:
    def make(is_lab: bool = True, **options: object) -> tuple[Scan, Job]:
        target = Target(name="Juice", base_url=f"{BASE}/", host="juice-shop", is_lab=is_lab, created_by=owner.id)
        db_session.add(target)
        db_session.flush()
        scan = Scan(
            target_id=target.id,
            started_by=owner.id,
            type=ScanType.SECURITY,
            config=SecurityOptions(**options).model_dump(),  # type: ignore[arg-type]
            queued_at=datetime.now(UTC),
        )
        db_session.add(scan)
        db_session.flush()
        job = Job(scan_id=scan.id)
        db_session.add(job)
        db_session.commit()
        return scan, job

    return make


def run(db: Session, job: Job, fetcher: FakeFetcher) -> None:
    run_scan_job(db, job, get_settings(), lambda timeout: fetcher)


def test_passive_scan_stores_confirmed_findings(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan()
    fetcher = FakeFetcher(SITE)
    run(db_session, job, fetcher)

    assert scan.status is ScanStatus.COMPLETED
    assert scan.progress_pct == 100
    assert job.state is JobState.DONE
    assert fetcher.closed
    findings = {f.title: f for f in db_session.scalars(select(Finding).where(Finding.scan_id == scan.id))}
    csp = findings["Missing Content-Security-Policy header"]
    assert csp.status is FindingStatus.CONFIRMED  # reproduced on the second run
    assert csp.severity is Severity.MEDIUM
    assert csp.source == "sentinelqa"
    assert csp.owasp_category == "A05:2021-Security Misconfiguration"
    assert findings["robots.txt lists paths the site wants hidden"].status is FindingStatus.INFORMATIONAL
    assert "Directory listing enabled at /ftp" in findings
    assert "Third-party script loaded without Subresource Integrity" in findings
    assert any("Passive checks only" in note for note in scan.notes or [])
    assert all(url.startswith(BASE) for url in fetcher.requests)


def test_finding_seen_only_once_stays_suspected(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = make_scan()

    class Flaky(FakeFetcher):
        homepage_loads = 0

        def fetch(self, url: str, *, read_body: bool, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
            response = super().fetch(url, read_body=read_body, headers=headers)
            if url == f"{BASE}/" and headers is None:
                Flaky.homepage_loads += 1
                if Flaky.homepage_loads > 1:  # the header disappears on the second run
                    return type(response)(**{**response.__dict__, "headers": {"content-type": "text/html"}})
            return response

    run(db_session, job, Flaky(SITE))
    powered_by = db_session.scalars(select(Finding).where(Finding.title.like("%X-Powered-By%"))).one()
    assert powered_by.status is FindingStatus.SUSPECTED
    assert "Not reproduced" in powered_by.evidence["note"]


def test_active_scan_refused_on_non_lab_target(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan(is_lab=False, active=True)
    fetcher = FakeFetcher(SITE)
    run(db_session, job, fetcher)
    assert scan.status is ScanStatus.FAILED
    assert "only allowed on lab targets" in (scan.error_message or "")
    assert fetcher.requests == []


def test_active_scan_without_zap_configured_fails_honestly(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "zap_url", "")
    scan, job = make_scan(active=True)
    run(db_session, job, FakeFetcher(SITE))
    assert scan.status is ScanStatus.FAILED
    assert "not configured" in (scan.error_message or "")


def test_unreachable_target_fails_with_a_reason(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan()
    run(db_session, job, FakeFetcher({f"{BASE}/": FakePage(error="connection")}))
    assert scan.status is ScanStatus.FAILED
    assert scan.error_message == "The target could not be reached: The target's start page could not be loaded"
    assert db_session.scalars(select(Finding)).all() == []


def test_guard_failure_sends_no_requests(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]], fake_dns: dict[str, list[str]]
) -> None:
    scan, job = make_scan()
    fake_dns["juice-shop"] = ["169.254.169.254"]
    fetcher = FakeFetcher(SITE)
    run(db_session, job, fetcher)
    assert scan.status is ScanStatus.FAILED
    assert fetcher.requests == []


def test_cancelled_scan_records_no_findings(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan()

    class Cancelling(FakeFetcher):
        def fetch(self, url: str, *, read_body: bool, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
            scan.status = ScanStatus.CANCELLED
            db_session.commit()
            return super().fetch(url, read_body=read_body, headers=headers)

    run(db_session, job, Cancelling(SITE))
    assert scan.status is ScanStatus.CANCELLED
    assert db_session.scalars(select(Finding)).all() == []


# ------------------------------------------------------------- OWASP ZAP stage


def run_active(db: Session, job: Job, zap: FakeZap, fetcher: FakeFetcher | None = None) -> None:
    clock = {"now": 0.0}

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    run_scan_job(
        db,
        job,
        get_settings(),
        lambda timeout: fetcher or FakeFetcher(SITE),
        zap_factory=lambda settings: zap,
        sleep=sleep,
        clock=lambda: clock["now"],
    )


@pytest.fixture
def zap_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "zap_url", "http://zap:8080")


@pytest.mark.usefixtures("zap_configured")
def test_active_scan_stores_passive_and_zap_findings(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = make_scan(active=True, zap_active_scan_minutes=5)
    zap = FakeZap(alerts=[SQLI_ALERT, header_alert(f"{BASE}/"), header_alert(f"{BASE}/ftp")])
    run_active(db_session, job, zap)

    assert scan.status is ScanStatus.COMPLETED, scan.error_message
    assert scan.progress_pct == 100
    assert zap.closed
    assert ("ascan", f"{BASE}/", "1", 5) in zap.calls
    findings = db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
    zap_findings = {f.title: f for f in findings if f.source == "zap"}
    assert set(zap_findings) == {"SQL Injection - SQLite", "Content Security Policy (CSP) Header Not Set"}
    sqli = zap_findings["SQL Injection - SQLite"]
    assert sqli.status is FindingStatus.SUSPECTED  # a person has to verify it
    assert sqli.severity is Severity.HIGH
    assert sqli.cwe == "CWE-89"
    assert "SQLITE_ERROR" in sqli.evidence["response_excerpt"]
    assert zap_findings["Content Security Policy (CSP) Header Not Set"].evidence["affected_url_count"] == 2
    assert any(f.source == "sentinelqa" for f in findings)  # passive checks ran too
    notes = " | ".join(scan.notes or [])
    assert "OWASP ZAP: 3 alerts grouped into 2 findings" in notes
    assert "never auto-confirmed" in notes


@pytest.mark.usefixtures("zap_configured")
def test_zap_starts_from_the_latest_crawl(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]], owner: User
) -> None:
    from app.models import Page

    scan, job = make_scan(active=True)
    crawl = Scan(
        target_id=scan.target_id, started_by=owner.id, type=ScanType.CRAWL, config={},
        status=ScanStatus.COMPLETED, queued_at=datetime.now(UTC), finished_at=datetime.now(UTC),
    )
    db_session.add(crawl)
    db_session.flush()
    db_session.add_all([
        Page(scan_id=crawl.id, url=f"{BASE}/ftp", status_code=200, depth=1),
        Page(scan_id=crawl.id, url="http://elsewhere.example/", status_code=200, depth=1),
    ])
    db_session.commit()
    zap = FakeZap()
    run_active(db_session, job, zap)
    accessed = [call[1] for call in zap.calls if call[0] == "access"]
    assert accessed == [f"{BASE}/", f"{BASE}/ftp"]


@pytest.mark.usefixtures("zap_configured")
def test_zap_failure_keeps_passive_findings_and_fails_honestly(
    db_session: Session, make_scan: Callable[..., tuple[Scan, Job]], monkeypatch: pytest.MonkeyPatch
) -> None:
    import worker.security.active as active

    monkeypatch.setattr(active, "POLL_SECONDS", 60.0)
    scan, job = make_scan(active=True)
    run_active(db_session, job, FakeZap(unavailable_for=10_000))
    assert scan.status is ScanStatus.FAILED
    assert "OWASP ZAP stage failed" in (scan.error_message or "")
    assert "passive-check findings were saved" in (scan.error_message or "")
    findings = db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
    assert findings and all(f.source == "sentinelqa" for f in findings)


@pytest.mark.usefixtures("zap_configured")
def test_cancel_during_zap_stops_it(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan(active=True)

    def cancel() -> None:
        scan.status = ScanStatus.CANCELLED
        db_session.commit()

    zap = FakeZap(scan_steps=100, on_poll=cancel)
    run_active(db_session, job, zap)
    assert scan.status is ScanStatus.CANCELLED
    assert ("stop_ascan",) in zap.calls
    assert job.state is JobState.DONE
    sources = {f.source for f in db_session.scalars(select(Finding).where(Finding.scan_id == scan.id))}
    assert sources == {"sentinelqa"}
    assert any("Cancelled during the OWASP ZAP stage" in note for note in scan.notes or [])


@pytest.mark.usefixtures("zap_configured")
def test_non_lab_target_never_reaches_zap(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan(is_lab=False, active=True)
    zap = FakeZap()
    run_active(db_session, job, zap)
    assert scan.status is ScanStatus.FAILED
    assert zap.calls == []


@pytest.mark.usefixtures("zap_configured")
def test_passive_only_scan_never_touches_zap(db_session: Session, make_scan: Callable[..., tuple[Scan, Job]]) -> None:
    scan, job = make_scan()
    zap = FakeZap()
    run_active(db_session, job, zap)
    assert scan.status is ScanStatus.COMPLETED
    assert zap.calls == []
    assert any("Passive checks only" in note for note in scan.notes or [])

"""Integration tests: security scans run through the worker and findings are stored with honest statuses."""

from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Finding, FindingStatus, Job, JobState, Role, Scan, ScanStatus, ScanType, Severity, Target, User
from app.schemas import SecurityOptions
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

"""Integration tests: QA scans run through the worker and results are stored honestly."""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    Job,
    JobState,
    Role,
    Scan,
    ScanStatus,
    ScanType,
    Target,
    TestCase,
    TestOutcome,
    TestResult,
    User,
)
from app.schemas import QaOptions
from worker.jobs import INTERNAL_ERROR, run_scan_job
from worker.qa.junit import ParsedCase
from worker.qa.runner import QaRunRequest, QaRunResult


def case(name: str, outcome: str = "passed", **extra: Any) -> ParsedCase:
    return ParsedCase(
        key=f"juice_shop.test_login.{name}",
        module="login",
        kind=extra.pop("kind", "positive"),
        description=extra.pop("description", f"Checks {name}"),
        outcome=outcome,
        duration_ms=1200,
        **extra,
    )


class FakeRunner:
    def __init__(self, result: QaRunResult | None = None, *, side_effect: Callable[[], None] | None = None) -> None:
        self.result = result or QaRunResult(cases=[case("test_ok")], exit_code=0)
        self.side_effect = side_effect
        self.requests: list[QaRunRequest] = []

    def __call__(self, request: QaRunRequest, *, on_tick: Callable[[], bool]) -> QaRunResult:
        self.requests.append(request)
        on_tick()  # heartbeat + cancel check, as the real runner does
        if self.side_effect:
            self.side_effect()
        return self.result


@pytest.fixture
def owner(create_user: Callable[..., User]) -> User:
    return create_user(role=Role.TESTER)


@pytest.fixture
def make_target(db_session: Session, owner: User) -> Callable[..., Target]:
    def make(is_lab: bool = True) -> Target:
        target = Target(
            name="Juice Shop", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=is_lab, created_by=owner.id
        )
        db_session.add(target)
        db_session.commit()
        return target

    return make


@pytest.fixture
def queue_qa(db_session: Session, owner: User) -> Callable[..., tuple[Scan, Job]]:
    def make(target: Target, profile: str = "juice_shop") -> tuple[Scan, Job]:
        scan = Scan(
            target_id=target.id,
            started_by=owner.id,
            type=ScanType.QA,
            config=QaOptions(profile=profile).model_dump(),
            queued_at=datetime.now(UTC),
        )
        db_session.add(scan)
        db_session.flush()
        job = Job(scan_id=scan.id)
        db_session.add(job)
        db_session.commit()
        return scan, job

    return make


def run(db: Session, job: Job, runner: FakeRunner) -> None:
    run_scan_job(db, job, get_settings(), lambda timeout: None, qa_runner=runner)  # type: ignore[arg-type,return-value]


def test_results_are_stored_and_failed_tests_do_not_fail_the_scan(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = queue_qa(make_target())
    runner = FakeRunner(
        QaRunResult(
            cases=[
                case("test_ok"),
                case("test_wrong_password", "failed", kind="negative", failure_message="expected error text",
                     screenshot="shot.png", diagnostics={"console_errors": ["boom"]}),
                case("test_later", "skipped"),
                case("test_broken_fixture", "error"),
            ],
            exit_code=1,
        )
    )
    run(db_session, job, runner)

    assert scan.status is ScanStatus.COMPLETED  # the scan worked; failed tests are findings
    assert scan.progress_pct == 100
    assert job.state is JobState.DONE
    assert scan.notes and scan.notes[0] == "4 tests: 1 passed, 1 failed, 1 skipped, 1 errors"

    results = {r.outcome: r for r in db_session.scalars(select(TestResult).where(TestResult.scan_id == scan.id))}
    assert set(results) == {TestOutcome.PASSED, TestOutcome.FAILED, TestOutcome.SKIPPED, TestOutcome.ERROR}
    failed = results[TestOutcome.FAILED]
    assert failed.failure_message == "expected error text"
    assert failed.screenshot_path == f"{scan.id}/shot.png"  # always inside this scan's folder
    assert failed.diagnostics == {"console_errors": ["boom"]}
    assert results[TestOutcome.PASSED].screenshot_path is None


def test_runner_gets_the_target_profile_and_a_private_artifacts_folder(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = queue_qa(make_target(), profile="generic")
    runner = FakeRunner()
    run(db_session, job, runner)
    request = runner.requests[0]
    assert request.target_url == "http://juice-shop:3000/"
    assert request.profile == "generic"
    assert request.artifacts_dir == Path(get_settings().artifacts_dir) / str(scan.id)
    assert request.action_timeout_ms == 15000


def test_state_changing_profile_is_refused_on_non_lab_targets(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = queue_qa(make_target(is_lab=False), profile="juice_shop")
    runner = FakeRunner()
    run(db_session, job, runner)
    assert scan.status is ScanStatus.FAILED
    assert "only allowed on lab targets" in (scan.error_message or "")
    assert runner.requests == []


def test_target_failing_the_guard_never_starts_a_browser(
    db_session: Session,
    make_target: Callable[..., Target],
    queue_qa: Callable[..., tuple[Scan, Job]],
    fake_dns: dict[str, list[str]],
) -> None:
    scan, job = queue_qa(make_target())
    fake_dns["juice-shop"] = ["169.254.169.254"]
    runner = FakeRunner()
    run(db_session, job, runner)
    assert scan.status is ScanStatus.FAILED
    assert runner.requests == []


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (QaRunResult(exit_code=3), "pytest exit code 3"),
        (QaRunResult(exit_code=0), "no test results"),
        (QaRunResult(timed_out=True, exit_code=-15), "time limit"),
        (QaRunResult(exit_code=1, report_error="Could not read the test report: ParseError"), "Could not read"),
    ],
)
def test_incomplete_runs_fail_the_scan_and_store_nothing(
    db_session: Session,
    make_target: Callable[..., Target],
    queue_qa: Callable[..., tuple[Scan, Job]],
    result: QaRunResult,
    message: str,
) -> None:
    scan, job = queue_qa(make_target())
    run(db_session, job, FakeRunner(result))
    assert scan.status is ScanStatus.FAILED
    assert message in (scan.error_message or "")
    assert db_session.scalars(select(TestResult)).all() == []


def test_runner_crash_is_a_failed_scan(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = queue_qa(make_target())

    def explode() -> None:
        raise RuntimeError("browser exploded")

    run(db_session, job, FakeRunner(side_effect=explode))
    assert scan.status is ScanStatus.FAILED
    assert scan.error_message == INTERNAL_ERROR


def test_cancel_during_the_run(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    scan, job = queue_qa(make_target())

    def cancel() -> None:
        scan.status = ScanStatus.CANCELLED  # what POST /cancel does from the API
        db_session.commit()

    run(db_session, job, FakeRunner(QaRunResult(stopped=True, exit_code=-15), side_effect=cancel))
    assert scan.status is ScanStatus.CANCELLED
    assert job.state is JobState.DONE
    assert db_session.scalars(select(TestResult)).all() == []


def test_test_catalogue_is_shared_between_runs(
    db_session: Session, make_target: Callable[..., Target], queue_qa: Callable[..., tuple[Scan, Job]]
) -> None:
    target = make_target()
    for description in ("Old wording", "New wording"):
        _, job = queue_qa(target)
        run(db_session, job, FakeRunner(QaRunResult(cases=[case("test_ok", description=description)], exit_code=0)))

    catalogue = db_session.scalars(select(TestCase)).all()
    assert len(catalogue) == 1
    assert catalogue[0].description == "New wording"
    assert len(db_session.scalars(select(TestResult)).all()) == 2

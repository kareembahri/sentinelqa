"""Job queue and scan execution.

The API never runs a scan itself. It inserts a `jobs` row; a worker process
claims it with SELECT ... FOR UPDATE SKIP LOCKED, so two workers can never
take the same job, then runs it and writes results as it goes.

Outcome rules:
- A scan is "completed" only if the crawl actually ran to an end (finished
  or hit a configured limit). Any error makes it "failed" with a reason.
- A scan that a user cancels stays "cancelled"; pages found so far are kept.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record
from app.config import Settings
from app.models import (
    Confidence,
    Finding,
    FindingStatus,
    Job,
    JobState,
    Link,
    LinkResult,
    Page,
    Role,
    Scan,
    ScanStatus,
    ScanType,
    Schedule,
    ScheduleFrequency,
    Severity,
    Target,
    TestCase,
    TestKind,
    TestOrigin,
    TestOutcome,
    TestResult,
    User,
)
from app.schemas import CrawlOptions, QaOptions, ScanCreate, SecurityOptions
from app.security.target_guard import TargetValidationError, validate_target
from worker.qa.junit import ParsedCase
from worker.qa.runner import STATE_CHANGING_PROFILES, QaRunRequest, QaRunResult, run_suites
from worker.scanner.crawler import Crawler, CrawlLimits, PageRecord
from worker.scanner.fetcher import Fetcher, FetchError
from worker.scanner.scope import Scope
from worker.security.active import ActiveScanPlan, ZapApi, ZapUnavailable, run_active_scan
from worker.security.checks import FindingDraft, PassiveChecks, classify
from worker.security.drafts import clean_draft
from worker.security.tls import inspect_tls
from worker.security.zap_alerts import normalize_alerts

logger = logging.getLogger("sentinelqa.worker")

STALE_AFTER = timedelta(minutes=5)
MAX_ACTIVITY = 300  # lines kept in a scan's live log
INTERNAL_ERROR = "Internal error during the scan. The worker log contains the details."
WORKER_STOPPED = "The worker was stopped before the scan finished."

FetcherFactory = Callable[[float], Fetcher]
QaRunner = Callable[..., QaRunResult]
ZapFactory = Callable[[Settings], ZapApi]


def _default_zap_factory(settings: Settings) -> ZapApi:
    from worker.security.zap import ZapClient  # imported lazily: only active scans need it

    return ZapClient(settings.zap_url, settings.zap_api_key.get_secret_value())


def _now() -> datetime:
    return datetime.now(UTC)


def claim_next_job(db: Session, worker_id: str) -> Job | None:
    """Take the oldest pending job, or return None if there is none."""
    job = db.scalars(
        select(Job)
        .join(Scan, Scan.id == Job.scan_id)
        .where(Job.state == JobState.PENDING)
        .order_by(Scan.queued_at)
        .limit(1)
        # Row lock: a second worker skips this row instead of waiting for it.
        .with_for_update(skip_locked=True, of=Job)
    ).first()
    if job is None:
        db.rollback()
        return None
    now = _now()
    job.state = JobState.CLAIMED
    job.worker_id = worker_id
    job.claimed_at = now
    job.heartbeat_at = now
    job.attempts += 1
    db.commit()
    return job


SCHEDULE_INTERVALS = {ScheduleFrequency.DAILY: timedelta(days=1), ScheduleFrequency.WEEKLY: timedelta(weeks=1)}


def _schedule_problem(db: Session, schedule: Schedule, target: Target | None, settings: Settings) -> str | None:
    """Why this scheduled scan must not start now, or None if it may."""
    if target is None:
        return "The target no longer exists."
    # The scan runs in the creator's name, so they must still be allowed to start scans.
    creator = db.get(User, schedule.created_by)
    if creator is None or not creator.is_active or creator.role == Role.VIEWER:
        return "The person who created this schedule can no longer start scans (switched off or now a viewer)."
    try:
        ScanCreate(target_id=target.id, type=schedule.type, options=schedule.options or {})
    except ValueError as exc:
        return f"The saved options are no longer valid: {exc}"[:500]
    if schedule.type == ScanType.QA and (schedule.options or {}).get("profile") in STATE_CHANGING_PROFILES and not target.is_lab:
        return "This QA profile is only allowed on lab targets."
    if schedule.type == ScanType.SECURITY and (schedule.options or {}).get("active"):
        if not target.is_lab:
            return "Active security testing is only allowed on lab targets."
        if not settings.zap_url:
            return "Active scanning needs OWASP ZAP, which is not configured."
    try:
        validate_target(target.base_url, settings, is_lab=target.is_lab)
    except TargetValidationError as exc:
        return f"Target failed the authorization check: {exc}"[:500]
    if schedule.last_scan_id is not None:
        previous = db.scalar(select(Scan.status).where(Scan.id == schedule.last_scan_id))
        if previous in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            return "The previous scheduled scan was still running, so this one was skipped."
    return None


def enqueue_due_schedules(db: Session, settings: Settings, now: datetime | None = None) -> int:
    """Start the scans whose time has come. Returns how many were queued.

    Each schedule moves to its next time first, so a problem never makes it retry in a loop.
    Every check of a hand-started scan is repeated here, because the target, the allowlist
    or DNS may have changed since the schedule was created.
    """
    now = now or _now()
    due = db.scalars(
        select(Schedule)
        .where(Schedule.enabled.is_(True), Schedule.next_run_at <= now)
        .order_by(Schedule.next_run_at)
        .limit(20)
        .with_for_update(skip_locked=True)
    ).all()
    queued = 0
    for schedule in due:
        schedule.next_run_at = now + SCHEDULE_INTERVALS[schedule.frequency]
        schedule.last_run_at = now
        target = db.get(Target, schedule.target_id)
        problem = _schedule_problem(db, schedule, target, settings)
        if problem is not None:
            schedule.last_error = problem
            record(db, "schedule.skipped", object_type="schedule", object_id=str(schedule.id), details={"reason": problem})
            continue
        scan = Scan(
            target_id=schedule.target_id, started_by=schedule.created_by, type=schedule.type,
            status=ScanStatus.QUEUED, config={**(schedule.options or {})},
        )
        db.add(scan)
        db.flush()
        db.add(Job(scan_id=scan.id))
        schedule.last_scan_id = scan.id
        schedule.last_error = None
        record(
            db, "scan.created", user_id=schedule.created_by, object_type="scan", object_id=str(scan.id),
            details={"target_id": str(schedule.target_id), "type": schedule.type.value, "schedule_id": str(schedule.id)},
        )
        queued += 1
    db.commit()
    return queued


def recover_stale_jobs(db: Session, stale_after: timedelta = STALE_AFTER) -> int:
    """Fail jobs whose worker died (no heartbeat for a while). Returns how many were fixed."""
    cutoff = _now() - stale_after
    stale = db.scalars(
        select(Job).where(Job.state == JobState.CLAIMED, Job.heartbeat_at < cutoff)
    ).all()
    for job in stale:
        job.state = JobState.FAILED
        scan = db.get(Scan, job.scan_id)
        if scan is not None and scan.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            scan.status = ScanStatus.FAILED
            scan.error_message = "The worker stopped unexpectedly during this scan."
            scan.finished_at = _now()
    db.commit()
    return len(stale)


def _log(db: Session, scan: Scan, job: Job, text: str, *, percent: int | None = None) -> None:
    """Record what the worker is doing right now: the scan page shows it live, line by line."""
    entries = list(scan.activity or [])
    entries.append({"at": _now().isoformat(), "text": text[:300]})
    scan.activity = entries[-MAX_ACTIVITY:]
    scan.current_step = text[:300]
    if percent is not None and percent > scan.progress_pct:
        scan.progress_pct = min(percent, 99)  # 100 only when the work is really done
    job.heartbeat_at = _now()
    db.commit()


def _finish_log(scan: Scan, text: str) -> None:
    """The last log line, written in the same commit that completes or ends the scan."""
    entries = list(scan.activity or [])
    entries.append({"at": _now().isoformat(), "text": text[:300]})
    scan.activity = entries[-MAX_ACTIVITY:]
    scan.current_step = None


def _fail(db: Session, scan: Scan, job: Job, message: str) -> None:
    db.rollback()
    db.refresh(scan)
    if scan.status != ScanStatus.CANCELLED:
        scan.status = ScanStatus.FAILED
        scan.error_message = message[:1000]
    _finish_log(scan, f"Stopped: {message}" if scan.status == ScanStatus.FAILED else "Cancelled")
    scan.finished_at = _now()
    job.state = JobState.FAILED
    db.commit()


def _store_page(db: Session, scan_id: object, record: PageRecord) -> None:
    db.add(
        Page(
            scan_id=scan_id,
            url=record.url,
            status_code=record.status_code,
            response_ms=record.response_ms,
            depth=record.depth,
            title=record.title,
            meta=record.meta,
            a11y_issues=record.a11y_issues,
        )
    )


def run_scan_job(
    db: Session,
    job: Job,
    settings: Settings,
    fetcher_factory: FetcherFactory,
    *,
    shutdown_requested: Callable[[], bool] = lambda: False,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    qa_runner: QaRunner = run_suites,
    zap_factory: ZapFactory = _default_zap_factory,
) -> None:
    scan = db.get(Scan, job.scan_id)
    if scan is None or scan.status != ScanStatus.QUEUED:
        job.state = JobState.DONE  # cancelled (or removed) before a worker got to it
        db.commit()
        return
    target = db.get(Target, scan.target_id)
    if target is None:  # the foreign key prevents this; fail the scan cleanly if it ever happens
        _fail(db, scan, job, "The target of this scan no longer exists.")
        return

    scan.status = ScanStatus.RUNNING
    scan.started_at = _now()
    scan.progress_pct = 0
    db.commit()
    _log(db, scan, job, f"Worker picked up the scan of {target.base_url}")
    logger.info("Scan %s (%s) started for %s", scan.id, scan.type.value, target.base_url)

    if scan.type == ScanType.QA:
        _run_qa(db, scan, job, target, settings, qa_runner, shutdown_requested)
        return
    if scan.type == ScanType.SECURITY:
        _run_security(db, scan, job, target, settings, fetcher_factory, shutdown_requested, zap_factory, sleep, clock)
        return
    if scan.type != ScanType.CRAWL:
        _fail(db, scan, job, f"Scan type '{scan.type.value}' is not supported by this worker.")
        return

    try:
        # The stored options were validated by the API; validate again in case the row was edited.
        options = CrawlOptions.model_validate(scan.config or {})
        validate_target(target.base_url, settings, is_lab=target.is_lab)
    except TargetValidationError as exc:
        _fail(db, scan, job, f"Target failed the authorization check: {exc}")
        return
    except ValueError as exc:
        _fail(db, scan, job, f"Invalid scan configuration: {exc}")
        return

    def guard() -> None:
        validate_target(target.base_url, settings, is_lab=target.is_lab)

    def cancelled() -> bool:
        # A fresh query, so a cancel committed by the API is seen immediately.
        status = db.scalar(select(Scan.status).where(Scan.id == scan.id))
        return shutdown_requested() or status == ScanStatus.CANCELLED

    def on_page(record: PageRecord) -> None:
        _store_page(db, scan.id, record)
        status = record.status_code if record.status_code is not None else "no answer"
        timing = f", {record.response_ms} ms" if record.response_ms is not None else ""
        _log(db, scan, job, f"Page {status}: {record.url}{timing}")

    link_phase_logged = False

    def on_progress(percent: int) -> None:
        nonlocal link_phase_logged
        if percent >= 70 and not link_phase_logged:
            link_phase_logged = True
            _log(db, scan, job, "All pages read; now checking every link found on them", percent=percent)
        elif percent > scan.progress_pct:
            scan.progress_pct = percent
            job.heartbeat_at = _now()
            db.commit()

    limits = CrawlLimits(
        max_pages=options.max_pages,
        max_depth=options.max_depth,
        max_duration_s=options.max_duration_s,
        delay_ms=options.delay_ms,
        max_links=options.max_links,
        use_robots=options.use_robots,
    )
    extra: dict[str, Callable[..., object]] = {}
    if sleep is not None:
        extra["sleep"] = sleep
    if clock is not None:
        extra["clock"] = clock

    _log(db, scan, job, f"Surface Reconnaissance: up to {options.max_pages} pages, {options.max_depth} clicks deep")
    fetcher = fetcher_factory(options.timeout_s)
    try:
        crawler = Crawler(
            fetcher,
            Scope.from_base_url(target.base_url, tuple(options.exclude_patterns)),
            limits,
            before_request=guard,
            should_stop=cancelled,
            on_page=on_page,
            on_progress=on_progress,
            **extra,  # type: ignore[arg-type]
        )
        result = crawler.run()
    except TargetValidationError as exc:
        _fail(db, scan, job, f"Target stopped passing the authorization check during the scan: {exc}")
        return
    except Exception:
        logger.exception("Scan %s crashed", scan.id)
        _fail(db, scan, job, INTERNAL_ERROR)
        return
    finally:
        close = getattr(fetcher, "close", None)
        if callable(close):
            close()

    if shutdown_requested():
        _fail(db, scan, job, WORKER_STOPPED)
        return

    for link in result.links:
        db.add(
            Link(
                scan_id=scan.id,
                source_url=link.source_url,
                target_url=link.target_url,
                internal=link.internal,
                status_code=link.status_code,
                redirect_chain=link.redirect_chain,
                result=LinkResult(link.result),
                detail=link.detail[:300] if link.detail else None,
            )
        )

    db.refresh(scan)  # pick up a cancel that arrived during the last steps
    notes = list(result.notes)
    notes.append(f"{result.requests} request(s) sent to the target")
    scan.notes = notes
    scan.finished_at = _now()
    if scan.status != ScanStatus.CANCELLED:
        scan.status = ScanStatus.COMPLETED
        scan.progress_pct = 100
        _finish_log(scan, f"Completed: {result.pages} pages and {len(result.links)} links checked, {result.requests} requests")
    else:
        _finish_log(scan, f"Cancelled after {result.pages} pages")
    job.state = JobState.DONE
    db.commit()
    logger.info("Scan %s finished: %s, %d pages, %d links", scan.id, scan.status.value, result.pages, len(result.links))


# ---------------------------------------------------------------- Functional Assurance


def _store_test_result(db: Session, scan: Scan, case: ParsedCase) -> None:
    test_case = db.scalar(select(TestCase).where(TestCase.key == case.key))
    if test_case is None:
        test_case = TestCase(
            key=case.key,
            module=case.module,
            kind=TestKind(case.kind),
            description=case.description,
            origin=TestOrigin.BUILTIN,
        )
        db.add(test_case)
        db.flush()
    else:  # keep the test catalogue in sync with the suites
        test_case.module = case.module
        test_case.kind = TestKind(case.kind)
        test_case.description = case.description

    db.add(
        TestResult(
            scan_id=scan.id,
            test_case_id=test_case.id,
            outcome=TestOutcome(case.outcome),  # straight from the test run, never assumed
            duration_ms=case.duration_ms,
            failure_message=case.failure_message,
            screenshot_path=f"{scan.id}/{case.screenshot}" if case.screenshot else None,
            video_path=f"{scan.id}/{case.video}" if case.video else None,
            diagnostics=case.diagnostics,
        )
    )


def _run_qa(
    db: Session,
    scan: Scan,
    job: Job,
    target: Target,
    settings: Settings,
    qa_runner: QaRunner,
    shutdown_requested: Callable[[], bool],
) -> None:
    try:
        options = QaOptions.model_validate(scan.config or {})
        validate_target(target.base_url, settings, is_lab=target.is_lab)
    except TargetValidationError as exc:
        _fail(db, scan, job, f"Target failed the authorization check: {exc}")
        return
    except ValueError as exc:
        _fail(db, scan, job, f"Invalid scan configuration: {exc}")
        return
    if options.profile in STATE_CHANGING_PROFILES and not target.is_lab:
        _fail(db, scan, job, f"The '{options.profile}' profile creates accounts and is only allowed on lab targets.")
        return

    _log(db, scan, job, f"Functional Assurance: starting Chrome with the '{options.profile}' test suite", percent=10)

    def tick() -> bool:
        job.heartbeat_at = _now()
        db.commit()
        status = db.scalar(select(Scan.status).where(Scan.id == scan.id))
        return shutdown_requested() or status == ScanStatus.CANCELLED

    request = QaRunRequest(
        target_url=target.base_url,
        profile=options.profile,
        artifacts_dir=Path(settings.artifacts_dir) / str(scan.id),
        max_duration_s=options.max_duration_s,
        action_timeout_ms=options.timeout_s * 1000,
    )
    try:
        result = qa_runner(request, on_tick=tick)
    except Exception:
        logger.exception("QA run for scan %s crashed", scan.id)
        _fail(db, scan, job, INTERNAL_ERROR)
        return

    if shutdown_requested():
        _fail(db, scan, job, WORKER_STOPPED)
        return

    db.refresh(scan)
    if scan.status == ScanStatus.CANCELLED:
        scan.finished_at = _now()
        scan.notes = ["Cancelled during the QA run; no test results were recorded."]
        job.state = JobState.DONE
        db.commit()
        return

    problem = result.problem
    if problem is not None:
        logger.warning("QA run for scan %s did not complete: %s\n%s", scan.id, problem, result.log_tail)
        _fail(db, scan, job, problem)
        return

    for case in result.cases:
        _store_test_result(db, scan, case)
    for case in result.cases[:MAX_ACTIVITY // 2]:
        mark = {"passed": "PASS", "failed": "FAIL", "skipped": "SKIP", "error": "ERROR"}.get(case.outcome, case.outcome.upper())
        entries = list(scan.activity or [])
        entries.append({"at": _now().isoformat(), "text": f"{mark} {case.description[:200]}"})
        scan.activity = entries[-MAX_ACTIVITY:]

    counts = {outcome: sum(1 for case in result.cases if case.outcome == outcome)
              for outcome in ("passed", "failed", "skipped", "error")}
    notes = [
        f"{len(result.cases)} tests: {counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['skipped']} skipped, {counts['error']} errors",
        f"Profile: {options.profile}",
    ]
    if counts["failed"] or counts["error"]:
        notes.append("Failed tests are findings about the target; screenshots are attached where available.")
    scan.notes = notes
    scan.status = ScanStatus.COMPLETED
    scan.progress_pct = 100
    scan.finished_at = _now()
    _finish_log(scan, f"Completed: {notes[0]}")
    job.state = JobState.DONE
    db.commit()
    logger.info("QA scan %s finished: %s", scan.id, notes[0])


# ---------------------------------------------------------------- Vulnerability Assessment

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
PASSIVE_STEPS = 16  # about how many steps one passive run reports (used for the progress bar)


def _store_finding(db: Session, scan: Scan, draft: FindingDraft, status: str, source: str) -> None:
    draft = clean_draft(draft)  # ZAP output can contain NUL characters that PostgreSQL rejects
    db.add(
        Finding(
            scan_id=scan.id,
            source=source,
            title=draft.title[:300],
            category=draft.category[:100],
            severity=Severity(draft.severity),
            confidence=Confidence(draft.confidence),
            status=FindingStatus(status),
            url=draft.url,
            parameter=draft.parameter[:200] if draft.parameter else None,
            evidence=draft.evidence,
            reproduction_steps=draft.reproduction_steps,
            remediation=draft.remediation,
            verification_guidance=draft.verification_guidance,
            cwe=draft.cwe,
            owasp_category=draft.owasp_category,
        )
    )


def _run_security(
    db: Session,
    scan: Scan,
    job: Job,
    target: Target,
    settings: Settings,
    fetcher_factory: FetcherFactory,
    shutdown_requested: Callable[[], bool],
    zap_factory: ZapFactory,
    sleep: Callable[[float], None] | None,
    clock: Callable[[], float] | None,
) -> None:
    try:
        options = SecurityOptions.model_validate(scan.config or {})
        validate_target(target.base_url, settings, is_lab=target.is_lab)
    except TargetValidationError as exc:
        _fail(db, scan, job, f"Target failed the authorization check: {exc}")
        return
    except ValueError as exc:
        _fail(db, scan, job, f"Invalid scan configuration: {exc}")
        return
    if options.active and not target.is_lab:
        _fail(db, scan, job, "Active security testing is only allowed on lab targets.")
        return
    if options.active and not settings.zap_url:
        _fail(db, scan, job, "Active scanning needs OWASP ZAP, which is not configured (ZAP_URL).")
        return

    def guard() -> None:
        validate_target(target.base_url, settings, is_lab=target.is_lab)

    scope = Scope.from_base_url(target.base_url)
    fetcher = fetcher_factory(options.timeout_s)
    requests = 0
    extra_urls = _seed_urls(db, target, scope, limit=30)
    passive_end = 95 if not options.active else 30

    def stepper(run_label: str, start: int, end: int) -> Callable[[str], None]:
        count = 0

        def on_step(text: str) -> None:
            nonlocal count
            count += 1
            _log(db, scan, job, f"{run_label}: {text}", percent=start + (end - start) * min(count, PASSIVE_STEPS) // PASSIVE_STEPS)

        return on_step

    def checks(run_label: str, start: int, end: int) -> PassiveChecks:
        return PassiveChecks(
            fetcher, scope, before_request=guard, extra_urls=extra_urls,
            tls_inspector=lambda host, port: inspect_tls(host, port, timeout_s=options.timeout_s),
            on_step=stepper(run_label, start, end),
        )

    _log(db, scan, job, "Vulnerability Assessment: passive checks run twice; only findings seen both times are confirmed")
    try:
        first_run = checks("Run 1", 2, passive_end // 2)
        first = first_run.run()
        # A second, independent run: only findings that reproduce are marked "confirmed".
        second_run = checks("Run 2 (confirmation)", passive_end // 2, passive_end)
        second = second_run.run()
        requests = first_run.requests + second_run.requests
    except TargetValidationError as exc:
        _fail(db, scan, job, f"Target stopped passing the authorization check during the scan: {exc}")
        return
    except FetchError as exc:
        _fail(db, scan, job, f"The target could not be reached: {exc.message}")
        return
    except Exception:
        logger.exception("Security scan %s crashed", scan.id)
        _fail(db, scan, job, INTERNAL_ERROR)
        return
    finally:
        close = getattr(fetcher, "close", None)
        if callable(close):
            close()

    if shutdown_requested():
        _fail(db, scan, job, WORKER_STOPPED)
        return
    db.refresh(scan)
    if scan.status == ScanStatus.CANCELLED:
        scan.finished_at = _now()
        scan.notes = ["Cancelled; no findings were recorded."]
        job.state = JobState.DONE
        db.commit()
        return

    results = classify(first, second)
    for draft, status in results:
        _store_finding(db, scan, draft, status, source="sentinelqa")
    confirmed = sum(1 for _, status in results if status == "confirmed")
    _log(db, scan, job, f"Passive checks done: {len(results)} findings, {confirmed} confirmed by the second run")
    passive_note = f"Passive checks: {requests} ordinary requests (GET, plus one OPTIONS and one TRACE), no attack payloads"

    if not options.active:
        scan.notes = [*_finding_notes(results), passive_note.replace("Passive checks:", "Passive checks only:")]
        _complete(db, scan, job)
        return

    # Save the passive results first: if ZAP fails later, they are not lost.
    scan.notes = [*_finding_notes(results), passive_note, "OWASP ZAP stage running..."]
    scan.progress_pct = 30
    job.heartbeat_at = _now()
    db.commit()
    _run_zap_stage(db, scan, job, target, settings, options, scope, results, passive_note,
                   shutdown_requested, zap_factory, sleep, clock)


def _finding_notes(results: list[tuple[FindingDraft, str]]) -> list[str]:
    by_severity = {level: sum(1 for draft, _ in results if draft.severity == level) for level in SEVERITY_ORDER}
    by_status = {state: sum(1 for _, status in results if status == state) for state in ("confirmed", "suspected", "informational")}
    return [
        f"{len(results)} findings"
        + (": " + ", ".join(f"{count} {level}" for level, count in by_severity.items() if count) if results else ""),
        f"Status: {by_status['confirmed']} confirmed (reproduced twice), {by_status['suspected']} suspected, "
        f"{by_status['informational']} informational",
    ]


def _complete(db: Session, scan: Scan, job: Job) -> None:
    scan.status = ScanStatus.COMPLETED
    scan.progress_pct = 100
    scan.finished_at = _now()
    _finish_log(scan, f"Completed: {(scan.notes or ['done'])[0]}")
    job.state = JobState.DONE
    db.commit()
    logger.info("Security scan %s finished: %s", scan.id, (scan.notes or [""])[0])


def _seed_urls(db: Session, target: Target, scope: Scope, limit: int = 100) -> tuple[str, ...]:
    """Pages found by this target's most recent completed crawl, so ZAP starts with a map of the site."""
    latest = db.scalar(
        select(Scan.id)
        .where(Scan.target_id == target.id, Scan.type == ScanType.CRAWL, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at.desc())
        .limit(1)
    )
    if latest is None:
        return ()
    urls = db.scalars(select(Page.url).where(Page.scan_id == latest).order_by(Page.depth).limit(limit)).all()
    return tuple(url for url in urls if scope.in_scope(url))


def _fail_zap_stage(db: Session, scan: Scan, job: Job, message: str) -> None:
    _fail(db, scan, job, message)
    scan.notes = [note for note in (scan.notes or []) if not note.startswith("OWASP ZAP stage running")]
    scan.notes = [*scan.notes, "The OWASP ZAP stage did not finish; only passive-check findings were recorded."]
    db.commit()


def _run_zap_stage(
    db: Session,
    scan: Scan,
    job: Job,
    target: Target,
    settings: Settings,
    options: SecurityOptions,
    scope: Scope,
    passive_results: list[tuple[FindingDraft, str]],
    passive_note: str,
    shutdown_requested: Callable[[], bool],
    zap_factory: ZapFactory,
    sleep: Callable[[float], None] | None,
    clock: Callable[[], float] | None,
) -> None:
    kept = "The passive-check findings were saved."

    def cancelled() -> bool:
        status = db.scalar(select(Scan.status).where(Scan.id == scan.id))
        return shutdown_requested() or status == ScanStatus.CANCELLED

    def on_progress(percent: int) -> None:
        # Always refresh the heartbeat: an active scan can run for an hour.
        scan.progress_pct = max(scan.progress_pct, min(percent, 99))
        job.heartbeat_at = _now()
        db.commit()

    plan = ActiveScanPlan(
        start_url=scope.start_url,
        seed_urls=_seed_urls(db, target, scope),
        spider_minutes=options.zap_spider_minutes,
        ajax_spider=options.zap_ajax_spider,
        ajax_minutes=options.zap_spider_minutes,
        active_minutes=options.zap_active_scan_minutes,
    )
    extra: dict[str, Callable[..., object]] = {}
    if sleep is not None:
        extra["sleep"] = sleep
    if clock is not None:
        extra["clock"] = clock

    _log(db, scan, job, f"OWASP ZAP: spider ({options.zap_spider_minutes} min), then active attack scan (up to {options.zap_active_scan_minutes} min)")
    zap = zap_factory(settings)
    try:
        validate_target(target.base_url, settings, is_lab=target.is_lab)  # re-check right before attacking
        outcome = run_active_scan(zap, scope, plan, should_stop=cancelled, on_progress=on_progress, **extra)  # type: ignore[arg-type]
        alerts = normalize_alerts(outcome.alerts, zap.message) if not outcome.stopped else []
    except TargetValidationError as exc:
        _fail_zap_stage(db, scan, job, f"Target stopped passing the authorization check before the ZAP stage: {exc} {kept}")
        return
    except ZapUnavailable as exc:
        _fail_zap_stage(db, scan, job, f"The OWASP ZAP stage failed: {exc}. {kept}")
        return
    except Exception:
        logger.exception("ZAP stage of scan %s crashed", scan.id)
        _fail_zap_stage(db, scan, job, f"{INTERNAL_ERROR} {kept}")
        return
    finally:
        close = getattr(zap, "close", None)
        if callable(close):
            close()

    if shutdown_requested():
        _fail_zap_stage(db, scan, job, f"{WORKER_STOPPED} {kept}")
        return
    db.refresh(scan)
    if scan.status == ScanStatus.CANCELLED or outcome.stopped:
        scan.notes = [*_finding_notes(passive_results), passive_note,
                      "Cancelled during the OWASP ZAP stage; no ZAP alerts were recorded."]
        scan.finished_at = _now()
        job.state = JobState.DONE
        db.commit()
        return

    for draft, status in alerts:
        _store_finding(db, scan, draft, status, source="zap")
    zap_suspected = sum(1 for _, status in alerts if status == "suspected")
    scan.notes = [
        *_finding_notes(passive_results + alerts),
        passive_note,
        f"OWASP ZAP: {len(outcome.alerts)} alerts grouped into {len(alerts)} findings "
        f"({zap_suspected} need human verification)",
        *outcome.notes,
        "ZAP findings are never auto-confirmed: verify each one, then mark it confirmed or false_positive.",
    ]
    _complete(db, scan, job)

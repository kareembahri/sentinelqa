"""Collect everything a report needs from the database.

A report covers one or more completed scans of the same target (for example the
latest crawl, QA run and security scan). Evidence is redacted, long text is
shortened, and nothing is invented: every number comes from stored results.
"""

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app import __version__
from app.models import (
    AIInsight,
    Finding,
    FindingStatus,
    InsightKind,
    Link,
    LinkResult,
    Page,
    Scan,
    ScanType,
    Severity,
    Target,
    TestCase,
    TestOutcome,
    TestResult,
    User,
)
from app.redaction import redact, redact_all
from app.reports.model import (
    Report,
    ReportAiSummary,
    ReportCrawl,
    ReportFinding,
    ReportFindings,
    ReportLink,
    ReportScan,
    ReportSummary,
    ReportTarget,
    ReportTest,
    ReportTests,
)

MAX_TEXT = 3000
MAX_LINKS = 200
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = case(
    {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4},
    value=Finding.severity,
    else_=5,
)
PROBLEM_LINKS = [LinkResult.BROKEN, LinkResult.REDIRECT_ISSUE, LinkResult.TIMEOUT]

LIMITATIONS = [
    "Automated testing finds many problems, but not all of them. A clean result does not prove a website is secure.",
    "Suspected findings were reported by a tool and have not been proven. Each one needs a person to verify it.",
    "Confirmed findings were either reproduced on an independent second check or verified by a person (see 'verified').",
    "Active attack tests (OWASP ZAP) are only run against lab targets the owner controls.",
    "Cookies, tokens, passwords and authorization headers were removed from the evidence in this report.",
]


def _shorten(value: Any) -> Any:
    if isinstance(value, str):
        value = redact(value)
        return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + " …[shortened]"
    if isinstance(value, dict):
        return {key: _shorten(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_shorten(item) for item in value[:100]]
    return value


def _text(value: str | None) -> str | None:
    return None if value is None else _shorten(value)


def _finding(finding: Finding) -> ReportFinding:
    return ReportFinding(
        title=finding.title,
        severity=finding.severity.value,
        status=finding.status.value,
        confidence=finding.confidence.value,
        found_by="OWASP ZAP" if finding.source == "zap" else "SentinelQA passive checks",
        category=finding.category,
        url=_text(finding.url),
        parameter=finding.parameter,
        cwe=finding.cwe,
        owasp_category=finding.owasp_category,
        evidence=_shorten(redact_all(finding.evidence or {})),
        reproduction_steps=_text(finding.reproduction_steps),
        remediation=_text(finding.remediation),
        verification_guidance=_text(finding.verification_guidance),
        verified_at=finding.verified_at,
    )


def _findings(db: Session, scan_ids: list[Any]) -> ReportFindings:
    rows = db.scalars(
        select(Finding).where(Finding.scan_id.in_(scan_ids)).order_by(SEVERITY_RANK, Finding.title)
    ).all() if scan_ids else []
    grouped: dict[str, list[ReportFinding]] = {state.value: [] for state in FindingStatus}
    for row in rows:
        grouped[row.status.value].append(_finding(row))
    return ReportFindings(**grouped)


def _tests(db: Session, scan_ids: list[Any]) -> ReportTests | None:
    if not scan_ids:
        return None
    rows = db.execute(
        select(TestResult, TestCase)
        .join(TestCase, TestCase.id == TestResult.test_case_id)
        .where(TestResult.scan_id.in_(scan_ids))
        .order_by(TestCase.module, TestCase.key)
    ).all()
    counts = Counter(result.outcome for result, _ in rows)
    passed, failed, errors = counts[TestOutcome.PASSED], counts[TestOutcome.FAILED], counts[TestOutcome.ERROR]
    decided = passed + failed + errors
    return ReportTests(
        total=len(rows),
        passed=passed,
        failed=failed,
        skipped=counts[TestOutcome.SKIPPED],
        error=errors,
        pass_rate=round(passed / decided, 4) if decided else None,
        results=[
            ReportTest(
                description=case_.description,
                module=case_.module,
                kind=case_.kind.value,
                outcome=result.outcome.value,
                duration_ms=result.duration_ms,
                failure_message=_text(result.failure_message),
            )
            for result, case_ in rows
        ],
    )


def _crawl(db: Session, scan_ids: list[Any]) -> ReportCrawl | None:
    if not scan_ids:
        return None
    pages = db.scalars(select(Page).where(Page.scan_id.in_(scan_ids))).all()
    timed = [page.response_ms for page in pages if page.response_ms is not None]
    links = db.scalars(
        select(Link).where(Link.scan_id.in_(scan_ids), Link.result.in_(PROBLEM_LINKS)).order_by(Link.target_url).limit(MAX_LINKS)
    ).all()
    return ReportCrawl(
        pages=len(pages),
        error_pages=sum(1 for page in pages if page.status_code is not None and page.status_code >= 400),
        avg_response_ms=round(sum(timed) / len(timed)) if timed else None,
        accessibility_issues=sum(len(page.a11y_issues or []) for page in pages),
        problem_links=[
            ReportLink(source_url=link.source_url, target_url=link.target_url, status_code=link.status_code,
                       result=link.result.value, detail=link.detail)
            for link in links
        ],
    )


def _highlights(
    findings: ReportFindings | None, tests: ReportTests | None, crawl: ReportCrawl | None
) -> list[str]:
    """A plain-language summary computed from the numbers (no AI involved).

    Each part is only included when the report covers that kind of scan.
    """
    lines: list[str] = []
    if findings is not None:
        confirmed_serious = [f for f in findings.confirmed if f.severity in ("critical", "high")]
        suspected_serious = [f for f in findings.suspected if f.severity in ("critical", "high")]
        if confirmed_serious:
            lines.append(f"{len(confirmed_serious)} confirmed critical/high security problem(s) need fixing first: "
                         + ", ".join(sorted({f.title for f in confirmed_serious})[:5]) + ".")
        if suspected_serious:
            lines.append(f"{len(suspected_serious)} critical/high finding(s) are suspected and should be verified by a person.")
        open_count = len(findings.confirmed) + len(findings.suspected)
        lines.append(f"{open_count} open security finding(s): {len(findings.confirmed)} confirmed, {len(findings.suspected)} suspected; "
                     f"{len(findings.informational)} informational note(s).")
    if tests is not None:
        if tests.pass_rate is None:
            lines.append("No browser tests produced a result.")
        else:
            lines.append(f"Functional Assurance: {tests.passed} of {tests.passed + tests.failed + tests.error} browser tests passed "
                         f"({round(tests.pass_rate * 100)}%).")
    if crawl is not None:
        lines.append(f"Surface Reconnaissance: {crawl.pages} page(s) checked, {crawl.error_pages} error page(s), "
                     f"{len(crawl.problem_links)} problem link(s), {crawl.accessibility_issues} accessibility issue(s).")
    return lines


def build_report(db: Session, target: Target, scans: list[Scan], user: User) -> Report:
    by_type: dict[ScanType, list[Any]] = {kind: [] for kind in ScanType}
    for scan in scans:
        by_type[scan.type].append(scan.id)
    scan_ids = [scan.id for scan in scans]

    findings = _findings(db, by_type[ScanType.SECURITY])
    tests = _tests(db, by_type[ScanType.QA])
    crawl = _crawl(db, by_type[ScanType.CRAWL])

    severity: Counter[str] = Counter(f.severity for group in (findings.confirmed, findings.suspected, findings.informational) for f in group)
    insights = db.scalars(
        select(AIInsight)
        .where(AIInsight.scan_id.in_(scan_ids), AIInsight.kind == InsightKind.SUMMARY, AIInsight.finding_id.is_(None))
        .order_by(AIInsight.created_at.desc())
    ).all()
    latest_ai: dict[Any, AIInsight] = {}
    for insight in insights:
        latest_ai.setdefault(insight.scan_id, insight)

    return Report(
        title=f"Website quality & security report: {target.name}",
        generated_at=datetime.now(UTC),
        # The person's name, never their email: reports are shared outside SentinelQA.
        generated_by=user.display_name or "a SentinelQA user",
        tool=f"SentinelQA {__version__}",
        target=ReportTarget(name=target.name, base_url=target.base_url, is_lab=target.is_lab),
        scans=[
            ReportScan(
                id=str(scan.id), type=scan.type.value, status=scan.status.value, started_at=scan.started_at,
                finished_at=scan.finished_at, settings=redact_all(scan.config or {}), notes=list(scan.notes or []),
            )
            for scan in scans
        ],
        summary=ReportSummary(
            findings_by_severity={level: severity.get(level, 0) for level in SEVERITY_ORDER},
            findings_by_status={
                "confirmed": len(findings.confirmed), "suspected": len(findings.suspected),
                "informational": len(findings.informational), "false_positive": len(findings.false_positive),
            },
            tests_passed=tests.passed if tests else 0,
            tests_total=tests.total if tests else 0,
            pass_rate=tests.pass_rate if tests else None,
            pages_crawled=crawl.pages if crawl else 0,
            problem_links=len(crawl.problem_links) if crawl else 0,
            highlights=_highlights(findings if by_type[ScanType.SECURITY] else None, tests, crawl),
        ),
        findings=findings,
        tests=tests,
        crawl=crawl,
        ai_summaries=[
            ReportAiSummary(model=item.model, created_at=item.created_at, content=item.content) for item in latest_ai.values()
        ],
        limitations=LIMITATIONS,
    )


def report_filename(target: Target, scans: list[Scan], extension: str) -> str:
    safe = "".join(ch if ch.isalnum() else "-" for ch in target.name.lower()).strip("-")[:40] or "target"
    kind = scans[0].type.value if len(scans) == 1 else "all"
    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    return f"sentinelqa-{safe}-{kind}-{stamp}.{extension}"



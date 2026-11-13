"""AI explanations (optional). Without LLM_API_KEY every generating endpoint answers 503.

Safety rules, each covered by tests:
- AI output goes only into the ai_insights table. These endpoints never change a
  finding, a test result or a scan.
- Only stored data is sent, after secrets are removed (app/ai/prompts.py).
- Generating costs money, so it needs the tester role, is rate limited and is audited.
"""

import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import case, func, select

from app.ai.llm import LlmError, make_llm_client
from app.ai.prompts import SYSTEM_PROMPT, finding_prompt, scan_summary_prompt
from app.audit import client_ip, record
from app.config import get_settings
from app.models import (
    AIInsight,
    Finding,
    InsightKind,
    Role,
    Scan,
    ScanStatus,
    Severity,
    Target,
    TestCase,
    TestOutcome,
    TestResult,
)
from app.schemas import AiInsightOut, AiStatus
from app.security.deps import CSRF_DOC, DbSession, TesterUser, ViewerUser
from app.security.rate_limit import limiter

router = APIRouter(prefix="/ai", tags=["ai"])

NOT_CONFIGURED = "AI is not switched on for this server. An admin can add LLM_API_KEY to .env to enable it."
MAX_ANSWER_CHARS = 8000
SEVERITY_RANK = case(
    {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4},
    value=Finding.severity,
    else_=5,
)


def _require_ai() -> None:
    if not get_settings().ai_enabled:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=NOT_CONFIGURED)


def _ask(prompt: str, max_tokens: int) -> tuple[str, str]:
    settings = get_settings()
    client = make_llm_client(settings)
    try:
        answer = client.complete(SYSTEM_PROMPT, prompt, max_tokens)
    except LlmError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            close()
    return answer[:MAX_ANSWER_CHARS], client.model


def _store(
    db: DbSession, request: Request, user_id: uuid.UUID, scan_id: uuid.UUID, finding_id: uuid.UUID | None,
    kind: InsightKind, content: str, model: str,
) -> AIInsight:
    insight = AIInsight(scan_id=scan_id, finding_id=finding_id, kind=kind, content=content, model=model)
    db.add(insight)
    db.flush()
    record(
        db, "ai.insight.created", user_id=user_id, object_type="ai_insight", object_id=str(insight.id),
        ip=client_ip(request),
        details={"kind": kind.value, "scan_id": str(scan_id), "finding_id": str(finding_id) if finding_id else None, "model": model},
    )
    db.commit()
    return insight


@router.get("/status", response_model=AiStatus)
def ai_status(_: ViewerUser) -> AiStatus:
    settings = get_settings()
    return AiStatus(enabled=settings.ai_enabled, model=settings.llm_model if settings.ai_enabled else None)


@router.get("/insights", response_model=list[AiInsightOut])
def list_insights(
    reader: ViewerUser,
    db: DbSession,
    finding_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    limit: int = Query(20, ge=1, le=100),
) -> list[AIInsight]:
    """Earlier AI answers stay readable even when AI is switched off later."""
    if finding_id is None and scan_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Give finding_id or scan_id")
    if finding_id is not None and reader.role == Role.VIEWER:
        # An explanation of one finding is built from its evidence, which viewers do not see.
        return []
    query = select(AIInsight).order_by(AIInsight.created_at.desc())
    if finding_id is not None:
        query = query.where(AIInsight.finding_id == finding_id)
    else:
        query = query.where(AIInsight.scan_id == scan_id, AIInsight.finding_id.is_(None))
    return list(db.scalars(query.limit(limit)))


@router.post(
    "/findings/{finding_id}/explanation", response_model=AiInsightOut, status_code=status.HTTP_201_CREATED,
    dependencies=[CSRF_DOC],
)
@limiter.limit("10/minute")
def explain_finding(request: Request, finding_id: uuid.UUID, actor: TesterUser, db: DbSession) -> AIInsight:
    _require_ai()
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    data: dict[str, Any] = {
        "title": finding.title, "severity": finding.severity.value, "status": finding.status.value,
        "confidence": finding.confidence.value, "source": finding.source, "cwe": finding.cwe,
        "owasp_category": finding.owasp_category, "url": finding.url, "parameter": finding.parameter,
        "evidence": finding.evidence, "reproduction_steps": finding.reproduction_steps,
        "remediation": finding.remediation,
    }
    answer, model = _ask(finding_prompt(data), max_tokens=1200)
    return _store(db, request, actor.id, finding.scan_id, finding.id, InsightKind.EXPLANATION, answer, model)


@router.post(
    "/scans/{scan_id}/summary", response_model=AiInsightOut, status_code=status.HTTP_201_CREATED,
    dependencies=[CSRF_DOC],
)
@limiter.limit("10/minute")
def summarize_scan(request: Request, scan_id: uuid.UUID, actor: TesterUser, db: DbSession) -> AIInsight:
    _require_ai()
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only completed scans can be summarized")
    target = db.get(Target, scan.target_id)

    findings = db.scalars(
        select(Finding).where(Finding.scan_id == scan.id).order_by(SEVERITY_RANK, Finding.title).limit(25)
    ).all()
    by_severity = {key: count for key, count in db.execute(select(Finding.severity, func.count()).where(Finding.scan_id == scan.id).group_by(Finding.severity)).all()}
    by_status = {key: count for key, count in db.execute(select(Finding.status, func.count()).where(Finding.scan_id == scan.id).group_by(Finding.status)).all()}
    outcomes = {key: count for key, count in db.execute(select(TestResult.outcome, func.count()).where(TestResult.scan_id == scan.id).group_by(TestResult.outcome)).all()}
    failed = db.execute(
        select(TestCase.description, TestResult.failure_message)
        .join(TestCase, TestCase.id == TestResult.test_case_id)
        .where(TestResult.scan_id == scan.id, TestResult.outcome.in_([TestOutcome.FAILED, TestOutcome.ERROR]))
        .limit(15)
    ).all()

    prompt = scan_summary_prompt(
        {
            "type": scan.type.value, "status": scan.status.value, "notes": scan.notes or [],
            "target": f"{target.name} ({target.base_url})" if target else "unknown",
            "by_severity": {key.value: value for key, value in by_severity.items()},
            "by_status": {key.value: value for key, value in by_status.items()},
        },
        [{"severity": f.severity.value, "status": f.status.value, "title": f.title, "url": f.url} for f in findings],
        {
            "counts": {key.value: value for key, value in outcomes.items()},
            "failed": [{"description": description, "failure_message": message} for description, message in failed],
        },
    )
    answer, model = _ask(prompt, max_tokens=900)
    return _store(db, request, actor.id, scan.id, None, InsightKind.SUMMARY, answer, model)

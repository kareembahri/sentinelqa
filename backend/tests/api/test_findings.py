"""API tests for security scans and the findings workflow."""

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    AuditLog,
    Confidence,
    Finding,
    FindingStatus,
    Role,
    Scan,
    ScanStatus,
    ScanType,
    Severity,
    Target,
    User,
)

Csrf = Callable[[TestClient], dict[str, str]]


@pytest.fixture
def lab(db_session: Session, create_user: Callable[..., User]) -> Target:
    owner = create_user(role=Role.ADMIN, email="lab@sentinelqa.io")
    target = Target(name="Juice", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=owner.id)
    db_session.add(target)
    db_session.commit()
    return target


@pytest.fixture
def public_target(db_session: Session, create_user: Callable[..., User]) -> Target:
    owner = create_user(role=Role.ADMIN, email="pub@sentinelqa.io")
    target = Target(
        name="Public", base_url="https://public.sentinelqa.io/", host="public.sentinelqa.io", is_lab=False,
        created_by=owner.id,
    )
    db_session.add(target)
    db_session.commit()
    return target


def start(client: TestClient, csrf: Csrf, target: Target, options: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
    body = {"target_id": str(target.id), "type": "security", "options": options or {}}
    return client.post("/api/scans", json=body, headers=csrf(client))


# ---------------------------------------------------------------- starting security scans


def test_passive_security_scan_allowed_on_any_authorized_target(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, public_target: Target
) -> None:
    login_as(Role.TESTER)
    response = start(client, csrf, public_target)
    assert response.status_code == 202, response.text
    assert response.json()["config"]["active"] is False


def test_active_scan_refused_on_non_lab_target(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, public_target: Target
) -> None:
    login_as(Role.TESTER)
    response = start(client, csrf, public_target, {"active": True})
    assert response.status_code == 400
    assert "lab targets" in response.json()["detail"]


def test_active_scan_refused_when_zap_is_not_configured(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "zap_url", "")
    login_as(Role.TESTER)
    response = start(client, csrf, lab, {"active": True})
    assert response.status_code == 400
    assert "not configured" in response.json()["detail"]


@pytest.mark.parametrize("options", [{"timeout_s": 0}, {"zap_active_scan_minutes": 61}, {"max_pages": 5}])
def test_invalid_security_options(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, options: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    assert start(client, csrf, lab, options).status_code == 422


# ---------------------------------------------------------------- findings


@pytest.fixture
def findings(db_session: Session, lab: Target) -> dict[str, Finding]:
    scan = Scan(target_id=lab.id, started_by=lab.created_by, type=ScanType.SECURITY, status=ScanStatus.COMPLETED, config={})
    db_session.add(scan)
    db_session.flush()

    def make(title: str, severity: Severity, status: FindingStatus, cwe: str, source: str = "sentinelqa") -> Finding:
        return Finding(
            scan_id=scan.id, source=source, title=title, category="test", severity=severity,
            confidence=Confidence.HIGH, status=status, url="http://juice-shop:3000/", evidence={"proof": title},
            reproduction_steps="1. curl ...", remediation="Fix it", verification_guidance="Check it", cwe=cwe,
            owasp_category="A05:2021-Security Misconfiguration",
        )

    created = {
        "low": make("Missing nosniff", Severity.LOW, FindingStatus.CONFIRMED, "CWE-693"),
        "high": make("SQL Injection", Severity.HIGH, FindingStatus.SUSPECTED, "CWE-89", "zap"),
        "info": make("robots.txt hidden paths", Severity.INFO, FindingStatus.INFORMATIONAL, "CWE-200"),
        "medium": make("Missing CSP", Severity.MEDIUM, FindingStatus.CONFIRMED, "CWE-693"),
    }
    db_session.add_all(created.values())
    db_session.commit()
    return created


def test_findings_are_sorted_by_severity(
    client: TestClient, login_as: Callable[[Role], User], findings: dict[str, Finding]
) -> None:
    login_as(Role.VIEWER)
    titles = [f["title"] for f in client.get("/api/findings").json()]
    assert titles == ["SQL Injection", "Missing CSP", "Missing nosniff", "robots.txt hidden paths"]


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"severity": "high"}, ["SQL Injection"]),
        ({"status": "confirmed"}, ["Missing CSP", "Missing nosniff"]),
        ({"source": "zap"}, ["SQL Injection"]),
        ({"q": "csp"}, ["Missing CSP"]),
        ({"q": "CWE-89"}, ["SQL Injection"]),
        ({"q": "' OR 1=1 --"}, []),  # treated as plain text
    ],
)
def test_findings_filters(
    client: TestClient,
    login_as: Callable[[Role], User],
    findings: dict[str, Finding],
    params: dict[str, str],
    expected: list[str],
) -> None:
    login_as(Role.VIEWER)
    assert [f["title"] for f in client.get("/api/findings", params=params).json()] == expected


def test_finding_detail_has_evidence_and_guidance(
    client: TestClient, login_as: Callable[[Role], User], findings: dict[str, Finding]
) -> None:
    login_as(Role.TESTER)
    body = client.get(f"/api/findings/{findings['high'].id}").json()
    assert body["evidence"] == {"proof": "SQL Injection"}
    assert body["cwe"] == "CWE-89"
    assert body["reproduction_steps"] and body["remediation"] and body["verification_guidance"]
    assert body["details_hidden"] is False
    assert client.get(f"/api/findings/{uuid.uuid4()}").status_code == 404


def test_viewers_see_results_but_not_attack_details(
    client: TestClient, login_as: Callable[[Role], User], findings: dict[str, Finding]
) -> None:
    login_as(Role.VIEWER)
    detail = client.get(f"/api/findings/{findings['high'].id}").json()
    listed = client.get("/api/findings").json()
    for body in [detail, *listed]:
        assert body["details_hidden"] is True
        assert body["evidence"] == {}
        assert body["reproduction_steps"] is None and body["verification_guidance"] is None
    # what was found, how serious it is and how to fix it stay visible
    assert detail["title"] == "SQL Injection" and detail["severity"] == "high" and detail["remediation"] == "Fix it"


def test_tester_confirms_a_suspected_finding_and_it_is_audited(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, findings: dict[str, Finding], db_session: Session
) -> None:
    tester = login_as(Role.TESTER)
    response = client.patch(
        f"/api/findings/{findings['high'].id}",
        json={"status": "confirmed", "note": "Reproduced with ' in the q parameter: SQLITE_ERROR in response"},
        headers=csrf(client),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "confirmed"
    assert body["verified_by"] == str(tester.id)
    assert body["verified_at"] is not None

    entry = db_session.scalars(select(AuditLog).where(AuditLog.action == "finding.status_changed")).one()
    assert entry.details["from"] == "suspected" and entry.details["to"] == "confirmed"
    assert "SQLITE_ERROR" in entry.details["note"]


def test_marking_false_positive_and_back(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, findings: dict[str, Finding]
) -> None:
    login_as(Role.TESTER)
    url = f"/api/findings/{findings['low'].id}"
    verdict = {"status": "false_positive", "note": "Header is set by the proxy"}
    marked = client.patch(url, json=verdict, headers=csrf(client))
    assert marked.json()["verified_at"] is not None
    reopened = client.patch(url, json={"status": "suspected"}, headers=csrf(client)).json()
    assert reopened["status"] == "suspected"
    assert reopened["verified_by"] is None


def test_viewer_cannot_change_findings(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, findings: dict[str, Finding]
) -> None:
    login_as(Role.VIEWER)
    body = {"status": "confirmed", "note": "Reproduced by hand"}
    response = client.patch(f"/api/findings/{findings['high'].id}", json=body, headers=csrf(client))
    assert response.status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        {"status": "fixed"},
        {"status": "confirmed", "note": "x" * 1001},
        {"severity": "low"},
        {"status": "confirmed"},  # a settling verdict without a note
        {"status": "false_positive", "note": "   ok "},  # too short once spaces are removed
    ],
)
def test_invalid_updates_are_rejected(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, findings: dict[str, Finding], body: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    assert client.patch(f"/api/findings/{findings['high'].id}", json=body, headers=csrf(client)).status_code == 422


def test_scan_detail_includes_finding_summary(
    client: TestClient, login_as: Callable[[Role], User], findings: dict[str, Finding]
) -> None:
    login_as(Role.VIEWER)
    summary = client.get(f"/api/scans/{findings['high'].scan_id}").json()["findings"]
    assert summary["total"] == 4
    assert summary["by_severity"] == {"critical": 0, "high": 1, "medium": 1, "low": 1, "info": 1}
    assert summary["by_status"] == {"suspected": 1, "confirmed": 2, "informational": 1, "false_positive": 0}

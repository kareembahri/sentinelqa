"""API and worker tests for scheduled scans."""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog, Job, Role, Scan, ScanStatus, ScanType, Schedule, ScheduleFrequency, Target, User
from worker.jobs import enqueue_due_schedules

Csrf = Callable[[TestClient], dict[str, str]]


@pytest.fixture
def lab(db_session: Session, create_user: Callable[..., User]) -> Target:
    owner = create_user(role=Role.ADMIN, email="owner@sentinelqa.io")
    juice = Target(name="Juice Shop", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=owner.id)
    db_session.add(juice)
    db_session.commit()
    return juice


@pytest.fixture
def public_site(db_session: Session, lab: Target) -> Target:
    site = Target(name="Public", base_url="http://public.sentinelqa.io/", host="public.sentinelqa.io", created_by=lab.created_by)
    db_session.add(site)
    db_session.commit()
    return site


def create(client: TestClient, csrf: Csrf, target: Target, **body: object):  # type: ignore[no-untyped-def]
    payload = {"target_id": str(target.id), "type": "crawl", "frequency": "weekly", **body}
    return client.post("/api/schedules", json=payload, headers=csrf(client))


def test_tester_creates_a_weekly_schedule(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, db_session: Session
) -> None:
    tester = login_as(Role.TESTER)
    response = create(client, csrf, lab)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["target_name"] == "Juice Shop" and body["frequency"] == "weekly" and body["enabled"] is True
    assert body["options"]["max_pages"] == 150  # the same defaults as a scan started by hand
    schedule = db_session.scalars(select(Schedule)).one()
    assert schedule.created_by == tester.id
    assert db_session.scalars(select(AuditLog.action)).all()[-1] == "schedule.created"
    assert [item["id"] for item in client.get("/api/schedules").json()] == [body["id"]]


def test_same_safety_rules_as_a_scan_started_by_hand(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, public_site: Target
) -> None:
    login_as(Role.TESTER)
    attack = create(client, csrf, public_site, type="security", options={"active": True})
    assert attack.status_code == 400 and "lab targets" in attack.json()["detail"]
    accounts = create(client, csrf, public_site, type="qa", options={"profile": "juice_shop"})
    assert accounts.status_code == 400
    assert create(client, csrf, public_site, options={"max_pages": 100000}).status_code == 422
    assert create(client, csrf, public_site, frequency="hourly").status_code == 422
    assert create(client, csrf, public_site, type="full").status_code == 400


def test_viewers_can_read_but_not_change_schedules(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target
) -> None:
    login_as(Role.VIEWER)
    assert client.get("/api/schedules").status_code == 200
    assert create(client, csrf, lab).status_code == 403


def test_pause_resume_and_delete(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, db_session: Session
) -> None:
    login_as(Role.TESTER)
    schedule_id = create(client, csrf, lab).json()["id"]
    paused = client.patch(f"/api/schedules/{schedule_id}", json={"enabled": False}, headers=csrf(client))
    assert paused.status_code == 200 and paused.json()["enabled"] is False
    assert client.delete(f"/api/schedules/{schedule_id}", headers=csrf(client)).status_code == 204
    assert db_session.scalars(select(Schedule)).all() == []
    assert client.delete(f"/api/schedules/{uuid.uuid4()}", headers=csrf(client)).status_code == 404


# ---------------------------------------------------------------- the worker side


def add_schedule(db: Session, target: Target, **fields: object) -> Schedule:
    values: dict[str, object] = {
        "target_id": target.id, "created_by": target.created_by, "type": ScanType.CRAWL, "options": {"max_pages": 5},
        "frequency": ScheduleFrequency.DAILY, "enabled": True, "next_run_at": datetime.now(UTC) - timedelta(minutes=1),
    }
    values.update(fields)
    schedule = Schedule(**values)
    db.add(schedule)
    db.commit()
    return schedule


def test_due_schedule_queues_a_scan_and_moves_to_the_next_day(db_session: Session, lab: Target) -> None:
    schedule = add_schedule(db_session, lab)
    now = datetime.now(UTC)
    assert enqueue_due_schedules(db_session, get_settings(), now) == 1

    scan = db_session.scalars(select(Scan)).one()
    assert scan.status == ScanStatus.QUEUED and scan.started_by == lab.created_by
    assert scan.config == {"max_pages": 5}
    assert db_session.scalars(select(Job)).one().scan_id == scan.id
    db_session.refresh(schedule)
    assert schedule.last_scan_id == scan.id and schedule.last_error is None
    assert abs((schedule.next_run_at.replace(tzinfo=UTC) - (now + timedelta(days=1))).total_seconds()) < 1

    assert enqueue_due_schedules(db_session, get_settings(), now) == 0  # not due again until tomorrow


def test_paused_and_future_schedules_wait(db_session: Session, lab: Target) -> None:
    add_schedule(db_session, lab, enabled=False)
    add_schedule(db_session, lab, next_run_at=datetime.now(UTC) + timedelta(hours=3))
    assert enqueue_due_schedules(db_session, get_settings()) == 0


def test_a_schedule_that_breaks_the_rules_is_skipped_with_a_reason(
    db_session: Session, lab: Target, public_site: Target
) -> None:
    attack = add_schedule(db_session, public_site, type=ScanType.SECURITY, options={"active": True})
    assert enqueue_due_schedules(db_session, get_settings()) == 0
    db_session.refresh(attack)
    assert "lab targets" in (attack.last_error or "")
    assert db_session.scalars(select(Scan)).all() == []


def test_no_second_scan_while_the_previous_one_still_runs(db_session: Session, lab: Target) -> None:
    schedule = add_schedule(db_session, lab)
    assert enqueue_due_schedules(db_session, get_settings()) == 1
    schedule.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.commit()
    assert enqueue_due_schedules(db_session, get_settings()) == 0
    db_session.refresh(schedule)
    assert "still running" in (schedule.last_error or "")


def test_schedule_stops_when_its_creator_loses_the_right_to_scan(db_session: Session, lab: Target) -> None:
    schedule = add_schedule(db_session, lab)
    creator = db_session.get(User, lab.created_by)
    assert creator is not None
    creator.role = Role.VIEWER
    db_session.commit()
    assert enqueue_due_schedules(db_session, get_settings()) == 0
    db_session.refresh(schedule)
    assert "can no longer start scans" in (schedule.last_error or "")

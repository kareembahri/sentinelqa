"""Scheduled scans: the worker starts a scan by itself every day or every week.

The same rules apply as for a scan started by hand: the target must pass the target
guard, state-changing QA tests and active attacks only run on lab targets, and the
schedule's options are validated like a normal scan's. The worker checks all of this
again every time it starts a scheduled scan.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select

from app.api.scans import check_scan_allowed
from app.audit import client_ip, record
from app.config import get_settings
from app.models import Schedule, Target
from app.schemas import ScheduleCreate, ScheduleOut, ScheduleUpdate
from app.security.deps import CSRF_DOC, DbSession, TesterUser, ViewerUser
from app.security.target_guard import TargetValidationError, validate_target

router = APIRouter(prefix="/schedules", tags=["schedules"])

MAX_SCHEDULES = 20


def _out(schedule: Schedule, names: dict[uuid.UUID, str]) -> ScheduleOut:
    out = ScheduleOut.model_validate(schedule)
    out.target_name = names.get(schedule.target_id, "")
    return out


def _get(db: DbSession, schedule_id: uuid.UUID) -> Schedule:
    schedule = db.get(Schedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    return schedule


@router.get("", response_model=list[ScheduleOut])
def list_schedules(_: ViewerUser, db: DbSession) -> list[ScheduleOut]:
    names = dict(db.execute(select(Target.id, Target.name)).tuples().all())
    return [_out(item, names) for item in db.scalars(select(Schedule).order_by(Schedule.next_run_at))]


@router.post("", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED, dependencies=[CSRF_DOC])
def create_schedule(request: Request, payload: ScheduleCreate, actor: TesterUser, db: DbSession) -> ScheduleOut:
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    check_scan_allowed(target, payload.type, payload.options)
    try:
        validate_target(target.base_url, get_settings(), is_lab=target.is_lab)
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
    if (db.scalar(select(func.count()).select_from(Schedule)) or 0) >= MAX_SCHEDULES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=f"There are already {MAX_SCHEDULES} schedules. Remove one first."
        )

    schedule = Schedule(
        target_id=target.id, created_by=actor.id, type=payload.type, options=payload.options,
        frequency=payload.frequency, enabled=True,
        next_run_at=datetime.now(UTC),  # the first scan starts within a minute, then on the schedule
    )
    db.add(schedule)
    db.flush()
    record(
        db, "schedule.created", user_id=actor.id, object_type="schedule", object_id=str(schedule.id),
        ip=client_ip(request),
        details={"target_id": str(target.id), "type": payload.type.value, "frequency": payload.frequency.value},
    )
    db.commit()
    return _out(schedule, {target.id: target.name})


@router.patch("/{schedule_id}", response_model=ScheduleOut, dependencies=[CSRF_DOC])
def update_schedule(
    schedule_id: uuid.UUID, payload: ScheduleUpdate, request: Request, actor: TesterUser, db: DbSession
) -> ScheduleOut:
    schedule = _get(db, schedule_id)
    if payload.enabled != schedule.enabled:
        schedule.enabled = payload.enabled
        record(
            db, "schedule.resumed" if payload.enabled else "schedule.paused", user_id=actor.id,
            object_type="schedule", object_id=str(schedule.id), ip=client_ip(request),
        )
        db.commit()
    target = db.get(Target, schedule.target_id)
    return _out(schedule, {schedule.target_id: target.name} if target else {})


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[CSRF_DOC])
def delete_schedule(schedule_id: uuid.UUID, request: Request, actor: TesterUser, db: DbSession) -> Response:
    schedule = _get(db, schedule_id)
    record(
        db, "schedule.deleted", user_id=actor.id, object_type="schedule", object_id=str(schedule.id),
        ip=client_ip(request), details={"target_id": str(schedule.target_id), "type": schedule.type.value},
    )
    db.delete(schedule)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

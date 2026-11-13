"""API tests for asking for an account (self-registration with admin approval)."""

from collections.abc import Callable

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog, Role, User
from tests.conftest import DEFAULT_PASSWORD

Csrf = Callable[[TestClient], dict[str, str]]
NEW = {"display_name": "Sara Haddad", "email": "Sara@SentinelQA.io", "password": DEFAULT_PASSWORD}


def register(client: TestClient, csrf: Csrf, body: dict[str, object] = NEW) -> httpx.Response:
    return client.post("/api/auth/register", json=body, headers=csrf(client))


def test_new_accounts_start_switched_off_as_viewers(client: TestClient, csrf: Csrf, db_session: Session) -> None:
    response = register(client, csrf)
    assert response.status_code == 202
    assert "administrator" in response.json()["detail"]

    user = db_session.scalars(select(User).where(User.email == "sara@sentinelqa.io")).one()
    assert user.role == Role.VIEWER
    assert user.is_active is False
    assert user.display_name == "Sara Haddad"
    assert user.password_hash != DEFAULT_PASSWORD  # stored as a hash
    assert db_session.scalars(select(AuditLog.action)).all() == ["user.registration_requested"]


def test_cannot_log_in_until_an_admin_approves(
    client: TestClient, csrf: Csrf, login: Callable[..., httpx.Response], create_user: Callable[..., User],
    new_client: Callable[[], TestClient], db_session: Session,
) -> None:
    register(client, csrf)
    waiting = login(client, "sara@sentinelqa.io")
    assert waiting.status_code == 403
    assert "not active yet" in waiting.json()["detail"]

    admin_browser = new_client()
    admin = create_user(role=Role.ADMIN)
    assert login(admin_browser, admin.email).status_code == 200
    sara = db_session.scalars(select(User).where(User.email == "sara@sentinelqa.io")).one()
    approved = admin_browser.patch(f"/api/users/{sara.id}", json={"is_active": True}, headers=csrf(admin_browser))
    assert approved.status_code == 200

    assert login(client, "sara@sentinelqa.io").status_code == 200
    assert client.get("/api/auth/me").json()["role"] == "viewer"


def test_same_answer_for_an_email_that_already_exists(
    client: TestClient, csrf: Csrf, create_user: Callable[..., User], db_session: Session
) -> None:
    existing = create_user(role=Role.ADMIN, email="taken@sentinelqa.io")
    first = register(client, csrf, {**NEW, "email": "taken@sentinelqa.io"})
    second = register(client, csrf, {**NEW, "email": "new@sentinelqa.io"})
    assert first.status_code == second.status_code == 202
    assert first.json() == second.json()  # nobody can use the form to find out who has an account
    db_session.refresh(existing)
    assert existing.role == Role.ADMIN and existing.is_active  # the existing account is untouched


def test_nobody_can_register_with_more_rights(client: TestClient, csrf: Csrf) -> None:
    for extra in ({"role": "admin"}, {"is_active": True}):
        assert register(client, csrf, {**NEW, **extra}).status_code == 422


def test_bad_requests_are_rejected(client: TestClient, csrf: Csrf) -> None:
    assert register(client, csrf, {**NEW, "password": "short"}).status_code == 422
    assert register(client, csrf, {**NEW, "display_name": "  "}).status_code == 422
    assert register(client, csrf, {**NEW, "email": "not-an-email"}).status_code == 422


def test_registration_is_rate_limited(client: TestClient, csrf: Csrf) -> None:
    codes = [register(client, csrf, {**NEW, "email": f"u{i}@sentinelqa.io"}).status_code for i in range(6)]
    assert codes == [202] * 5 + [429]

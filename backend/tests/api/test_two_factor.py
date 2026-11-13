"""API tests for two-factor login: setup, the two login steps, recovery codes and admin reset."""

from collections.abc import Callable

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog, Role, User
from app.security import totp
from app.security.tokens import SESSION_COOKIE
from tests.conftest import DEFAULT_PASSWORD

Csrf = Callable[[TestClient], dict[str, str]]


def code(secret: str, ahead: int = 0) -> str:
    return totp.code_at_step(secret, totp.current_step() + ahead)


def turn_on(client: TestClient, csrf: Csrf) -> tuple[str, list[str]]:
    setup = client.post("/api/auth/2fa/setup", headers=csrf(client))
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/SentinelQA")
    enabled = client.post("/api/auth/2fa/enable", json={"code": code(secret)}, headers=csrf(client))
    assert enabled.status_code == 200, enabled.text
    return secret, enabled.json()["recovery_codes"]


def test_setup_needs_a_working_code_before_it_counts(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, db_session: Session
) -> None:
    user = login_as(Role.TESTER)
    client.post("/api/auth/2fa/setup", headers=csrf(client))
    wrong = client.post("/api/auth/2fa/enable", json={"code": "000000"}, headers=csrf(client))
    assert wrong.status_code == 400
    db_session.refresh(user)
    assert user.totp_enabled is False


def test_after_turning_it_on_the_password_alone_is_not_enough(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, login: Callable[..., httpx.Response],
    new_client: Callable[[], TestClient], db_session: Session,
) -> None:
    user = login_as(Role.TESTER)
    secret, recovery = turn_on(client, csrf)
    assert len(recovery) == 10
    assert client.get("/api/auth/me").json()["totp_enabled"] is True  # this session stays logged in

    browser = new_client()
    first = login(browser, user.email)
    assert first.status_code == 200
    assert first.json()["two_factor_required"] is True
    assert SESSION_COOKIE not in first.headers.get("set-cookie", "")  # no session yet
    assert browser.get("/api/auth/me").status_code == 401

    challenge = first.json()["challenge"]
    wrong = browser.post("/api/auth/login/2fa", json={"challenge": challenge, "code": "000000"}, headers={"X-CSRF-Token": browser.cookies.get("sqa_csrf") or ""})
    assert wrong.status_code == 401
    second = browser.post(
        "/api/auth/login/2fa", json={"challenge": challenge, "code": code(secret, ahead=1)},
        headers={"X-CSRF-Token": browser.cookies.get("sqa_csrf") or ""},
    )
    assert second.status_code == 200, second.text
    assert browser.get("/api/auth/me").json()["email"] == user.email
    actions = db_session.scalars(select(AuditLog.action).order_by(AuditLog.id)).all()
    assert "auth.two_factor.enabled" in actions and actions[-1] == "auth.login.success"


def test_a_recovery_code_works_once(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, login: Callable[..., httpx.Response],
    new_client: Callable[[], TestClient],
) -> None:
    user = login_as(Role.TESTER)
    _, recovery = turn_on(client, csrf)
    for expected in (200, 401):
        browser = new_client()
        challenge = login(browser, user.email).json()["challenge"]
        response = browser.post(
            "/api/auth/login/2fa", json={"challenge": challenge, "code": recovery[0]},
            headers={"X-CSRF-Token": browser.cookies.get("sqa_csrf") or ""},
        )
        assert response.status_code == expected


def test_a_challenge_is_not_a_session_and_a_session_is_not_a_challenge(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, login: Callable[..., httpx.Response],
    new_client: Callable[[], TestClient],
) -> None:
    user = login_as(Role.TESTER)
    turn_on(client, csrf)
    browser = new_client()
    challenge = login(browser, user.email).json()["challenge"]
    browser.cookies.set(SESSION_COOKIE, challenge)
    assert browser.get("/api/auth/me").status_code == 401
    session_token = client.cookies.get(SESSION_COOKIE) or ""
    reused = browser.post(
        "/api/auth/login/2fa", json={"challenge": session_token, "code": "123456"},
        headers={"X-CSRF-Token": browser.cookies.get("sqa_csrf") or ""},
    )
    assert reused.status_code == 401


def test_five_wrong_codes_lock_the_account(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, login: Callable[..., httpx.Response],
    new_client: Callable[[], TestClient], db_session: Session,
) -> None:
    user = login_as(Role.TESTER)
    turn_on(client, csrf)
    browser = new_client()
    challenge = login(browser, user.email).json()["challenge"]
    headers = {"X-CSRF-Token": browser.cookies.get("sqa_csrf") or ""}
    for _ in range(5):
        browser.post("/api/auth/login/2fa", json={"challenge": challenge, "code": "000000"}, headers=headers)
    db_session.refresh(user)
    assert user.locked_until is not None


def test_turning_it_off_needs_password_and_code(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, db_session: Session
) -> None:
    user = login_as(Role.TESTER)
    _, recovery = turn_on(client, csrf)
    refused = client.post("/api/auth/2fa/disable", json={"password": "Wrong-password-1", "code": recovery[0]}, headers=csrf(client))
    assert refused.status_code == 400
    done = client.post("/api/auth/2fa/disable", json={"password": DEFAULT_PASSWORD, "code": recovery[1]}, headers=csrf(client))
    assert done.status_code == 204
    db_session.refresh(user)
    assert user.totp_enabled is False and user.totp_secret is None and user.recovery_codes is None


def test_admin_can_reset_two_factor_for_a_lost_phone(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, create_user: Callable[..., User],
    new_client: Callable[[], TestClient], login: Callable[..., httpx.Response], db_session: Session,
) -> None:
    user = login_as(Role.TESTER)
    turn_on(client, csrf)
    admin = create_user(role=Role.ADMIN)
    admin_browser = new_client()
    login(admin_browser, admin.email)
    reset = admin_browser.patch(f"/api/users/{user.id}", json={"reset_two_factor": True}, headers={"X-CSRF-Token": admin_browser.cookies.get("sqa_csrf") or ""})
    assert reset.status_code == 200 and reset.json()["totp_enabled"] is False
    assert client.get("/api/auth/me").status_code == 401  # old sessions end
    assert login(new_client(), user.email).json()["email"] == user.email  # the password works again

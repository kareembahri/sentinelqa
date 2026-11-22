"""Every API address is checked automatically: login, CSRF and roles.

ROUTES lists each endpoint with who may use it. A test fails if the app has an
endpoint missing from this list, so a new endpoint cannot be added without
deciding (and testing) who is allowed to call it.
"""

import re
import uuid
from collections.abc import Callable

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.main import app
from app.models import Role, User

PUBLIC, LOGGED_IN, VIEWER, TESTER, ADMIN = "public", "logged_in", "viewer", "tester", "admin"

ROUTES: dict[tuple[str, str], str] = {
    ("GET", "/api/health"): PUBLIC,
    ("GET", "/api/auth/csrf"): PUBLIC,
    ("POST", "/api/auth/login"): PUBLIC,
    ("POST", "/api/auth/register"): PUBLIC,
    ("POST", "/api/auth/login/2fa"): PUBLIC,
    ("POST", "/api/auth/2fa/setup"): LOGGED_IN,
    ("POST", "/api/auth/2fa/enable"): LOGGED_IN,
    ("POST", "/api/auth/2fa/disable"): LOGGED_IN,
    ("POST", "/api/auth/logout"): LOGGED_IN,
    ("GET", "/api/auth/me"): LOGGED_IN,
    ("PATCH", "/api/auth/me"): LOGGED_IN,
    ("GET", "/api/ai/status"): VIEWER,
    ("GET", "/api/ai/insights"): VIEWER,
    ("POST", "/api/ai/findings/{finding_id}/explanation"): TESTER,
    ("POST", "/api/ai/scans/{scan_id}/summary"): TESTER,
    ("GET", "/api/audit"): ADMIN,
    ("GET", "/api/findings"): VIEWER,
    ("GET", "/api/findings/{finding_id}"): VIEWER,
    ("PATCH", "/api/findings/{finding_id}"): TESTER,
    ("GET", "/api/reports/schema"): VIEWER,
    ("GET", "/api/reports/scans/{scan_id}"): TESTER,
    ("GET", "/api/reports/targets/{target_id}"): TESTER,
    ("GET", "/api/scans"): VIEWER,
    ("POST", "/api/scans"): TESTER,
    ("GET", "/api/scans/{scan_id}"): VIEWER,
    ("POST", "/api/scans/{scan_id}/cancel"): TESTER,
    ("GET", "/api/scans/{scan_id}/pages"): VIEWER,
    ("GET", "/api/scans/{scan_id}/links"): VIEWER,
    ("GET", "/api/scans/{scan_id}/compare"): VIEWER,
    ("GET", "/api/scans/{scan_id}/tests"): VIEWER,
    ("GET", "/api/scans/{scan_id}/tests/{result_id}/screenshot"): VIEWER,
    ("GET", "/api/scans/{scan_id}/tests/{result_id}/video"): VIEWER,
    ("GET", "/api/stats/overview"): VIEWER,
    ("GET", "/api/stats/scores"): VIEWER,
    ("GET", "/api/stats/activity"): VIEWER,
    ("GET", "/api/schedules"): VIEWER,
    ("POST", "/api/schedules"): TESTER,
    ("PATCH", "/api/schedules/{schedule_id}"): TESTER,
    ("DELETE", "/api/schedules/{schedule_id}"): TESTER,
    ("GET", "/api/targets"): VIEWER,
    ("POST", "/api/targets"): TESTER,
    ("GET", "/api/targets/{target_id}"): VIEWER,
    ("PATCH", "/api/targets/{target_id}"): TESTER,
    ("DELETE", "/api/targets/{target_id}"): ADMIN,
    ("GET", "/api/users"): ADMIN,
    ("POST", "/api/users"): ADMIN,
    ("PATCH", "/api/users/{user_id}"): ADMIN,
}
UNSAFE = {"POST", "PATCH", "PUT", "DELETE"}
ROLE_BELOW = {TESTER: Role.VIEWER, ADMIN: Role.TESTER}


def app_routes() -> set[tuple[str, str]]:
    """Every /api endpoint, read from the OpenAPI document (works across FastAPI versions)."""
    paths = app.openapi()["paths"]
    return {
        (method.upper(), path)
        for path, operations in paths.items()
        if path.startswith("/api/")
        for method in operations
        if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}
    }


def test_no_endpoint_is_hidden_from_the_openapi_document() -> None:
    """app_routes() relies on the OpenAPI document, so no /api route may be left out of it."""
    hidden = [
        route.path for route in app.routes
        if isinstance(route, APIRoute) and route.path.startswith("/api/") and not route.include_in_schema
    ]
    assert hidden == []


def concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", lambda _: str(uuid.uuid4()), path)


def call(client: TestClient, method: str, path: str, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    body = {} if method in UNSAFE else None
    return client.request(method, concrete(path), json=body, headers=headers or {})


def test_every_endpoint_has_a_declared_access_rule() -> None:
    actual = app_routes()
    assert actual - set(ROUTES) == set(), "New endpoint(s): add them to ROUTES with who may call them"
    assert set(ROUTES) - actual == set(), "ROUTES lists endpoints that no longer exist"


@pytest.mark.parametrize(("method", "path"), [key for key, rule in ROUTES.items() if rule != PUBLIC])
def test_logged_out_visitors_get_401(
    client: TestClient, csrf: Callable[[TestClient], dict[str, str]], method: str, path: str
) -> None:
    headers = csrf(client) if method in UNSAFE else None  # pass the CSRF check, so only login is tested
    assert call(client, method, path, headers).status_code == 401


@pytest.mark.parametrize(("method", "path"), [key for key in ROUTES if key[0] in UNSAFE])
def test_every_change_needs_a_csrf_token_even_for_admins(
    client: TestClient, login_as: Callable[[Role], User], method: str, path: str
) -> None:
    login_as(Role.ADMIN)
    response = call(client, method, path)
    assert response.status_code == 403
    assert "CSRF" in response.json()["detail"]


@pytest.mark.parametrize(("method", "path"), [key for key, rule in ROUTES.items() if rule in ROLE_BELOW])
def test_a_lower_role_is_refused(
    client: TestClient, login_as: Callable[[Role], User], csrf: Callable[[TestClient], dict[str, str]],
    method: str, path: str,
) -> None:
    login_as(ROLE_BELOW[ROUTES[(method, path)]])
    headers = csrf(client) if method in UNSAFE else None
    assert call(client, method, path, headers).status_code == 403


def test_starting_scans_is_rate_limited(
    client: TestClient, login_as: Callable[[Role], User], csrf: Callable[[TestClient], dict[str, str]]
) -> None:
    login_as(Role.TESTER)
    headers = csrf(client)
    codes = [
        client.post("/api/scans", json={"target_id": str(uuid.uuid4()), "type": "crawl"}, headers=headers).status_code
        for _ in range(11)
    ]
    assert codes[:10] == [404] * 10  # unknown target, but each attempt counts
    assert codes[10] == 429

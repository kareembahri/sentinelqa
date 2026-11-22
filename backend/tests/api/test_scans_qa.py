"""API tests for QA scans, test results and failure screenshots."""

import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Role, Scan, ScanStatus, ScanType, Target, TestCase, TestKind, TestOutcome, TestResult, User

Csrf = Callable[[TestClient], dict[str, str]]
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 32


@pytest.fixture
def lab(db_session: Session, create_user: Callable[..., User]) -> Target:
    owner = create_user(role=Role.ADMIN, email="lab-owner@sentinelqa.io")
    target = Target(name="Juice Shop", base_url="http://juice-shop:3000/", host="juice-shop", is_lab=True, created_by=owner.id)
    db_session.add(target)
    db_session.commit()
    return target


@pytest.fixture
def public_target(db_session: Session, create_user: Callable[..., User]) -> Target:
    owner = create_user(role=Role.ADMIN, email="public-owner@sentinelqa.io")
    target = Target(
        name="Public site", base_url="https://public.sentinelqa.io/", host="public.sentinelqa.io", is_lab=False,
        created_by=owner.id,
    )
    db_session.add(target)
    db_session.commit()
    return target


def start(client: TestClient, csrf: Csrf, target: Target, options: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
    body = {"target_id": str(target.id), "type": "qa", "options": options or {}}
    return client.post("/api/scans", json=body, headers=csrf(client))


def test_qa_scan_is_queued_with_defaults(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target
) -> None:
    login_as(Role.TESTER)
    response = start(client, csrf, lab)
    assert response.status_code == 202, response.text
    assert response.json()["type"] == "qa"
    assert response.json()["config"] == {"profile": "generic", "max_duration_s": 900, "timeout_s": 15}


def test_juice_shop_profile_allowed_on_lab_targets_only(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, public_target: Target
) -> None:
    login_as(Role.TESTER)
    assert start(client, csrf, lab, {"profile": "juice_shop"}).status_code == 202
    refused = start(client, csrf, public_target, {"profile": "juice_shop"})
    assert refused.status_code == 400
    assert "lab targets" in refused.json()["detail"]
    assert start(client, csrf, public_target, {"profile": "generic"}).status_code == 202


@pytest.mark.parametrize(
    "options",
    [
        {"profile": "everything"},
        {"timeout_s": 0},
        {"timeout_s": 61},
        {"max_duration_s": 59},
        {"max_pages": 10},  # a crawl option is not valid for a QA scan
    ],
)
def test_invalid_qa_options_are_rejected(
    client: TestClient, login_as: Callable[[Role], User], csrf: Csrf, lab: Target, options: dict[str, object]
) -> None:
    login_as(Role.TESTER)
    response = start(client, csrf, lab, options)
    assert response.status_code == 422
    assert "Invalid options for a qa scan" in response.text


@pytest.fixture
def finished_qa_scan(db_session: Session, lab: Target) -> tuple[Scan, TestResult, TestResult]:
    scan = Scan(target_id=lab.id, started_by=lab.created_by, type=ScanType.QA, status=ScanStatus.COMPLETED, config={})
    db_session.add(scan)
    db_session.flush()
    login = TestCase(key="juice_shop.test_login.test_wrong", module="login", kind=TestKind.NEGATIVE, description="Wrong password")
    search = TestCase(key="juice_shop.test_search.test_apple", module="search", kind=TestKind.POSITIVE, description="Search")
    db_session.add_all([login, search])
    db_session.flush()
    failed = TestResult(
        scan_id=scan.id, test_case_id=login.id, outcome=TestOutcome.FAILED, duration_ms=900,
        failure_message="expected error", screenshot_path=f"{scan.id}/wrong.png", diagnostics={"page_errors": []},
    )
    passed = TestResult(scan_id=scan.id, test_case_id=search.id, outcome=TestOutcome.PASSED, duration_ms=400, diagnostics={})
    db_session.add_all([failed, passed])
    db_session.commit()
    folder = Path(get_settings().artifacts_dir) / str(scan.id)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "wrong.png").write_bytes(PNG)
    return scan, failed, passed


def test_results_list_summary_and_filter(
    client: TestClient, login_as: Callable[[Role], User], finished_qa_scan: tuple[Scan, TestResult, TestResult]
) -> None:
    scan, failed, _ = finished_qa_scan
    login_as(Role.VIEWER)
    results = client.get(f"/api/scans/{scan.id}/tests").json()
    assert [r["module"] for r in results] == ["login", "search"]
    assert results[0]["kind"] == "negative"
    assert results[0]["has_screenshot"] is True
    assert "screenshot_path" not in results[0]  # file system paths are not exposed

    only_failed = client.get(f"/api/scans/{scan.id}/tests", params={"outcome": "failed"}).json()
    assert [r["id"] for r in only_failed] == [str(failed.id)]
    tests = client.get(f"/api/scans/{scan.id}").json()["tests"]
    assert tests == {"total": 2, "passed": 1, "failed": 1, "skipped": 0, "error": 0}


def test_screenshot_is_served_as_png(
    client: TestClient, login_as: Callable[[Role], User], finished_qa_scan: tuple[Scan, TestResult, TestResult]
) -> None:
    scan, failed, _ = finished_qa_scan
    login_as(Role.VIEWER)
    response = client.get(f"/api/scans/{scan.id}/tests/{failed.id}/screenshot")
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/png"
    assert response.content == PNG


def test_screenshot_requires_login(client: TestClient, finished_qa_scan: tuple[Scan, TestResult, TestResult]) -> None:
    scan, failed, _ = finished_qa_scan
    assert client.get(f"/api/scans/{scan.id}/tests/{failed.id}/screenshot").status_code == 401


@pytest.mark.parametrize(
    "stored_path",
    [
        "../../../etc/passwd",
        "{scan}/../../etc/hostname",
        "{other}/wrong.png",  # another scan's folder
        "{scan}/notes.txt",  # not a PNG
        "{scan}/missing.png",
        "/etc/passwd",
    ],
)
def test_screenshot_paths_cannot_escape_the_scan_folder(
    client: TestClient,
    login_as: Callable[[Role], User],
    db_session: Session,
    finished_qa_scan: tuple[Scan, TestResult, TestResult],
    stored_path: str,
) -> None:
    scan, failed, _ = finished_qa_scan
    other = uuid.uuid4()
    (Path(get_settings().artifacts_dir) / str(scan.id) / "notes.txt").write_text("secret")
    (Path(get_settings().artifacts_dir) / str(other)).mkdir(exist_ok=True)
    (Path(get_settings().artifacts_dir) / str(other) / "wrong.png").write_bytes(PNG)
    failed.screenshot_path = stored_path.format(scan=scan.id, other=other)
    db_session.commit()

    login_as(Role.VIEWER)
    assert client.get(f"/api/scans/{scan.id}/tests/{failed.id}/screenshot").status_code == 404


def test_screenshot_of_another_scan_or_without_file_is_404(
    client: TestClient, login_as: Callable[[Role], User], finished_qa_scan: tuple[Scan, TestResult, TestResult]
) -> None:
    scan, failed, passed = finished_qa_scan
    login_as(Role.VIEWER)
    assert client.get(f"/api/scans/{uuid.uuid4()}/tests/{failed.id}/screenshot").status_code == 404
    assert client.get(f"/api/scans/{scan.id}/tests/{passed.id}/screenshot").status_code == 404
    assert client.get(f"/api/scans/{scan.id}/tests/{uuid.uuid4()}/screenshot").status_code == 404


def test_failure_video_is_served_and_paths_are_checked(
    client: TestClient, login_as: Callable[[Role], User], finished_qa_scan: tuple[Scan, TestResult, TestResult], db_session: Session,
) -> None:
    scan, failed, passed = finished_qa_scan
    folder = Path(get_settings().artifacts_dir) / str(scan.id)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "failed.webm").write_bytes(b"WEBM")
    failed.video_path = f"{scan.id}/failed.webm"
    passed.video_path = f"{scan.id}/../../escape.webm"
    db_session.commit()
    login_as(Role.VIEWER)
    response = client.get(f"/api/scans/{scan.id}/tests/{failed.id}/video")
    assert response.status_code == 200
    assert response.headers["content-type"] == "video/webm"
    assert client.get(f"/api/scans/{scan.id}/tests/{passed.id}/video").status_code == 404
    results = {r["id"]: r for r in client.get(f"/api/scans/{scan.id}/tests").json()}
    assert results[str(failed.id)]["has_video"] is True

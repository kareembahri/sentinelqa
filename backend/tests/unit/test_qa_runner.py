"""Unit tests for the QA runner. They start a REAL pytest subprocess against a tiny fake suite."""

import json
import time
from pathlib import Path

import pytest

from worker.qa.runner import QaRunRequest, build_command, run_suites

FAKE_SUITE = '''
import json, os, pathlib, time
import pytest

def test_passes(record_property):
    record_property("kind", "boundary")
    record_property("description", "A passing check")

def test_fails(record_property):
    record_property("screenshot", "shot.png")
    record_property("diagnostics", json.dumps({"console_errors": ["boom"]}))
    assert 1 == 2, "values differ"

def test_records_environment():
    folder = pathlib.Path(os.environ["SQA_ARTIFACTS_DIR"])
    (folder / "env.json").write_text(json.dumps(sorted(os.environ)))

@pytest.mark.skip(reason="not today")
def test_skipped():
    pass

def test_slow():
    time.sleep(float(os.environ.get("SQA_TIMEOUT_MS", "0")) / 1000)
'''


@pytest.fixture
def suites(tmp_path: Path) -> Path:
    root = tmp_path / "suites"
    (root / "generic").mkdir(parents=True)
    (root / "pytest.ini").write_text("[pytest]\njunit_family = xunit1\n")
    (root / "generic" / "test_fake_suite.py").write_text(FAKE_SUITE)
    return root


def request_for(tmp_path: Path, *, max_duration_s: float = 60, slow_ms: int = 0) -> QaRunRequest:
    return QaRunRequest(
        target_url="http://juice-shop:3000/",
        profile="generic",
        artifacts_dir=tmp_path / "artifacts" / "scan-1",
        max_duration_s=max_duration_s,
        action_timeout_ms=slow_ms,
    )


def test_command_is_an_argument_list_without_a_shell(tmp_path: Path) -> None:
    command = build_command(request_for(tmp_path), Path("/suites"), Path("/out/junit.xml"))
    assert command[1:3] == ["-m", "pytest"]
    assert "--junitxml=/out/junit.xml" in command
    assert command[-1] == "/suites/generic"


def test_real_run_reports_every_outcome(tmp_path: Path, suites: Path) -> None:
    result = run_suites(request_for(tmp_path), suites_dir=suites)
    assert result.exit_code == 1  # some tests failed: a normal result
    assert result.problem is None
    outcomes = {case.key.split(".")[-1]: case.outcome for case in result.cases}
    assert outcomes == {
        "test_passes": "passed",
        "test_fails": "failed",
        "test_records_environment": "passed",
        "test_skipped": "skipped",
        "test_slow": "passed",
    }
    passed = next(case for case in result.cases if case.key.endswith("test_passes"))
    assert passed.kind == "boundary" and passed.description == "A passing check"
    failed = next(case for case in result.cases if case.key.endswith("test_fails"))
    assert "values differ" in (failed.failure_message or "")
    assert failed.screenshot == "shot.png"
    assert failed.diagnostics == {"console_errors": ["boom"]}
    assert (tmp_path / "artifacts" / "scan-1" / "pytest-output.log").exists()


def test_test_process_does_not_receive_platform_secrets(
    tmp_path: Path, suites: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECRET_KEY", "super-secret-value-1234567890-abcdef")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db/sentinelqa")
    run_suites(request_for(tmp_path), suites_dir=suites)
    names = json.loads((tmp_path / "artifacts" / "scan-1" / "env.json").read_text())
    assert "SECRET_KEY" not in names
    assert "DATABASE_URL" not in names
    assert {"SQA_TARGET_URL", "SQA_ARTIFACTS_DIR", "SQA_TIMEOUT_MS"} <= set(names)


def test_time_limit_stops_a_hanging_run(tmp_path: Path, suites: Path) -> None:
    started = time.monotonic()
    result = run_suites(request_for(tmp_path, max_duration_s=1, slow_ms=60_000), suites_dir=suites)
    assert time.monotonic() - started < 30
    assert result.timed_out
    assert result.problem == "The QA run hit its time limit and was stopped."
    assert result.cases == []  # nothing is reported as passed for an unfinished run


def test_cancel_stops_the_run(tmp_path: Path, suites: Path) -> None:
    result = run_suites(request_for(tmp_path, slow_ms=60_000), suites_dir=suites, on_tick=lambda: True)
    assert result.stopped
    assert result.cases == []


def test_broken_suite_is_reported_not_hidden(tmp_path: Path, suites: Path) -> None:
    (suites / "generic" / "test_fake_suite.py").write_text("import module_that_does_not_exist\n")
    result = run_suites(request_for(tmp_path), suites_dir=suites)
    assert result.problem is not None
    assert "module_that_does_not_exist" in result.log_tail


def test_no_tests_is_a_problem(tmp_path: Path, suites: Path) -> None:
    (suites / "generic" / "test_fake_suite.py").write_text("# no tests here\n")
    result = run_suites(request_for(tmp_path), suites_dir=suites)
    assert result.exit_code == 5
    assert "exit code 5" in (result.problem or "")


def test_unknown_profile_is_refused(tmp_path: Path) -> None:
    request = request_for(tmp_path)
    request.profile = "everything"
    with pytest.raises(ValueError):
        run_suites(request)

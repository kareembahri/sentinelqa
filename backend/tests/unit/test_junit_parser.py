"""Unit tests for reading pytest's JUnit XML report."""

from pathlib import Path

import pytest

from worker.qa.junit import JUnitError, parse_junit

REPORT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" tests="5">
  <testcase classname="juice_shop.test_login" name="test_valid_credentials_log_the_user_in" time="2.513">
    <properties>
      <property name="kind" value="positive"/>
      <property name="description" value="A registered user can log in"/>
    </properties>
  </testcase>
  <testcase classname="juice_shop.test_login" name="test_wrong_password_is_rejected" time="1.2">
    <properties>
      <property name="kind" value="negative"/>
      <property name="screenshot" value="juice_shop_test_login.py__test_wrong_password_is_rejected.png"/>
      <property name="video" value="juice_shop_test_login.py__test_wrong_password_is_rejected.webm"/>
      <property name="diagnostics" value='{"console_errors": ["boom"]}'/>
    </properties>
    <failure message="AssertionError: Locator expected to contain text">traceback here</failure>
  </testcase>
  <testcase classname="generic.test_responsive" name="test_no_horizontal_scrolling[phone-375]" time="0.9">
    <properties><property name="kind" value="boundary"/></properties>
    <error message="fixture 'browser' failed">setup traceback</error>
  </testcase>
  <testcase classname="generic.test_availability" name="test_skipped_one" time="0">
    <skipped message="not today"/>
  </testcase>
  <testcase classname="evil.test_x" name="test_tampered" time="abc">
    <properties>
      <property name="kind" value="critical"/>
      <property name="screenshot" value="../../etc/passwd"/>
      <property name="video" value="../../escape.webm"/>
      <property name="diagnostics" value="not json"/>
    </properties>
  </testcase>
</testsuite></testsuites>
"""


@pytest.fixture
def cases(tmp_path: Path):  # type: ignore[no-untyped-def]
    report = tmp_path / "junit.xml"
    report.write_text(REPORT)
    return parse_junit(report)


def test_outcomes(cases) -> None:  # type: ignore[no-untyped-def]
    assert [case.outcome for case in cases] == ["passed", "failed", "error", "skipped", "passed"]


def test_keys_modules_and_metadata(cases) -> None:  # type: ignore[no-untyped-def]
    first = cases[0]
    assert first.key == "juice_shop.test_login.test_valid_credentials_log_the_user_in"
    assert first.module == "login"
    assert first.kind == "positive"
    assert first.description == "A registered user can log in"
    assert first.duration_ms == 2513


def test_failure_details_screenshot_and_diagnostics(cases) -> None:  # type: ignore[no-untyped-def]
    failed = cases[1]
    assert failed.failure_message == "AssertionError: Locator expected to contain text"
    assert failed.screenshot == "juice_shop_test_login.py__test_wrong_password_is_rejected.png"
    assert failed.diagnostics == {"console_errors": ["boom"]}
    assert cases[2].failure_message == "fixture 'browser' failed"
    assert cases[3].failure_message == "not today"


def test_description_defaults_to_the_test_name(cases) -> None:  # type: ignore[no-untyped-def]
    assert cases[3].description == "test_skipped_one"


def test_untrusted_values_are_sanitized(cases) -> None:  # type: ignore[no-untyped-def]
    tampered = cases[4]
    assert tampered.screenshot is None  # path traversal attempt dropped
    assert tampered.kind == "positive"  # unknown kind replaced
    assert tampered.diagnostics == {}  # invalid JSON ignored
    assert tampered.duration_ms == 0  # invalid time ignored


def test_missing_or_broken_report_raises(tmp_path: Path) -> None:
    with pytest.raises(JUnitError):
        parse_junit(tmp_path / "missing.xml")
    broken = tmp_path / "broken.xml"
    broken.write_text("<testsuite><testcase")
    with pytest.raises(JUnitError):
        parse_junit(broken)


def test_failure_video_is_kept_and_unsafe_names_are_dropped(cases) -> None:  # type: ignore[no-untyped-def]
    by_name = {case.key.rsplit(".", 1)[-1]: case for case in cases}
    assert by_name["test_wrong_password_is_rejected"].video == "juice_shop_test_login.py__test_wrong_password_is_rejected.webm"
    assert by_name["test_tampered"].video is None

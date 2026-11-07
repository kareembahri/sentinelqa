"""Availability and basic health. Safe for any authorized website: these tests only read pages."""

from typing import Any

import pytest
from playwright.sync_api import Page

SETTLE_MS = 1500  # let single-page apps finish their first render


@pytest.mark.kind("positive")
def test_start_page_loads_with_a_title(page: Page, base_url: str) -> None:
    """The start page answers without an HTTP error and has a page title."""
    response = page.goto(base_url + "/")
    assert response is not None, "No response from the start page"
    assert response.status < 400, f"Start page returned HTTP {response.status}"
    page.wait_for_timeout(SETTLE_MS)
    assert page.title().strip(), "The start page has an empty <title>"


@pytest.mark.kind("edge")
def test_no_uncaught_javascript_errors_on_start_page(
    page: Page, base_url: str, diagnostics: dict[str, list[Any]]
) -> None:
    """The start page raises no uncaught JavaScript errors, even with third-party resources unavailable.

    The scan blocks every request outside the authorized target, so a page that
    loads scripts from other websites (CDNs, analytics) runs without them - the
    same situation as a user with a privacy blocker or during a CDN outage.
    """
    page.goto(base_url + "/")
    page.wait_for_timeout(SETTLE_MS)
    errors = diagnostics["page_errors"]
    blocked = diagnostics["blocked_requests"]
    if errors and blocked:
        pytest.fail(
            "The page throws uncaught JavaScript errors when third-party resources are unavailable. "
            f"Blocked (outside the target): {blocked[:3]}. Errors: {errors[:3]}. "
            "Users behind a privacy blocker or during a CDN outage would hit the same errors; "
            "the page also depends on code it does not control (supply-chain risk)."
        )
    assert errors == [], f"Uncaught errors: {errors}"


@pytest.mark.kind("positive")
def test_start_page_resources_have_no_server_errors(
    page: Page, base_url: str, diagnostics: dict[str, list[Any]]
) -> None:
    """No script, style, image or API call made by the start page fails with a 5xx server error."""
    page.goto(base_url + "/")
    page.wait_for_timeout(SETTLE_MS)
    server_errors = [item for item in diagnostics["http_errors"] if item["status"] >= 500]
    assert server_errors == [], f"Server errors while loading: {server_errors}"


@pytest.mark.kind("negative")
def test_unknown_page_does_not_cause_a_server_error(page: Page, base_url: str) -> None:
    """Requesting a page that does not exist gives a normal 'not found' answer, not a server crash (5xx)."""
    response = page.goto(base_url + "/sentinelqa-page-that-does-not-exist")
    assert response is not None
    assert response.status < 500, f"Unknown page returned HTTP {response.status}"

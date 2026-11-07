"""Product search: matching results, empty results and unusual input."""

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from pages import SearchPage


@pytest.mark.kind("positive")
def test_search_finds_matching_products(page: Page, base_url: str) -> None:
    """Searching for 'apple' lists products whose name contains 'apple'."""
    names = SearchPage(page, base_url).search("apple").names()
    assert names, "No products listed for 'apple'"
    assert all("apple" in name.lower() for name in names), names


@pytest.mark.kind("positive")
def test_search_is_case_insensitive(page: Page, base_url: str) -> None:
    """'APPLE' and 'apple' return the same products."""
    search = SearchPage(page, base_url)
    lower = search.search("apple").names()
    upper = search.search("APPLE").names()
    assert lower and sorted(lower) == sorted(upper)


@pytest.mark.kind("negative")
def test_search_without_matches_shows_an_empty_state(page: Page, base_url: str) -> None:
    """A query that matches nothing shows a 'no results' message instead of an empty page."""
    search = SearchPage(page, base_url).search("sentinelqa-no-such-product")
    assert search.names() == []
    expect(search.no_results).to_be_visible()


@pytest.mark.kind("edge")
@pytest.mark.parametrize("query", ["%", "'", '"', "ä ö ü", "a" * 300], ids=["percent", "quote", "double-quote", "unicode", "300-chars"])
def test_unusual_input_does_not_break_the_page(
    page: Page, base_url: str, diagnostics: dict[str, list[Any]], query: str
) -> None:
    """Unusual search text causes no server error and no NEW JavaScript error compared to a normal search."""
    search = SearchPage(page, base_url)
    search.search("apple")  # baseline: errors that happen on every page load are not caused by the input
    baseline = set(diagnostics["page_errors"])

    search.search(query)
    server_errors = [item for item in diagnostics["http_errors"] if item["status"] >= 500]
    assert server_errors == [], f"Server errors: {server_errors}"
    new_errors = [error for error in diagnostics["page_errors"] if error not in baseline]
    assert new_errors == [], f"JavaScript errors caused by the input: {new_errors}"

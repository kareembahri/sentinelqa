"""Every page, not just the start page: errors, broken images, failed files, title, language and viewport. Read-only."""

from collections.abc import Callable
from typing import Any

import pytest
from playwright.sync_api import BrowserContext, Page
from settings import same_origin
from site_pages import SETTLE_MS, site_pages

BROKEN_IMAGES_JS = """
() => Array.from(document.images)
  .filter(img => img.complete && img.naturalWidth === 0 && img.getAttribute('src') && img.getBoundingClientRect().width > 0)
  .map(img => img.currentSrc || img.src).slice(0, 20)
"""

PAGE_FACTS_JS = """
() => ({
  title: document.title.trim(),
  lang: (document.documentElement.getAttribute('lang') || '').trim(),
  viewport: document.querySelector('meta[name=viewport]')?.getAttribute('content') || ''
})
"""


@pytest.mark.kind("positive")
def test_every_page_loads_without_errors(page: Page, base_url: str, diagnostics: dict[str, list[Any]]) -> None:
    """Each page answers without an error, runs without JavaScript errors, and loads all its own images, scripts and styles."""
    problems: list[str] = []
    for url in site_pages(page, base_url):
        before = {name: len(items) for name, items in diagnostics.items()}
        response = page.goto(url)
        page.wait_for_timeout(SETTLE_MS)
        if response is not None and response.status >= 400:
            problems.append(f"{url}: HTTP {response.status}")
        new = {name: items[before[name]:] for name, items in diagnostics.items()}
        for error in new["page_errors"][:3]:
            problems.append(f"{url}: JavaScript error: {error[:200]}")
        for error in [e for e in new["console_errors"] if "ERR_BLOCKED_BY_CLIENT" not in e][:3]:
            problems.append(f"{url}: console error: {error[:200]}")  # files from other sites are blocked on purpose
        for item in new["http_errors"]:
            if same_origin(item["url"]) and item["url"] != url:
                problems.append(f"{url}: file failed with HTTP {item['status']}: {item['url']}")
        for item in new["failed_requests"][:5]:
            problems.append(f"{url}: file did not load ({item['error']}): {item['url']}")
        for src in page.evaluate(BROKEN_IMAGES_JS):
            if same_origin(src):
                problems.append(f"{url}: broken image {src}")
    assert problems == [], f"{len(problems)} problem(s):\n" + "\n".join(dict.fromkeys(problems[:40]))


@pytest.mark.kind("positive")
def test_every_page_has_a_title_language_and_viewport(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """Each page has a title (WCAG 2.4.2), a language (WCAG 3.1.1) and a mobile viewport tag."""
    page = new_context().new_page()
    problems: list[str] = []
    titles: dict[str, list[str]] = {}
    for url in site_pages(page, base_url):
        page.goto(url)
        page.wait_for_timeout(SETTLE_MS)
        facts = page.evaluate(PAGE_FACTS_JS)
        if not facts["title"]:
            problems.append(f"{url}: no page title")
        if not facts["lang"]:
            problems.append(f"{url}: <html> has no lang attribute")
        if "width=device-width" not in facts["viewport"]:
            problems.append(f"{url}: no mobile viewport tag")
        titles.setdefault(facts["title"], []).append(url)
    assert problems == [], "\n".join(problems[:40])

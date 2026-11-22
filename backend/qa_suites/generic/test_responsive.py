"""Responsive layout: the start page must fit common screen sizes without sideways scrolling."""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext

VIEWPORTS = {
    "phone-390": {"width": 390, "height": 844},
    "tablet-820": {"width": 820, "height": 1180},
    "desktop-1440": {"width": 1440, "height": 900},
}


@pytest.mark.kind("boundary")
@pytest.mark.parametrize("size", list(VIEWPORTS), ids=list(VIEWPORTS))
def test_no_horizontal_scrolling(new_context: Callable[..., BrowserContext], base_url: str, size: str) -> None:
    """At this screen width the page is not wider than the screen (no sideways scrolling)."""
    page = new_context(viewport=VIEWPORTS[size]).new_page()
    page.goto(base_url + "/")
    page.wait_for_timeout(1500)
    page_width = page.evaluate("document.documentElement.scrollWidth")
    screen_width = page.evaluate("window.innerWidth")
    assert page_width <= screen_width + 1, f"Page is {page_width}px wide on a {screen_width}px screen"


@pytest.mark.kind("positive")
def test_page_declares_a_mobile_viewport(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """The page has a <meta name="viewport"> tag so phones render it at device width."""
    page = new_context(viewport=VIEWPORTS["phone-390"]).new_page()
    page.goto(base_url + "/")
    content = page.evaluate(
        "document.querySelector('meta[name=viewport]')?.getAttribute('content') || ''"
    )
    assert "width=device-width" in content, f"Viewport meta tag content: {content!r}"

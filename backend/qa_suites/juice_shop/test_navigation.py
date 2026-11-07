"""Navigation between the main screens."""

import re

import pytest
from playwright.sync_api import Page, expect

from pages import heading

SCREENS = {
    "login": "Login",
    "register": "User Registration",
    "about": "About Us",
    "contact": "Customer Feedback",
    "photo-wall": "Photo Wall",
}


@pytest.mark.kind("positive")
@pytest.mark.parametrize("route", list(SCREENS), ids=list(SCREENS))
def test_screen_opens_with_its_heading(page: Page, base_url: str, route: str) -> None:
    """Each main screen opens directly from its address and shows the expected heading."""
    page.goto(f"{base_url}/#/{route}")
    expect(heading(page)).to_contain_text(SCREENS[route])


@pytest.mark.kind("positive")
def test_back_button_returns_to_the_previous_screen(page: Page, base_url: str) -> None:
    """The browser's Back button returns from one screen to the one before it."""
    page.goto(f"{base_url}/#/about")
    expect(heading(page)).to_contain_text("About Us")
    page.goto(f"{base_url}/#/contact")
    expect(heading(page)).to_contain_text("Customer Feedback")
    page.go_back()
    expect(page).to_have_url(re.compile(r"#/about"))
    expect(heading(page)).to_contain_text("About Us")


@pytest.mark.kind("negative")
def test_unknown_route_does_not_show_a_blank_page(page: Page, base_url: str) -> None:
    """An address that matches no screen still shows the application (not an empty white page)."""
    page.goto(f"{base_url}/#/sentinelqa-no-such-screen")
    page.wait_for_timeout(1500)
    assert page.locator("app-root").inner_text().strip(), "The page is empty"

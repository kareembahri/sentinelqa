"""Session handling: persistence, tabs, isolation and logout."""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext, Page, expect

from pages import Account, LoginPage, NavBar, logged_in, register_via_api


def log_in(page: Page, context: BrowserContext, base_url: str) -> Account:
    account = register_via_api(context.request, base_url)
    LoginPage(page, base_url).open().log_in(account.email, account.password)
    page.wait_for_url(lambda url: "#/login" not in url)
    assert logged_in(page), "Test setup failed: login did not succeed"
    return account


@pytest.mark.kind("positive")
def test_session_survives_a_page_reload(page: Page, context: BrowserContext, base_url: str) -> None:
    """After logging in, reloading the page keeps the user logged in."""
    account = log_in(page, context, base_url)
    page.reload()
    page.wait_for_timeout(1500)
    assert logged_in(page)
    assert account.email in NavBar(page).menu_text()


@pytest.mark.kind("positive")
def test_session_is_shared_with_a_new_tab(page: Page, context: BrowserContext, base_url: str) -> None:
    """A second tab in the same browser is logged in as the same user."""
    account = log_in(page, context, base_url)
    second = context.new_page()
    second.goto(base_url + "/#/search")
    second.wait_for_timeout(1500)
    assert logged_in(second)
    assert account.email in NavBar(second).menu_text()


@pytest.mark.kind("edge")
def test_session_is_not_shared_with_another_browser(
    page: Page, context: BrowserContext, new_context: Callable[..., BrowserContext], base_url: str
) -> None:
    """A separate browser (different user) is not logged in by someone else's session."""
    log_in(page, context, base_url)
    stranger = new_context().new_page()
    stranger.goto(base_url + "/#/search")
    stranger.wait_for_timeout(1500)
    assert not logged_in(stranger)


@pytest.mark.kind("positive")
def test_logout_ends_the_session(page: Page, context: BrowserContext, base_url: str) -> None:
    """Logging out removes the session; after a reload the user is still logged out."""
    log_in(page, context, base_url)
    NavBar(page).log_out()
    page.wait_for_timeout(1000)
    assert not logged_in(page)
    page.reload()
    page.wait_for_timeout(1500)
    assert not logged_in(page)
    NavBar(page).open_account_menu()
    expect(NavBar(page).login_button).to_be_visible()

"""Login: positive, negative and boundary tests."""

import pytest
from playwright.sync_api import BrowserContext, Page, expect

from pages import Account, LoginPage, NavBar, logged_in, register_via_api, unique_email


@pytest.mark.kind("positive")
def test_valid_credentials_log_the_user_in(page: Page, context: BrowserContext, base_url: str) -> None:
    """A registered user can log in and sees their email in the account menu."""
    account = register_via_api(context.request, base_url)
    LoginPage(page, base_url).open().log_in(account.email, account.password)
    page.wait_for_url(lambda url: "#/login" not in url)
    assert logged_in(page), "No session token after a successful login"
    assert account.email in NavBar(page).menu_text()


@pytest.mark.kind("negative")
def test_wrong_password_is_rejected(page: Page, context: BrowserContext, base_url: str) -> None:
    """A wrong password shows an error and does not log the user in."""
    account = register_via_api(context.request, base_url)
    login = LoginPage(page, base_url).open()
    login.log_in(account.email, "Wrong-Password-999")
    expect(login.error).to_contain_text("Invalid email or password")
    assert not logged_in(page)


@pytest.mark.kind("negative")
def test_unknown_email_gets_the_same_error_as_a_wrong_password(page: Page, base_url: str) -> None:
    """An unknown email gets the same message as a wrong password, so attackers cannot discover accounts."""
    login = LoginPage(page, base_url).open()
    login.log_in(unique_email(), "Any-Password-123")
    expect(login.error).to_contain_text("Invalid email or password")
    assert not logged_in(page)


@pytest.mark.kind("negative")
def test_empty_form_cannot_be_submitted(page: Page, base_url: str) -> None:
    """With both fields empty, the login button is disabled."""
    login = LoginPage(page, base_url).open()
    expect(login.submit_button).to_be_disabled()


@pytest.mark.kind("boundary")
@pytest.mark.parametrize(("email", "password"), [("someone@sentinelqa.test", ""), ("", "Some-Password-1")])
def test_one_empty_field_keeps_login_disabled(page: Page, base_url: str, email: str, password: str) -> None:
    """If either the email or the password is empty, the login button stays disabled."""
    login = LoginPage(page, base_url).open().fill(email, password)
    expect(login.submit_button).to_be_disabled()


@pytest.mark.kind("edge")
def test_email_with_surrounding_spaces_is_not_accepted_as_another_account(
    page: Page, context: BrowserContext, base_url: str
) -> None:
    """Extra spaces around the email never log in a *different* account; either it logs in the same user or it fails."""
    account = register_via_api(context.request, base_url, Account(unique_email()))
    LoginPage(page, base_url).open().log_in(f"  {account.email}  ", account.password)
    page.wait_for_timeout(1500)
    if logged_in(page):
        assert account.email in NavBar(page).menu_text()

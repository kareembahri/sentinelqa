"""Page Objects for OWASP Juice Shop.

A Page Object wraps one screen of the application: the tests say *what* they
do ("log in with these credentials") and this file knows *how* (which fields
and buttons). When the application's markup changes, only this file changes.

Selectors, messages and flows were verified by hand against the running
Juice Shop v17.1.1 (bkimminich/juice-shop:v17.1.1) before the suites were written.
"""

import re
import uuid
from dataclasses import dataclass

from playwright.sync_api import APIRequestContext, Locator, Page, expect

PASSWORD = "Sentinel-QA-123"


def unique_email() -> str:
    return f"sqa-{uuid.uuid4().hex[:12]}@sentinelqa.test"


@dataclass
class Account:
    email: str
    password: str = PASSWORD


def register_via_api(api: APIRequestContext, base_url: str, account: Account | None = None) -> Account:
    """Create a fresh account through Juice Shop's REST API (fast test setup, not under test)."""
    account = account or Account(unique_email())
    response = api.post(
        f"{base_url}/api/Users/",
        data={
            "email": account.email,
            "password": account.password,
            "passwordRepeat": account.password,
            "securityQuestion": {"id": 1},
            "securityAnswer": "sentinel",
        },
    )
    assert response.status in (200, 201), f"Test setup failed: registration returned HTTP {response.status}"
    return account


class LoginPage:
    def __init__(self, page: Page, base_url: str) -> None:
        self.page = page
        self.base_url = base_url
        self.email = page.locator("#email")
        self.password = page.locator("#password")
        self.submit_button = page.locator("#loginButton")
        self.error = page.locator(".error")

    def open(self) -> "LoginPage":
        self.page.goto(f"{self.base_url}/#/login")
        expect(self.email).to_be_visible()
        return self

    def fill(self, email: str, password: str) -> "LoginPage":
        self.email.fill(email)
        self.password.fill(password)
        return self

    def log_in(self, email: str, password: str) -> None:
        self.fill(email, password)
        self.submit_button.click()


class RegisterPage:
    def __init__(self, page: Page, base_url: str) -> None:
        self.page = page
        self.base_url = base_url
        self.email = page.locator("#emailControl")
        self.password = page.locator("#passwordControl")
        self.repeat_password = page.locator("#repeatPasswordControl")
        self.security_question = page.locator("mat-select[name='securityQuestion']")
        self.security_answer = page.locator("#securityAnswerControl")
        self.submit_button = page.locator("#registerButton")
        self.errors = page.locator("mat-error")
        self.form_error = page.locator(".error")

    def open(self) -> "RegisterPage":
        self.page.goto(f"{self.base_url}/#/register")
        expect(self.email).to_be_visible()
        return self

    def choose_first_security_question(self) -> None:
        self.security_question.click()
        self.page.locator("mat-option").first.click()

    def fill(self, email: str, password: str, repeat: str | None = None, answer: str = "sentinel") -> "RegisterPage":
        self.email.fill(email)
        self.password.fill(password)
        self.repeat_password.fill(password if repeat is None else repeat)
        self.choose_first_security_question()
        self.security_answer.fill(answer)
        self.security_answer.blur()
        return self

    def error_texts(self) -> list[str]:
        return [text.strip() for text in self.errors.all_inner_texts()]


class NavBar:
    def __init__(self, page: Page) -> None:
        self.page = page
        self.account_button = page.locator("#navbarAccount")
        self.logout_button = page.locator("#navbarLogoutButton")
        self.login_button = page.locator("#navbarLoginButton")

    def open_account_menu(self) -> None:
        self.account_button.click()

    def menu_text(self) -> str:
        self.open_account_menu()
        text = self.page.locator(".mat-mdc-menu-panel, .mat-menu-panel").first.inner_text()
        self.page.keyboard.press("Escape")
        return text

    def log_out(self) -> None:
        self.open_account_menu()
        self.logout_button.click()


class SearchPage:
    def __init__(self, page: Page, base_url: str) -> None:
        self.page = page
        self.base_url = base_url
        self.product_names = page.locator(".item-name")
        self.no_results = page.get_by_text(re.compile(r"No results found", re.IGNORECASE))

    def search(self, query: str) -> "SearchPage":
        from urllib.parse import quote

        self.page.goto(f"{self.base_url}/#/search?q={quote(query)}")
        self.page.wait_for_timeout(1500)
        return self

    def names(self) -> list[str]:
        return [name.strip() for name in self.product_names.all_inner_texts()]


def logged_in(page: Page) -> bool:
    """Juice Shop keeps the session token in localStorage after a successful login."""
    return bool(page.evaluate("window.localStorage.getItem('token')"))


def heading(page: Page) -> Locator:
    return page.locator("h1").first

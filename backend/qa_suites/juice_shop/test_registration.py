"""Registration form: required fields, email format, password length limits, matching passwords."""

import re

import pytest
from playwright.sync_api import BrowserContext, Page, expect

from pages import PASSWORD, RegisterPage, register_via_api, unique_email

LENGTH_RULE = re.compile(r"5\s*-\s*40", re.IGNORECASE)


@pytest.mark.kind("positive")
def test_new_user_can_register(page: Page, base_url: str) -> None:
    """A complete, valid form registers the user and sends them to the login page."""
    form = RegisterPage(page, base_url).open().fill(unique_email(), PASSWORD)
    expect(form.submit_button).to_be_enabled()
    form.submit_button.click()
    expect(page).to_have_url(re.compile(r"#/login"))


@pytest.mark.kind("negative")
def test_empty_form_cannot_be_submitted(page: Page, base_url: str) -> None:
    """With every field empty, the register button is disabled."""
    form = RegisterPage(page, base_url).open()
    expect(form.submit_button).to_be_disabled()


@pytest.mark.kind("negative")
@pytest.mark.parametrize("email", ["not-an-email", "missing-at.sentinelqa.test", "a@", "@sentinelqa.test"])
def test_invalid_email_is_refused(page: Page, base_url: str, email: str) -> None:
    """An email address without the right format blocks registration and shows an error."""
    form = RegisterPage(page, base_url).open().fill(email, PASSWORD)
    expect(form.submit_button).to_be_disabled()
    assert any("not valid" in text.lower() for text in form.error_texts()), form.error_texts()


@pytest.mark.kind("boundary")
@pytest.mark.parametrize(
    ("length", "allowed"),
    [(4, False), (5, True), (40, True), (41, False)],
    ids=["4-chars-too-short", "5-chars-minimum", "40-chars-maximum", "41-chars-too-long"],
)
def test_password_length_limits(page: Page, base_url: str, length: int, allowed: bool) -> None:
    """Passwords must be 5 to 40 characters: the values on and just outside each limit are checked."""
    password = ("Aa1-" * 20)[:length]
    form = RegisterPage(page, base_url).open().fill(unique_email(), password)
    length_errors = [text for text in form.error_texts() if LENGTH_RULE.search(text)]
    if allowed:
        assert length_errors == [], f"{length} characters should be accepted: {length_errors}"
        expect(form.submit_button).to_be_enabled()
    else:
        assert length_errors, f"{length} characters should show the 5-40 rule"
        expect(form.submit_button).to_be_disabled()


@pytest.mark.kind("negative")
def test_mismatched_passwords_are_refused(page: Page, base_url: str) -> None:
    """If the repeated password differs, registration is blocked with an error."""
    form = RegisterPage(page, base_url).open().fill(unique_email(), PASSWORD, repeat=PASSWORD + "x")
    expect(form.submit_button).to_be_disabled()
    assert any("match" in text.lower() for text in form.error_texts()), form.error_texts()


@pytest.mark.kind("negative")
def test_duplicate_email_is_refused(page: Page, context: BrowserContext, base_url: str) -> None:
    """Registering an email that already has an account is refused."""
    existing = register_via_api(context.request, base_url)
    form = RegisterPage(page, base_url).open().fill(existing.email, PASSWORD)
    form.submit_button.click()
    expect(form.form_error).to_contain_text(re.compile("unique", re.IGNORECASE))
    expect(page).to_have_url(re.compile(r"#/register"))

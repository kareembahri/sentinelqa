"""Security behaviour a user can see: logout really ends access, and password guessing is slowed down.

Lab targets only (this profile creates accounts and sends wrong passwords on purpose).
"""

import time

import pytest
from pages import LoginPage, NavBar, logged_in, register_via_api
from playwright.sync_api import BrowserContext, Page
from settings import THRESHOLDS

PRIVATE_PAGE = "/#/order-history"


def _whoami(context: BrowserContext, base_url: str) -> str:
    """The email the server thinks this browser belongs to ('' when logged out)."""
    response = context.request.get(f"{base_url}/rest/user/whoami")
    if response.status != 200:
        return ""
    return str((response.json().get("user") or {}).get("email") or "")


@pytest.mark.kind("negative")
def test_after_logout_back_and_reload_do_not_reopen_private_pages(page: Page, context: BrowserContext, base_url: str) -> None:
    """After logging out, the Back button and a reload do not bring back a logged-in private page."""
    account = register_via_api(context.request, base_url)
    LoginPage(page, base_url).open().log_in(account.email, account.password)
    page.wait_for_url(lambda url: "#/login" not in url)
    page.goto(base_url + PRIVATE_PAGE)
    page.wait_for_timeout(1500)
    assert _whoami(context, base_url) == account.email, "Test setup failed: the server did not see the login"

    NavBar(page).log_out()
    page.wait_for_timeout(1000)
    page.go_back()
    page.wait_for_timeout(1000)
    page.reload()
    page.wait_for_timeout(1500)
    assert not logged_in(page), "The browser still holds a session token after logout, Back and reload"
    assert _whoami(context, base_url) == "", "The server still treats this browser as logged in after logout"


@pytest.mark.kind("negative")
def test_repeated_wrong_passwords_are_blocked_or_slowed_down(context: BrowserContext, base_url: str) -> None:
    """After many wrong passwords in a row, the login is locked, rate-limited (HTTP 429) or clearly slowed down."""
    attempts = int(THRESHOLDS["rate_limit_attempts"])
    account = register_via_api(context.request, base_url)
    statuses: list[int] = []
    timings: list[float] = []
    for number in range(attempts):
        started = time.perf_counter()
        response = context.request.post(f"{base_url}/rest/user/login",
                                        data={"email": account.email, "password": f"wrong-password-{number}"})
        timings.append(time.perf_counter() - started)
        statuses.append(response.status)
        if response.status == 429:
            break
    blocked = 429 in statuses or any(status == 423 for status in statuses)
    slowed = len(timings) >= 4 and min(timings[-3:]) > 3 * max(min(timings[:3]), 0.05)
    final = context.request.post(f"{base_url}/rest/user/login", data={"email": account.email, "password": account.password})
    locked = final.status in (401, 423, 429)  # even the right password is refused for a while: a lockout
    assert blocked or slowed or locked, (
        f"{len(statuses)} wrong passwords in a row were all answered normally (HTTP {sorted(set(statuses))}), "
        f"each in about {sum(timings) / len(timings) * 1000:.0f} ms, and the right password still worked straight away. "
        "Nothing stops an attacker from guessing passwords (no lockout, no rate limit, no delay)."
    )


@pytest.mark.kind("negative")
def test_each_invalid_registration_field_shows_its_own_message(page: Page, base_url: str) -> None:
    """When registration fields are filled in wrongly, each wrong field shows its own error message next to it."""
    page.goto(f"{base_url}/#/register")
    page.wait_for_timeout(1000)
    page.locator("#emailControl").fill("not-an-email")
    page.locator("#passwordControl").fill("abc")
    page.locator("#repeatPasswordControl").fill("abcd")
    page.locator("#securityAnswerControl").click()
    page.wait_for_timeout(500)
    missing: list[str] = []
    for field_id in ("#emailControl", "#passwordControl", "#repeatPasswordControl"):
        field = page.locator(field_id)
        container = page.locator("mat-form-field").filter(has=field)
        if field.get_attribute("aria-invalid") == "true" and container.locator("mat-error").count() == 0:
            missing.append(field_id)
    invalid = [f for f in ("#emailControl", "#passwordControl", "#repeatPasswordControl") if page.locator(f).get_attribute("aria-invalid") == "true"]
    assert invalid, "None of the wrong values were marked as invalid"
    assert missing == [], f"These invalid fields show no message next to them: {missing}"

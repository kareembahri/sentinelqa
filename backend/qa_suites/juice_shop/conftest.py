"""Juice Shop-specific setup."""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext

from settings import BASE_URL


@pytest.fixture
def prepare_context() -> Callable[[BrowserContext], None]:
    """Pre-dismiss Juice Shop's welcome dialog and cookie banner so they never cover the page."""

    def prepare(context: BrowserContext) -> None:
        context.add_cookies(
            [
                {"name": "welcomebanner_status", "value": "dismiss", "url": BASE_URL + "/"},
                {"name": "cookieconsent_status", "value": "dismiss", "url": BASE_URL + "/"},
            ]
        )

    return prepare

"""Generic suite: every test that uses the `page` fixture runs at three screen sizes."""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext
from settings import SCREENS


@pytest.fixture(params=list(SCREENS), ids=list(SCREENS))
def screen_name(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def context(new_context: Callable[..., BrowserContext], screen_name: str) -> BrowserContext:
    options = dict(SCREENS[screen_name])
    viewport = options.pop("viewport")
    return new_context(viewport=viewport, **options)

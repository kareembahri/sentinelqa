"""Shared fixtures for the QA suites (Playwright + Pytest).

Configuration comes from environment variables set by the SentinelQA worker:
    SQA_TARGET_URL     base URL of the authorized target, e.g. http://juice-shop:3000/
    SQA_ARTIFACTS_DIR  folder for screenshots and diagnostics of failed tests
    SQA_TIMEOUT_MS     default timeout for each browser action

You can also run the suites by hand inside the worker container:
    SQA_TARGET_URL=http://juice-shop:3000/ pytest -c qa_suites/pytest.ini qa_suites/generic

Scope enforcement: every browser request to a different origin than the target
is blocked and recorded, so a page cannot make the test browser talk to other sites.
"""

import json
import re
import shutil
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from playwright.sync_api import Browser, BrowserContext, ConsoleMessage, Page, Request, Response, Route, sync_playwright
from settings import ARTIFACTS_DIR, BASE_URL, SCREEN_LABELS, TARGET_URL, TIMEOUT_MS, same_origin

if not TARGET_URL:
    raise pytest.UsageError("SQA_TARGET_URL is not set: the QA suites need a target to test")

DESKTOP = {"width": 1440, "height": 900}
CONTEXTS_KEY = pytest.StashKey[list[BrowserContext]]()
FAILED_KEY = pytest.StashKey[bool]()
VIDEO_SIZE = {"width": 960, "height": 600}
MAX_DIAGNOSTIC_ITEMS = 50


@pytest.fixture(scope="session")
def base_url() -> str:
    return BASE_URL


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        launched = playwright.chromium.launch(args=["--disable-dev-shm-usage"])
        yield launched
        launched.close()


@pytest.fixture
def diagnostics() -> dict[str, list[Any]]:
    """Collected while the test runs; saved with the result if the test fails."""
    return {"console_errors": [], "page_errors": [], "http_errors": [], "failed_requests": [], "blocked_requests": []}


@pytest.fixture
def prepare_context() -> Callable[[BrowserContext], None]:
    """Hook for application-specific setup (overridden in juice_shop/conftest.py)."""
    return lambda context: None


def _record(bucket: list[Any], item: Any) -> None:
    if len(bucket) < MAX_DIAGNOSTIC_ITEMS:
        bucket.append(item)


@pytest.fixture
def new_context(
    request: pytest.FixtureRequest,
    browser: Browser,
    diagnostics: dict[str, list[Any]],
    prepare_context: Callable[[BrowserContext], None],
) -> Iterator[Callable[..., BrowserContext]]:
    """Factory for isolated browser contexts (like separate browser profiles)."""
    contexts: list[BrowserContext] = []
    request.node.stash[CONTEXTS_KEY] = contexts

    def guard(route: Route) -> None:
        if same_origin(route.request.url):
            route.continue_()
        else:
            _record(diagnostics["blocked_requests"], route.request.url[:300])
            route.abort("blockedbyclient")

    def watch(page: Page) -> None:
        def on_console(message: ConsoleMessage) -> None:
            if message.type == "error":
                _record(diagnostics["console_errors"], message.text[:500])

        def on_response(response: Response) -> None:
            if response.status >= 400:
                _record(diagnostics["http_errors"], {"url": response.url[:300], "status": response.status})

        def on_failed(failed: Request) -> None:
            if same_origin(failed.url):
                _record(diagnostics["failed_requests"], {"url": failed.url[:300], "error": failed.failure})

        page.on("console", on_console)
        page.on("pageerror", lambda error: _record(diagnostics["page_errors"], str(error)[:500]))
        page.on("response", on_response)
        page.on("requestfailed", on_failed)

    video_dir = ARTIFACTS_DIR / "video-tmp" / _safe_name(request.node.nodeid)

    def make(viewport: dict[str, int] | None = None, **options: Any) -> BrowserContext:
        # Every browser window is recorded; the video is kept only if the test fails.
        context = browser.new_context(
            viewport=viewport or DESKTOP, ignore_https_errors=False,
            record_video_dir=str(video_dir), record_video_size=VIDEO_SIZE, **options,
        )
        context.set_default_timeout(TIMEOUT_MS)
        context.route("**/*", guard)
        context.on("page", watch)
        prepare_context(context)
        contexts.append(context)
        return context

    yield make
    videos = [page.video for context in contexts for page in context.pages if page.video]
    for context in contexts:
        context.close()  # finishes writing the videos
    failed = request.node.stash.get(FAILED_KEY, False)
    if failed and videos:
        try:
            kept = ARTIFACTS_DIR / f"{_safe_name(request.node.nodeid)}.webm"
            shutil.move(str(videos[0].path()), kept)
            request.node.user_properties.append(("video", kept.name))
        except Exception as exc:  # noqa: BLE001 - a missing video must not hide the real failure
            request.node.user_properties.append(("video_error", type(exc).__name__))
    shutil.rmtree(video_dir, ignore_errors=True)


@pytest.fixture
def context(new_context: Callable[..., BrowserContext]) -> BrowserContext:
    return new_context()


@pytest.fixture
def page(context: BrowserContext) -> Page:
    return context.new_page()


# ---------------------------------------------------------------- reporting


def _safe_name(nodeid: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", nodeid)[:150]


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    outcome = yield
    report = outcome.get_result()

    if report.when == "setup":
        marker = item.get_closest_marker("kind")
        function = getattr(item, "function", None)
        doc = (function.__doc__ or "").strip().splitlines() if function is not None else []
        item.user_properties.append(("kind", marker.args[0] if marker and marker.args else "positive"))
        description = doc[0].strip() if doc else item.name
        callspec = getattr(item, "callspec", None)
        screen = callspec.params.get("screen_name") if callspec else None
        if screen in SCREEN_LABELS:
            description = f"{description} [{SCREEN_LABELS[screen]}]"
        item.user_properties.append(("description", description))

    if report.when == "call" and report.failed:
        item.stash[FAILED_KEY] = True
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        name = _safe_name(item.nodeid)
        pages = [page for context in item.stash.get(CONTEXTS_KEY, []) for page in context.pages]
        if pages:
            try:
                pages[-1].screenshot(path=str(ARTIFACTS_DIR / f"{name}.png"), full_page=True)
                item.user_properties.append(("screenshot", f"{name}.png"))
            except Exception as exc:  # noqa: BLE001 - a failed screenshot must not hide the real failure
                item.user_properties.append(("screenshot_error", type(exc).__name__))
        collected = dict(item.funcargs.get("diagnostics") or {})
        collected["page_urls"] = [page.url[:300] for page in pages]
        item.user_properties.append(("diagnostics", json.dumps(collected)[:20000]))

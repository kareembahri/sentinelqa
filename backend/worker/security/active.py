"""Orchestrates an OWASP ZAP active scan (lab targets only).

Layers of protection, from outside in:
1. Docker network: ZAP sits on an internal network with no route to the
   internet, so even a mistake cannot make it attack an outside site.
2. The SentinelQA API and worker only start active scans for lab targets
   that pass the target guard.
3. ZAP itself runs in "protect" mode with a context that includes only the
   target, so its dangerous actions are limited to in-scope URLs.
4. Hard time limits for the spider and the active scan, plus cancel support.

This module talks to ZAP through the small `ZapApi` interface, so the logic is
tested with a fake ZAP (no network). The real client is worker/security/zap.py.
"""

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from worker.scanner.scope import Scope

CONTEXT_NAME = "sentinelqa"
POLL_SECONDS = 3.0
PASSIVE_WAIT_SECONDS = 120.0
MAX_ALERTS = 2000


class ZapUnavailable(Exception):
    """ZAP did not answer or reported an error."""


class ZapApi(Protocol):
    def version(self) -> str: ...
    def new_session(self) -> None: ...
    def set_protected_mode(self) -> None: ...
    def create_context(self, name: str, include_regex: str) -> str: ...
    def access_url(self, url: str) -> None: ...
    def start_spider(self, url: str, context_name: str, max_minutes: int) -> str: ...
    def spider_progress(self, scan_id: str) -> int: ...
    def stop_spider(self, scan_id: str) -> None: ...
    def start_ajax_spider(self, url: str, context_name: str, max_minutes: int) -> None: ...
    def ajax_spider_running(self) -> bool: ...
    def stop_ajax_spider(self) -> None: ...
    def passive_records_left(self) -> int: ...
    def start_active_scan(self, url: str, context_id: str, max_minutes: int) -> str: ...
    def active_scan_progress(self, scan_id: str) -> int: ...
    def stop_active_scan(self, scan_id: str) -> None: ...
    def alerts(self, base_url: str, start: int, count: int) -> list[dict[str, Any]]: ...
    def message(self, message_id: str) -> dict[str, Any] | None: ...


@dataclass(frozen=True)
class ActiveScanPlan:
    start_url: str
    seed_urls: tuple[str, ...] = ()
    spider_minutes: int = 3
    ajax_spider: bool = False
    ajax_minutes: int = 3
    active_minutes: int = 10
    ready_timeout_s: float = 180.0


@dataclass
class ActiveScanOutcome:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    stopped: bool = False
    notes: list[str] = field(default_factory=list)


def scope_regex(scope: Scope) -> str:
    """ZAP context rule: only URLs under the target's origin and base path."""
    return "^" + re.escape(scope.origin + scope.base_path.rstrip("/")) + "(/.*)?(\\?.*)?$"


def run_active_scan(
    zap: ZapApi,
    scope: Scope,
    plan: ActiveScanPlan,
    *,
    should_stop: Callable[[], bool] = lambda: False,
    on_progress: Callable[[int], None] = lambda percent: None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> ActiveScanOutcome:
    outcome = ActiveScanOutcome()

    # -- wait for ZAP to start (it can take a minute after `docker compose up`)
    deadline = clock() + plan.ready_timeout_s
    while True:
        try:
            outcome.notes.append(f"OWASP ZAP {zap.version()}")
            break
        except ZapUnavailable:
            if clock() > deadline:
                raise
            sleep(POLL_SECONDS)

    zap.new_session()  # forget anything from earlier scans
    zap.set_protected_mode()
    context_id = zap.create_context(CONTEXT_NAME, scope_regex(scope))

    for url in (plan.start_url, *plan.seed_urls):
        if scope.in_scope(url):
            zap.access_url(url)
    if plan.seed_urls:
        outcome.notes.append(f"{len(plan.seed_urls)} seed URL(s) given to ZAP")

    def wait(progress: Callable[[], int], stop: Callable[[], None], minutes: int, low: int, high: int) -> bool:
        """Poll until 100%, the time limit, or a cancel. Returns False if cancelled."""
        limit = clock() + minutes * 60 + 30
        while True:
            if should_stop():
                stop()
                return False
            percent = progress()
            on_progress(low + (high - low) * min(percent, 100) // 100)
            if percent >= 100:
                return True
            if clock() > limit:
                stop()
                outcome.notes.append(f"A ZAP stage hit its {minutes}-minute limit and was stopped")
                return True
            sleep(POLL_SECONDS)

    spider_id = zap.start_spider(plan.start_url, CONTEXT_NAME, plan.spider_minutes)
    if not wait(lambda: zap.spider_progress(spider_id), lambda: zap.stop_spider(spider_id), plan.spider_minutes, 30, 45):
        outcome.stopped = True
        return outcome

    if plan.ajax_spider:
        zap.start_ajax_spider(plan.start_url, CONTEXT_NAME, plan.ajax_minutes)
        if not wait(
            lambda: 0 if zap.ajax_spider_running() else 100, zap.stop_ajax_spider, plan.ajax_minutes, 45, 55
        ):
            outcome.stopped = True
            return outcome
        outcome.notes.append("AJAX spider (real browser inside ZAP) was used to find JavaScript-built pages")

    scan_id = zap.start_active_scan(plan.start_url, context_id, plan.active_minutes)
    if not wait(
        lambda: zap.active_scan_progress(scan_id), lambda: zap.stop_active_scan(scan_id), plan.active_minutes, 55, 95
    ):
        outcome.stopped = True
        return outcome

    passive_deadline = clock() + PASSIVE_WAIT_SECONDS
    while zap.passive_records_left() > 0 and clock() < passive_deadline:
        if should_stop():
            outcome.stopped = True
            return outcome
        sleep(POLL_SECONDS)

    start = 0
    while start < MAX_ALERTS:
        page = zap.alerts(scope.origin, start, 500)
        outcome.alerts.extend(alert for alert in page if scope.in_scope(str(alert.get("url", ""))))
        if len(page) < 500:
            break
        start += 500
    return outcome

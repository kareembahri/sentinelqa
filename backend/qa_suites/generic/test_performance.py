"""Speed on a mid-range phone: Largest Contentful Paint, layout shift, page weight and load time. Read-only.

The browser is slowed down the way Lighthouse does it: a slower network and a CPU four times slower.
Limits live in qa_suites/thresholds.json; going over a 'fail' limit fails the test.
"""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext
from settings import SCREENS, THRESHOLDS
from site_pages import site_pages

OBSERVERS_JS = """
window.__sqa = {lcp: 0, cls: 0};
new PerformanceObserver(list => { for (const e of list.getEntries()) window.__sqa.lcp = Math.max(window.__sqa.lcp, e.startTime); })
  .observe({type: 'largest-contentful-paint', buffered: true});
new PerformanceObserver(list => { for (const e of list.getEntries()) if (!e.hadRecentInput) window.__sqa.cls += e.value; })
  .observe({type: 'layout-shift', buffered: true});
"""

MEASURE_JS = """
() => {
  const nav = performance.getEntriesByType('navigation')[0];
  const resources = performance.getEntriesByType('resource');
  const bytes = (nav ? nav.transferSize : 0) + resources.reduce((sum, r) => sum + (r.transferSize || 0), 0);
  return {lcp: Math.round(window.__sqa ? window.__sqa.lcp : 0), cls: window.__sqa ? Math.round(window.__sqa.cls * 1000) / 1000 : 0,
          kb: Math.round(bytes / 1024), load: nav ? Math.round(nav.loadEventEnd) : 0, requests: resources.length + 1};
}
"""


@pytest.mark.kind("boundary")
def test_pages_are_fast_enough_on_a_mid_range_phone(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """On a simulated mid-range phone, pages show their main content, stay stable and weigh within the limits."""
    limits = THRESHOLDS["performance"]
    phone = THRESHOLDS["simulated_phone"]
    options = dict(SCREENS["phone"])
    viewport = options.pop("viewport")
    context = new_context(viewport=viewport, **options)
    context.add_init_script(OBSERVERS_JS)
    page = context.new_page()
    urls = site_pages(page, base_url, limit=int(THRESHOLDS["performance_pages"]))

    cdp = context.new_cdp_session(page)
    cdp.send("Network.enable")
    cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
    cdp.send("Network.emulateNetworkConditions", {
        "offline": False, "latency": phone["latency_ms"],
        "downloadThroughput": phone["download_kbps"] * 1024 / 8, "uploadThroughput": phone["upload_kbps"] * 1024 / 8,
    })
    cdp.send("Emulation.setCPUThrottlingRate", {"rate": phone["cpu_slowdown"]})

    failures: list[str] = []
    report: list[str] = []
    for url in urls:
        page.goto(url, wait_until="load", timeout=60_000)
        page.wait_for_timeout(3000)  # let late content and layout shifts happen
        m = page.evaluate(MEASURE_JS)
        report.append(f"{url}: LCP {m['lcp']} ms, CLS {m['cls']}, {m['kb']} KB in {m['requests']} requests, load {m['load']} ms")
        checks = [
            ("Largest Contentful Paint", m["lcp"], limits["largest_contentful_paint_ms"], "ms"),
            ("Cumulative Layout Shift", m["cls"], limits["cumulative_layout_shift"], ""),
            ("Page weight", m["kb"], limits["page_weight_kb"], "KB"),
            ("Load time", m["load"], limits["load_ms"], "ms"),
        ]
        for name, value, limit, unit in checks:
            if value > limit["fail"]:
                failures.append(f"{url}: {name} {value}{unit} is over the limit of {limit['fail']}{unit} (aim for under {limit['warn']}{unit})")
    assert failures == [], "Too slow on a mid-range phone:\n" + "\n".join(failures) + "\n\nAll measurements:\n" + "\n".join(report)

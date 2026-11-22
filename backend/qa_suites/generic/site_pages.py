"""Find the pages of the target to visit: the start page plus same-site links on it."""

import re

from playwright.sync_api import Page
from settings import THRESHOLDS, same_origin

SETTLE_MS = 1500
SKIP = re.compile(r"logout|log-out|signout|sign-out|delete|remove|unsubscribe", re.IGNORECASE)

LINKS_JS = """
() => Array.from(document.querySelectorAll('a[href]'))
  .map(a => a.href)
  .filter(href => href.startsWith('http'))
"""


def site_pages(page: Page, base_url: str, limit: int | None = None) -> list[str]:
    """The start page and up to `limit - 1` other pages it links to on the same site (never logout/delete links)."""
    limit = limit or int(THRESHOLDS["pages_per_check"])
    start = base_url + "/"
    page.goto(start)
    page.wait_for_timeout(SETTLE_MS)
    found = [start]
    for href in page.evaluate(LINKS_JS):
        url = href.split("#", 1)[0] + ("#" + href.split("#", 1)[1] if "#/" in href else "")
        if same_origin(url) and not SKIP.search(url) and url not in found and url.rstrip("/") != base_url:
            found.append(url)
        if len(found) >= limit:
            break
    return found

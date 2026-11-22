"""Forms: every field is labelled and required fields explain themselves. Nothing is ever submitted."""

from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext
from site_pages import SETTLE_MS, site_pages

FIELDS_JS = """
() => Array.from(document.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]), select, textarea'))
  .filter(el => { const b = el.getBoundingClientRect(); const s = getComputedStyle(el); return b.width > 0 && b.height > 0 && s.visibility !== 'hidden'; })
  .map(el => {
    const labelled = !!(el.labels && el.labels.length) || !!el.getAttribute('aria-label') || !!el.getAttribute('aria-labelledby') || !!el.getAttribute('title');
    const required = el.required || el.getAttribute('aria-required') === 'true';
    const explains = el.required ? (el.value !== '' || el.validationMessage !== '' || !!el.getAttribute('aria-describedby') || !!el.getAttribute('aria-errormessage'))
                                 : (!!el.getAttribute('aria-describedby') || !!el.getAttribute('aria-errormessage'));
    return {name: el.getAttribute('name') || el.id || el.getAttribute('placeholder') || el.tagName.toLowerCase(),
            type: el.type || el.tagName.toLowerCase(), labelled, required, explains};
  })
"""


@pytest.mark.kind("negative")
def test_form_fields_are_labelled_and_required_fields_explain_themselves(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """Every visible form field has a label, and every required field can show the user a message when it is left empty."""
    page = new_context().new_page()
    problems: list[str] = []
    fields = 0
    for url in site_pages(page, base_url):
        page.goto(url)
        page.wait_for_timeout(SETTLE_MS)
        for field in page.evaluate(FIELDS_JS):
            fields += 1
            if not field["labelled"]:
                problems.append(f"{url}: field '{field['name']}' ({field['type']}) has no label a screen reader can announce")
            if field["required"] and not field["explains"]:
                problems.append(f"{url}: required field '{field['name']}' gives no message when left empty")
    if fields == 0:
        pytest.skip("No form fields found on the visited pages")
    assert problems == [], f"{len(problems)} problem(s) in {fields} field(s):\n" + "\n".join(dict.fromkeys(problems[:40]))

"""Accessibility: the axe-core engine, readable contrast and full keyboard use. Read-only."""

from collections.abc import Callable
from typing import Any

import pytest
from playwright.sync_api import BrowserContext, Page
from settings import AXE_PATH, THRESHOLDS
from site_pages import SETTLE_MS, site_pages

AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
BLOCKING_IMPACTS = ("serious", "critical")
MAX_TABS = 80

CONTRAST_JS = """
([normalLimit, largeLimit]) => {
  const parse = (c) => { const m = c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null;
    const p = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); return {r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1}; };
  const lum = ({r, g, b}) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const background = (el) => {
    for (let node = el; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.backgroundImage && style.backgroundImage !== 'none') return null;  // text over an image: cannot be judged
      const c = parse(style.backgroundColor);
      if (c && c.a >= 0.95) return c;
      if (c && c.a > 0.05) return null;  // semi-transparent layers: skip rather than guess
    }
    return {r: 255, g: 255, b: 255, a: 1};
  };
  const problems = [];
  const seen = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode() && problems.length < 25) {
    const text = walker.currentNode.textContent.trim();
    const el = walker.currentNode.parentElement;
    if (!text || !el || seen.has(el)) continue;
    seen.add(el);
    const style = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    if (style.visibility === 'hidden' || style.display === 'none' || +style.opacity === 0 || box.width === 0 || box.height === 0) continue;
    const fg = parse(style.color); const bg = background(el);
    if (!fg || !bg || fg.a < 0.95) continue;
    const L1 = lum(fg), L2 = lum(bg);
    const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
    const size = parseFloat(style.fontSize); const bold = parseInt(style.fontWeight, 10) >= 700;
    const large = size >= 24 || (bold && size >= 18.66);
    const limit = large ? largeLimit : normalLimit;
    if (ratio < limit) problems.push({text: text.slice(0, 60), ratio: Math.round(ratio * 100) / 100, needed: limit,
      color: style.color, background: `rgb(${bg.r}, ${bg.g}, ${bg.b})`, font_px: size});
  }
  return problems;
}
"""

FOCUSABLE_JS = """
() => {
  const selector = 'a[href], button, input:not([type=hidden]), select, textarea, [tabindex], [contenteditable="true"]';
  const props = ['outlineStyle', 'outlineWidth', 'outlineColor', 'boxShadow', 'borderColor', 'backgroundColor', 'color', 'textDecorationLine'];
  const items = [];
  document.querySelectorAll(selector).forEach((el, i) => {
    const style = getComputedStyle(el); const box = el.getBoundingClientRect();
    if (el.disabled || el.tabIndex < 0 || style.visibility === 'hidden' || style.display === 'none' || box.width === 0 || box.height === 0) return;
    el.dataset.sqaIndex = String(i);
    const snapshot = {}; props.forEach(p => snapshot[p] = style[p]);
    items.push({index: String(i), name: (el.getAttribute('aria-label') || el.textContent || el.getAttribute('name') || el.tagName).trim().slice(0, 50),
                tag: el.tagName.toLowerCase(), style: snapshot});
  });
  return items;
}
"""

ACTIVE_JS = """
() => { const el = document.activeElement; if (!el || el === document.body) return null;
  const style = getComputedStyle(el);
  const props = ['outlineStyle', 'outlineWidth', 'outlineColor', 'boxShadow', 'borderColor', 'backgroundColor', 'color', 'textDecorationLine'];
  const snapshot = {}; props.forEach(p => snapshot[p] = style[p]);
  return {index: el.dataset.sqaIndex || null, tag: el.tagName.toLowerCase(),
          name: (el.getAttribute('aria-label') || el.textContent || el.getAttribute('name') || el.tagName).trim().slice(0, 50), style: snapshot}; }
"""


@pytest.mark.kind("positive")
def test_axe_finds_no_serious_accessibility_problems(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """The axe-core engine finds no serious or critical WCAG 2.2 AA problems on the site's pages."""
    if not AXE_PATH.is_file():
        pytest.skip(f"axe-core is not installed in this worker image ({AXE_PATH}); rebuild the image to enable this test")
    source = AXE_PATH.read_text(encoding="utf-8")
    page = new_context().new_page()
    problems: list[str] = []
    checked = 0
    for url in site_pages(page, base_url):
        page.goto(url)
        page.wait_for_timeout(SETTLE_MS)
        page.evaluate(source + "\n;0")  # evaluate is not subject to the page's Content-Security-Policy
        result: dict[str, Any] = page.evaluate(
            "(tags) => axe.run(document, {runOnly: {type: 'tag', values: tags}, resultTypes: ['violations']})", AXE_TAGS
        )
        checked += 1
        for violation in result.get("violations", []):
            if violation.get("impact") in BLOCKING_IMPACTS:
                nodes = violation.get("nodes", [])
                example = nodes[0].get("target", ["?"])[0] if nodes else "?"
                problems.append(f"{url}: [{violation['impact']}] {violation['id']} - {violation['help']} "
                                f"({len(nodes)} element(s), e.g. {example})")
    assert checked > 0
    assert problems == [], f"axe-core found {len(problems)} serious problem(s) on {checked} page(s):\n" + "\n".join(problems[:30])


@pytest.mark.kind("positive")
def test_text_has_enough_contrast(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """Text is readable against its background (WCAG AA: 4.5:1 for normal text, 3:1 for large text)."""
    limits = [THRESHOLDS["contrast"]["normal_text"], THRESHOLDS["contrast"]["large_text"]]
    page = new_context().new_page()
    problems: list[str] = []
    for url in site_pages(page, base_url, limit=5):
        page.goto(url)
        page.wait_for_timeout(SETTLE_MS)
        for item in page.evaluate(CONTRAST_JS, limits):
            problems.append(f"{url}: '{item['text']}' {item['ratio']}:1 (needs {item['needed']}:1) - {item['color']} on {item['background']}")
    assert problems == [], f"{len(problems)} text element(s) are hard to read:\n" + "\n".join(problems[:25])


@pytest.mark.kind("edge")
def test_keyboard_reaches_controls_with_visible_focus_and_no_trap(new_context: Callable[..., BrowserContext], base_url: str) -> None:
    """Using only the Tab key, focus moves through the page's controls, is always visible, and never gets stuck."""
    page: Page = new_context().new_page()
    page.goto(base_url + "/")
    page.wait_for_timeout(SETTLE_MS)
    controls = {item["index"]: item for item in page.evaluate(FOCUSABLE_JS)}
    if not controls:
        pytest.skip("The start page has no keyboard-focusable controls")
    page.evaluate("document.activeElement && document.activeElement.blur && document.activeElement.blur()")
    reached: list[str] = []
    invisible: list[str] = []
    stuck = 0
    previous = None
    for _ in range(min(len(controls) + 10, MAX_TABS)):
        page.keyboard.press("Tab")
        active = page.evaluate(ACTIVE_JS)
        if active is None:
            break  # focus left the page: the whole tab order was walked
        key = active["index"] or f"{active['tag']}:{active['name']}"
        stuck = stuck + 1 if key == previous else 0
        if stuck >= 3:
            pytest.fail(f"Keyboard trap: focus stays on <{active['tag']}> '{active['name']}' after pressing Tab repeatedly")
        previous = key
        if key not in reached:
            reached.append(key)
            before = controls.get(active["index"] or "", {}).get("style")
            if before is not None and before == active["style"]:
                invisible.append(f"<{active['tag']}> '{active['name']}'")
    assert reached, "Pressing Tab never moved the focus to any control"
    assert invisible == [], (
        f"{len(invisible)} control(s) show no visible change when focused with the keyboard: {invisible[:10]}. "
        "Keyboard users cannot see where they are."
    )

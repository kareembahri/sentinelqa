"""Print the HTML report to PDF with the Chromium that is already installed for the QA tests.

The browser runs with JavaScript disabled, offline, and with every network request
blocked, so the report cannot load or run anything while it is printed.
"""

from playwright.sync_api import Route, sync_playwright

FOOTER = (
    "<div style='font-size:8px;width:100%;text-align:center;color:#64748b;font-family:sans-serif'>"
    "SentinelQA report · page <span class='pageNumber'></span> of <span class='totalPages'></span></div>"
)


def html_to_pdf(html: str) -> bytes:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=["--disable-dev-shm-usage"])
        try:
            context = browser.new_context(java_script_enabled=False, offline=True)
            page = context.new_page()

            def block(route: Route) -> None:
                route.abort()

            page.route("**/*", block)
            page.set_content(html, wait_until="load", timeout=30_000)
            return page.pdf(
                format="A4",
                print_background=True,
                display_header_footer=True,
                header_template="<span></span>",
                footer_template=FOOTER,
                margin={"top": "16mm", "bottom": "16mm", "left": "12mm", "right": "12mm"},
            )
        finally:
            browser.close()

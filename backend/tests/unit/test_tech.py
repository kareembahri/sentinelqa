"""Unit tests for technology detection (headers, cookies and page source only)."""

from worker.scanner.fetcher import FetchResponse
from worker.scanner.tech import detect


def response(headers: dict[str, str] | None = None, cookies: tuple[str, ...] = ()) -> FetchResponse:
    return FetchResponse(url="https://shop.example/", status_code=200, headers=headers or {}, body=b"", elapsed_ms=1, set_cookies=cookies)


def test_headers_and_cookies() -> None:
    found = detect(response({"server": "Apache/2.4.58 (Ubuntu)", "x-powered-by": "PHP/8.2.12"}, ("PHPSESSID=abc; path=/",)))
    assert found == ["Apache 2.4.58", "PHP 8.2.12"]


def test_page_source() -> None:
    page = ('<meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/themes/x/style.css">'
            '<script src="https://www.googletagmanager.com/gtag/js"></script><app-root ng-version="17.1.0"></app-root>')
    assert detect(response(), page) == ["Angular 17.1.0", "Google Analytics", "Google Tag Manager", "WordPress 6.4.2"]


def test_nothing_known() -> None:
    assert detect(response({"server": "custom"}), "<html><body>hello</body></html>") == []

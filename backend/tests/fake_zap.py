"""A fake OWASP ZAP for tests: records every call, never sends a request."""

from typing import Any

from worker.security.active import ZapUnavailable

SQLI_ALERT: dict[str, Any] = {
    "pluginId": "40018",
    "alert": "SQL Injection - SQLite",
    "riskcode": "3",
    "confidence": "Medium",
    "url": "http://juice-shop:3000/rest/products/search?q=%27",
    "param": "q",
    "method": "GET",
    "attack": "'",
    "evidence": "SQLITE_ERROR",
    "other": "RDBMS [SQLite] likely, given error message",
    "solution": "Use parameterised queries.",
    "reference": "https://owasp.org/www-community/attacks/SQL_Injection\nhttps://example/other",
    "cweid": "89",
    "messageId": "17",
    "tags": {"OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/", "WSTG-v42-INPV-05": "x"},
}


def header_alert(url: str) -> dict[str, Any]:
    return {
        "pluginId": "10038",
        "alert": "Content Security Policy (CSP) Header Not Set",
        "riskcode": "2",
        "confidence": "High",
        "url": url,
        "param": "",
        "method": "GET",
        "attack": "",
        "evidence": "",
        "solution": "Set a Content-Security-Policy header.",
        "cweid": "693",
        "messageId": "3",
        "tags": {"OWASP_2021_A05": "x"},
    }


class FakeZap:
    def __init__(
        self,
        alerts: list[dict[str, Any]] | None = None,
        *,
        unavailable_for: int = 0,
        spider_steps: int = 2,
        scan_steps: int = 3,
        on_poll: Any = None,
    ) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self._alerts = alerts if alerts is not None else [SQLI_ALERT]
        self._unavailable_for = unavailable_for
        self._spider = 0
        self._scan = 0
        self._spider_steps = spider_steps
        self._scan_steps = scan_steps
        self._on_poll = on_poll
        self.closed = False

    def version(self) -> str:
        self.calls.append(("version",))
        if self._unavailable_for > 0:
            self._unavailable_for -= 1
            raise ZapUnavailable("OWASP ZAP is not reachable (ConnectError)")
        return "2.16.1"

    def new_session(self) -> None:
        self.calls.append(("new_session",))

    def set_protected_mode(self) -> None:
        self.calls.append(("protect",))

    def create_context(self, name: str, include_regex: str) -> str:
        self.calls.append(("context", name, include_regex))
        return "1"

    def access_url(self, url: str) -> None:
        self.calls.append(("access", url))

    def start_spider(self, url: str, context_name: str, max_minutes: int) -> str:
        self.calls.append(("spider", url, context_name, max_minutes))
        return "5"

    def spider_progress(self, scan_id: str) -> int:
        self._spider += 1
        return min(100, self._spider * 100 // self._spider_steps)

    def stop_spider(self, scan_id: str) -> None:
        self.calls.append(("stop_spider",))

    def start_ajax_spider(self, url: str, context_name: str, max_minutes: int) -> None:
        self.calls.append(("ajax", url, max_minutes))

    def ajax_spider_running(self) -> bool:
        return False

    def stop_ajax_spider(self) -> None:
        self.calls.append(("stop_ajax",))

    def passive_records_left(self) -> int:
        return 0

    def start_active_scan(self, url: str, context_id: str, max_minutes: int) -> str:
        self.calls.append(("ascan", url, context_id, max_minutes))
        return "9"

    def active_scan_progress(self, scan_id: str) -> int:
        if self._on_poll is not None:
            self._on_poll()
        self._scan += 1
        return min(100, self._scan * 100 // self._scan_steps)

    def stop_active_scan(self, scan_id: str) -> None:
        self.calls.append(("stop_ascan",))

    def alerts(self, base_url: str, start: int, count: int) -> list[dict[str, Any]]:
        self.calls.append(("alerts", base_url, start))
        return self._alerts[start : start + count]

    def message(self, message_id: str) -> dict[str, Any] | None:
        return {
            "requestHeader": "GET http://juice-shop:3000/rest/products/search?q=' HTTP/1.1\r\n",
            "requestBody": "",
            "responseHeader": "HTTP/1.1 500 Internal Server Error\r\n",
            "responseBody": '{"error":{"message":"SQLITE_ERROR: near \\"\'\\": syntax error"}}',
        }

    def close(self) -> None:
        self.closed = True

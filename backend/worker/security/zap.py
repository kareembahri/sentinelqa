"""Client for the OWASP ZAP daemon's JSON API (the real implementation of ZapApi).

The API key travels in the X-ZAP-API-Key header (never in URLs, so it does not
end up in logs). ZAP is reachable only inside the Docker lab network.
"""

from typing import Any

import httpx

from worker.security.active import ZapUnavailable


class ZapClient:
    def __init__(
        self, base_url: str, api_key: str, *, timeout_s: float = 60, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"X-ZAP-API-Key": api_key},
            timeout=httpx.Timeout(timeout_s),
            trust_env=False,
            transport=transport,
        )

    def _call(self, component: str, kind: str, name: str, **params: Any) -> dict[str, Any]:
        try:
            response = self._client.get(
                f"/JSON/{component}/{kind}/{name}/", params={key: str(value) for key, value in params.items()}
            )
        except httpx.HTTPError as exc:
            raise ZapUnavailable(f"OWASP ZAP is not reachable ({exc.__class__.__name__})") from exc
        if response.status_code != 200:
            raise ZapUnavailable(f"OWASP ZAP rejected {component}/{name} (HTTP {response.status_code})")
        try:
            data = response.json()
        except ValueError as exc:
            raise ZapUnavailable("OWASP ZAP returned an invalid response") from exc
        if not isinstance(data, dict):
            raise ZapUnavailable("OWASP ZAP returned an unexpected response")
        return data

    def close(self) -> None:
        self._client.close()

    # -- core
    def version(self) -> str:
        return str(self._call("core", "view", "version")["version"])

    def new_session(self) -> None:
        self._call("core", "action", "newSession", overwrite="true")

    def set_protected_mode(self) -> None:
        self._call("core", "action", "setMode", mode="protect")

    def create_context(self, name: str, include_regex: str) -> str:
        context_id = str(self._call("context", "action", "newContext", contextName=name)["contextId"])
        self._call("context", "action", "includeInContext", contextName=name, regex=include_regex)
        # Protect mode only allows attacks on URLs that are "in scope".
        self._call("context", "action", "setContextInScope", contextName=name, booleanInScope="true")
        return context_id

    def access_url(self, url: str) -> None:
        self._call("core", "action", "accessUrl", url=url, followRedirects="false")

    def message(self, message_id: str) -> dict[str, Any] | None:
        try:
            message = self._call("core", "view", "message", id=message_id).get("message")
        except ZapUnavailable:
            return None
        return message if isinstance(message, dict) else None

    # -- spiders
    def start_spider(self, url: str, context_name: str, max_minutes: int) -> str:
        self._call("spider", "action", "setOptionMaxDuration", Integer=max_minutes)
        return str(
            self._call("spider", "action", "scan", url=url, contextName=context_name, recurse="true", subtreeOnly="true")[
                "scan"
            ]
        )

    def spider_progress(self, scan_id: str) -> int:
        return int(self._call("spider", "view", "status", scanId=scan_id)["status"])

    def stop_spider(self, scan_id: str) -> None:
        self._call("spider", "action", "stop", scanId=scan_id)

    def start_ajax_spider(self, url: str, context_name: str, max_minutes: int) -> None:
        self._call("ajaxSpider", "action", "setOptionMaxDuration", Integer=max_minutes)
        self._call("ajaxSpider", "action", "scan", url=url, contextName=context_name, subtreeOnly="true")

    def ajax_spider_running(self) -> bool:
        return str(self._call("ajaxSpider", "view", "status")["status"]) == "running"

    def stop_ajax_spider(self) -> None:
        self._call("ajaxSpider", "action", "stop")

    # -- passive and active scanning
    def passive_records_left(self) -> int:
        return int(self._call("pscan", "view", "recordsToScan")["recordsToScan"])

    def start_active_scan(self, url: str, context_id: str, max_minutes: int) -> str:
        self._call("ascan", "action", "setOptionMaxScanDurationInMins", Integer=max_minutes)
        self._call("ascan", "action", "setOptionMaxRuleDurationInMins", Integer=max(1, max_minutes // 3))
        return str(
            self._call("ascan", "action", "scan", url=url, recurse="true", inScopeOnly="true", contextId=context_id)[
                "scan"
            ]
        )

    def active_scan_progress(self, scan_id: str) -> int:
        return int(self._call("ascan", "view", "status", scanId=scan_id)["status"])

    def stop_active_scan(self, scan_id: str) -> None:
        self._call("ascan", "action", "stop", scanId=scan_id)

    def alerts(self, base_url: str, start: int, count: int) -> list[dict[str, Any]]:
        alerts = self._call("alert", "view", "alerts", baseurl=base_url, start=start, count=count).get("alerts", [])
        return [alert for alert in alerts if isinstance(alert, dict)]

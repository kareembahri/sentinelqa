"""Unit tests for the real ZAP API client, against a mocked HTTP layer (no ZAP needed)."""

import httpx
import pytest

from worker.security.active import ZapUnavailable
from worker.security.zap import ZapClient

API_KEY = "test-zap-key"


def make_client(handler):  # type: ignore[no-untyped-def]
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return ZapClient("http://zap:8080/", API_KEY, transport=httpx.MockTransport(record)), seen


def test_api_key_is_sent_in_a_header_never_in_the_url() -> None:
    client, seen = make_client(lambda request: httpx.Response(200, json={"version": "2.16.1"}))
    assert client.version() == "2.16.1"
    assert seen[0].headers["X-ZAP-API-Key"] == API_KEY
    assert API_KEY not in str(seen[0].url)
    assert seen[0].url.path == "/JSON/core/view/version/"


def test_context_is_created_included_and_marked_in_scope() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"contextId": "4", "Result": "OK"})

    client, seen = make_client(handler)
    assert client.create_context("sentinelqa", "^http://juice\\-shop:3000(/.*)?$") == "4"
    paths = [request.url.path for request in seen]
    assert paths == [
        "/JSON/context/action/newContext/",
        "/JSON/context/action/includeInContext/",
        "/JSON/context/action/setContextInScope/",
    ]
    assert seen[1].url.params["regex"] == "^http://juice\\-shop:3000(/.*)?$"


def test_active_scan_sets_time_limits_and_in_scope_only() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"scan": "7", "Result": "OK"})

    client, seen = make_client(handler)
    assert client.start_active_scan("http://juice-shop:3000/", "4", 12) == "7"
    assert seen[0].url.params["Integer"] == "12"
    assert seen[1].url.params["Integer"] == "4"  # per-rule limit = a third of the total
    assert seen[2].url.params["inScopeOnly"] == "true"
    assert seen[2].url.params["contextId"] == "4"


def test_http_errors_become_zap_unavailable() -> None:
    client, _ = make_client(lambda request: httpx.Response(403, json={"code": "bad_api_key"}))
    with pytest.raises(ZapUnavailable, match="HTTP 403"):
        client.version()


def test_connection_errors_become_zap_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client, _ = make_client(handler)
    with pytest.raises(ZapUnavailable, match="not reachable"):
        client.version()


def test_message_lookup_failure_is_not_fatal() -> None:
    client, _ = make_client(lambda request: httpx.Response(500))
    assert client.message("1") is None


def test_alerts_and_progress_parsing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/alerts/"):
            return httpx.Response(200, json={"alerts": [{"alert": "x"}, "junk"]})
        return httpx.Response(200, json={"status": "42"})

    client, seen = make_client(handler)
    assert client.alerts("http://juice-shop:3000", 0, 500) == [{"alert": "x"}]
    assert seen[0].url.params["baseurl"] == "http://juice-shop:3000"
    assert client.spider_progress("1") == 42

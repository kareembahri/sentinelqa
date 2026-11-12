"""Unit tests for SentinelQA's passive security checks (fake website, no network)."""

import shlex

import pytest

from tests.fakes import BASE, FakeFetcher, FakePage
from worker.scanner.fetcher import FetchError
from worker.scanner.scope import Scope
from worker.security.checks import CORS_PROBE_ORIGIN, PassiveChecks, _curl, classify

SCOPE = Scope.from_base_url(f"{BASE}/")

HARDENED_HEADERS = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}

JUICE_LIKE_HOME = (
    '<html lang="en"><head><title>Shop</title>'
    '<link rel="stylesheet" href="//cdnjs.cloudflare.com/ajax/libs/cookieconsent2/3.1.0/cookieconsent.min.css">'
    '<script src="//cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js"></script>'
    '<script src="https://cdn.example/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
    '<script src="main.js"></script></head><body></body></html>'
)

LISTING = (
    '<html><head><title>listing directory /ftp/</title></head><body>'
    '<a href="/ftp/legal.md">legal.md</a><a href="/ftp/package.json.bak">package.json.bak</a></body></html>'
)

STACK_PAGE = (
    "<html><body><h1>OWASP Juice Shop (Express ^4.21.0)</h1><h2><em>403</em> Error: Only .md and .pdf files are allowed!</h2>"
    "<ul id='stacktrace'><li> &nbsp; &nbsp;at verify (/juice-shop/build/routes/fileServer.js:59:16)</li>"
    "<li> &nbsp; &nbsp;at /juice-shop/node_modules/express/lib/router/layer.js:95:5</li></ul></body></html>"
)


def juice_like_site() -> dict[str, FakePage]:
    return {
        f"{BASE}/": FakePage(
            body=JUICE_LIKE_HOME,
            headers={"x-powered-by": "Express", "access-control-allow-origin": "*", "x-frame-options": "SAMEORIGIN"},
            cookies=["language=en; Path=/", "session_id=abc; Path=/; HttpOnly"],
        ),
        f"{BASE}/robots.txt": FakePage(body="User-agent: *\nDisallow: /ftp\nDisallow: /*.bak$\n", content_type="text/plain"),
        f"{BASE}/ftp": FakePage(status=301, headers={"location": "/ftp/"}),
        f"{BASE}/ftp/": FakePage(body=LISTING),
        f"{BASE}/ftp/legal.md": FakePage(body="# Legal", content_type="text/markdown"),
        f"{BASE}/ftp/package.json.bak": FakePage(status=403, body=STACK_PAGE),
    }


def run(site: dict[str, FakePage], scope: Scope = SCOPE):  # type: ignore[no-untyped-def]
    fetcher = FakeFetcher(site)
    findings = PassiveChecks(fetcher, scope).run()
    return {finding.check_id: finding for finding in findings}, findings, fetcher


def test_hardened_page_has_no_header_findings() -> None:
    by_id, _, _ = run({f"{BASE}/": FakePage(body="<html><title>x</title></html>", headers=HARDENED_HEADERS)})
    assert {"missing_csp", "missing_frame_protection", "missing_nosniff", "missing_referrer_policy"}.isdisjoint(by_id)


def test_missing_headers_are_reported_with_evidence_and_owasp_mapping() -> None:
    by_id, _, _ = run({f"{BASE}/": FakePage(body="<html><title>x</title></html>")})
    csp = by_id["missing_csp"]
    assert csp.severity == "medium"
    assert csp.cwe == "CWE-693"
    assert csp.owasp_category == "A05:2021-Security Misconfiguration"
    assert csp.evidence == {"request": f"GET {BASE}/", "status": 200, "header": "Content-Security-Policy", "value": None}
    assert "curl" in csp.reproduction_steps
    assert csp.remediation and csp.verification_guidance
    assert by_id["missing_frame_protection"].cwe == "CWE-1021"
    assert by_id["missing_nosniff"].severity == "low"
    assert by_id["missing_referrer_policy"].severity == "info"
    assert "missing_hsts" not in by_id  # HSTS only matters on HTTPS


def test_frame_ancestors_counts_as_clickjacking_protection() -> None:
    headers = {**HARDENED_HEADERS, "content-security-policy": "frame-ancestors 'self'"}
    by_id, _, _ = run({f"{BASE}/": FakePage(body="<html></html>", headers=headers)})
    assert "missing_frame_protection" not in by_id


def test_weak_csp_keywords() -> None:
    headers = {**HARDENED_HEADERS, "content-security-policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'"}
    by_id, _, _ = run({f"{BASE}/": FakePage(body="<html></html>", headers=headers)})
    assert by_id["weak_csp"].title == "Content-Security-Policy allows 'unsafe-inline' and 'unsafe-eval'"


def test_juice_like_site_findings() -> None:
    by_id, findings, _ = run(juice_like_site())
    assert by_id["plain_http"].owasp_category == "A02:2021-Cryptographic Failures"
    assert by_id["disclosure_x-powered-by"].evidence["value"] == "Express"
    assert by_id["permissive_cors"].severity == "low"
    assert by_id["robots_hidden_paths"].evidence["disallowed_paths"] == ["/ftp"]  # wildcard entry ignored

    listing = by_id["directory_listing"]
    assert listing.url == f"{BASE}/ftp/"
    assert f"{BASE}/ftp/package.json.bak" in listing.evidence["listed_entries"]

    trace = by_id["stack_trace_disclosure"]
    assert trace.cwe == "CWE-209"
    assert "fileServer.js:59:16" in trace.evidence["excerpt"]

    sri = [f for f in findings if f.check_id == "missing_sri"]
    assert {(f.evidence["tag"], f.severity) for f in sri} == {("script", "medium"), ("stylesheet", "low")}
    assert all("cdnjs.cloudflare.com" in f.evidence["resource"] for f in sri)  # the integrity-protected one is fine
    assert all(f.owasp_category == "A08:2021-Software and Data Integrity Failures" for f in sri)


def test_cookie_flags() -> None:
    _, findings, _ = run(juice_like_site())
    cookie_findings = {(f.check_id, f.parameter): f.severity for f in findings if f.category == "cookies"}
    assert cookie_findings == {
        ("cookie_no_httponly", "language"): "low",  # not session-like
        ("cookie_no_samesite", "language"): "low",
        ("cookie_no_samesite", "session_id"): "low",
    }


def test_session_cookie_without_httponly_is_medium_and_secure_needed_on_https() -> None:
    secure_base = "https://shop.example"
    site = {f"{secure_base}/": FakePage(body="<html></html>", headers=HARDENED_HEADERS, cookies=["auth_token=x; Path=/"])}
    fetcher = FakeFetcher(site)
    findings = PassiveChecks(fetcher, Scope.from_base_url(f"{secure_base}/")).run()
    flags = {f.check_id: f.severity for f in findings if f.category == "cookies"}
    assert flags == {"cookie_no_httponly": "medium", "cookie_no_secure": "medium", "cookie_no_samesite": "low"}
    assert any(f.check_id == "missing_hsts" for f in findings)


@pytest.mark.parametrize(
    ("allow_origin", "credentials", "expected"),
    [(CORS_PROBE_ORIGIN, "true", "high"), (CORS_PROBE_ORIGIN, None, "medium"), ("*", None, "low"), ("https://app.example", None, None)],
)
def test_cors_policies(allow_origin: str, credentials: str | None, expected: str | None) -> None:
    headers = {**HARDENED_HEADERS, "access-control-allow-origin": allow_origin}
    if credentials:
        headers["access-control-allow-credentials"] = credentials
    by_id, _, fetcher = run({f"{BASE}/": FakePage(body="<html></html>", headers=headers)})
    assert {"Origin": CORS_PROBE_ORIGIN} in fetcher.request_headers
    assert (by_id["permissive_cors"].severity if "permissive_cors" in by_id else None) == expected


def test_server_header_only_reported_with_a_version() -> None:
    plain, _, _ = run({f"{BASE}/": FakePage(body="<html></html>", headers={"server": "nginx"})})
    versioned, _, _ = run({f"{BASE}/": FakePage(body="<html></html>", headers={"server": "nginx/1.25.3"})})
    assert "disclosure_server" not in plain
    assert versioned["disclosure_server"].evidence["value"] == "nginx/1.25.3"


def test_checks_never_leave_the_scope() -> None:
    site = juice_like_site()
    site[f"{BASE}/robots.txt"] = FakePage(body="Disallow: /go\n", content_type="text/plain")
    site[f"{BASE}/go"] = FakePage(status=302, headers={"location": "http://169.254.169.254/latest/"})
    _, _, fetcher = run(site)
    assert all(url.startswith(BASE) for url in fetcher.requests)
    assert not any("cdnjs" in url for url in fetcher.requests)  # third-party files are inspected, never fetched


def test_only_get_requests_with_no_attack_payloads() -> None:
    _, _, fetcher = run(juice_like_site())
    for url in fetcher.requests:
        assert "'" not in url and "<" not in url and "script" not in url.lower()


def test_guard_runs_before_every_request() -> None:
    fetcher = FakeFetcher(juice_like_site())
    calls: list[int] = []
    checks = PassiveChecks(fetcher, SCOPE, before_request=lambda: calls.append(1))
    checks.run()
    assert len(calls) == len(fetcher.requests) == checks.requests


def test_unreachable_target_raises() -> None:
    with pytest.raises(FetchError):
        PassiveChecks(FakeFetcher({f"{BASE}/": FakePage(error="connection")}), SCOPE).run()


def test_classify_confirms_only_reproduced_findings() -> None:
    first = PassiveChecks(FakeFetcher(juice_like_site()), SCOPE).run()
    second_site = juice_like_site()
    second_site[f"{BASE}/"].headers["x-powered-by"] = ""  # disappeared on the second run
    second = PassiveChecks(FakeFetcher(second_site), SCOPE).run()

    statuses = {finding.check_id: status for finding, status in classify(first, second)}
    assert statuses["missing_csp"] == "confirmed"
    assert statuses["robots_hidden_paths"] == "informational"
    assert statuses["disclosure_x-powered-by"] == "suspected"
    flaky = next(f for f in first if f.check_id == "disclosure_x-powered-by")
    assert "Not reproduced" in flaky.evidence["note"]


def test_relative_links_in_a_listing_resolve_like_a_browser() -> None:
    """Juice Shop's /ftp listing (no trailing slash) uses links such as 'ftp/legal.md'."""
    site = juice_like_site()
    site[f"{BASE}/ftp"] = FakePage(
        body='<title>listing directory /ftp</title><a href="/">~</a><a href="ftp">~ / ftp</a>'
        '<a href="ftp/legal.md">legal.md</a><a href="ftp/package.json.bak">package.json.bak</a>'
    )
    by_id, _, fetcher = run(site)
    entries = by_id["directory_listing"].evidence["listed_entries"]
    assert entries == [f"{BASE}/ftp/legal.md", f"{BASE}/ftp/package.json.bak"]
    assert not any("/ftp/ftp" in url for url in fetcher.requests)
    assert by_id["stack_trace_disclosure"].evidence["request"] == f"GET {BASE}/ftp/package.json.bak"


def test_parent_link_detection_uses_whole_path_segments() -> None:
    from worker.security.checks import _is_same_or_parent

    assert _is_same_or_parent(f"{BASE}/", f"{BASE}/ftp")
    assert _is_same_or_parent(f"{BASE}/ftp/", f"{BASE}/ftp")
    assert not _is_same_or_parent(f"{BASE}/f", f"{BASE}/ftp")  # a file named "f" is not a parent of "ftp"
    assert not _is_same_or_parent(f"{BASE}/ftp/a.md", f"{BASE}/ftp")


def test_curl_command_is_safe_to_copy_even_for_hostile_urls() -> None:
    command = _curl("http://juice-shop:3000/x';touch /tmp/pwned;'")
    assert shlex.split(command)[-1] == "http://juice-shop:3000/x';touch /tmp/pwned;'"  # one argument, nothing runs
    assert _curl("http://juice-shop:3000/").endswith(" http://juice-shop:3000/")

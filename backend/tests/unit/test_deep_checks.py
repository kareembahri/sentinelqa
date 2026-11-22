"""Unit tests for the deeper passive checks (fake website, no network)."""

from datetime import UTC, datetime, timedelta

import pytest

from tests.fakes import BASE, FakeFetcher, FakePage
from worker.scanner.scope import Scope
from worker.security import libraries
from worker.security.checks import PassiveChecks
from worker.security.deep_checks import REDIRECT_PROBE
from worker.security.tls import TlsReport

SCOPE = Scope.from_base_url(f"{BASE}/")
SECURE = "https://shop.example"
SECURE_SCOPE = Scope.from_base_url(f"{SECURE}/")
HARDENED = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


def run(site: dict[str, FakePage], scope: Scope = SCOPE, **kwargs):  # type: ignore[no-untyped-def]
    fetcher = FakeFetcher(site)
    checks = PassiveChecks(fetcher, scope, **kwargs)
    findings = checks.run()
    by_id: dict[str, list] = {}  # type: ignore[type-arg]
    for finding in findings:
        by_id.setdefault(finding.check_id, []).append(finding)
    return by_id, fetcher, checks


def home(body: str = "", headers: dict[str, str] | None = None, **kwargs: object) -> FakePage:
    return FakePage(body=f"<html><head><title>Shop</title></head><body>{body}</body></html>", headers=headers or HARDENED, **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------- exposed files

def test_exposed_env_and_git_are_found_with_redacted_evidence() -> None:
    by_id, _, _ = run({
        f"{BASE}/": home(),
        f"{BASE}/.env": FakePage(body="APP_ENV=production\nDB_PASSWORD=SuperSecret123\n", content_type="text/plain"),
        f"{BASE}/.git/HEAD": FakePage(body="ref: refs/heads/main\n", content_type="text/plain"),
    })
    env = by_id["exposed_env"][0]
    assert env.severity == "high" and env.cwe == "CWE-538"
    assert "SuperSecret123" not in env.evidence["excerpt"]  # secrets are masked in the report
    assert "DB_PASSWORD=Su••••" in env.evidence["excerpt"]
    assert by_id["exposed_git_head"][0].severity == "high"


def test_single_page_apps_that_answer_every_address_cause_no_false_alarms() -> None:
    index = "<html><head><title>App</title></head><body><app-root></app-root></body></html>"

    class Spa(FakeFetcher):
        def fetch(self, url, *, read_body, headers=None):  # type: ignore[no-untyped-def]
            if url not in self.pages:
                self.pages[url] = FakePage(body=index, headers=HARDENED)
            return super().fetch(url, read_body=read_body, headers=headers)

    fetcher = Spa({f"{BASE}/": FakePage(body=index, headers=HARDENED)})
    findings = PassiveChecks(fetcher, SCOPE).run()
    assert not [f for f in findings if f.category == "exposed_files"]


def test_backup_copy_and_source_map_are_found() -> None:
    by_id, _, _ = run({
        f"{BASE}/": home('<script src="/app.js"></script>'),
        f"{BASE}/app.js": FakePage(body="console.log(1)\n//# sourceMappingURL=app.js.map", content_type="application/javascript"),
        f"{BASE}/app.js.map": FakePage(body='{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}', content_type="application/json"),
        f"{BASE}/app.js.bak": FakePage(body="const apiKey = 'abc'", content_type="application/octet-stream"),
    })
    assert by_id["exposed_backup_copy"][0].url == f"{BASE}/app.js.bak"
    assert by_id["exposed_source_map"][0].cwe == "CWE-540"


# ---------------------------------------------------------------- libraries

def test_outdated_library_found_from_its_address_and_from_its_banner() -> None:
    by_id, fetcher, _ = run({
        f"{BASE}/": home('<script src="//cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js"></script>'
                         '<script src="/vendor.js"></script><script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>'),
        f"{BASE}/vendor.js": FakePage(body="/**\n * @license\n * Lodash <https://lodash.com/>\n */\nvar VERSION = '4.17.15';",
                                      content_type="application/javascript"),
    })
    found = {f.parameter: f for f in by_id["vulnerable_js_library"]}
    assert set(found) == {"jquery@2.2.4", "lodash@4.17.15"}  # jQuery 3.7.1 is fine
    assert "CVE-2020-11022" in found["jquery@2.2.4"].evidence["cves"]
    assert found["lodash@4.17.15"].severity == "high"
    assert found["lodash@4.17.15"].owasp_category == "A06:2021-Vulnerable and Outdated Components"
    assert not any("cdnjs" in url or "code.jquery" in url for url in fetcher.requests)  # third-party files are never downloaded


def test_version_ranges() -> None:
    assert libraries.version_tuple("4.17.21") > libraries.version_tuple("4.17.9")
    assert not libraries.from_url("https://cdn.example/bootstrap/3.4.1/js/bootstrap.min.js")
    assert libraries.from_url("https://cdn.example/bootstrap/4.2.0/js/bootstrap.min.js")[0].fixed == "4.3.1"
    angular = libraries.from_source("/**\n * @license AngularJS v1.8.3\n */")[0]
    assert angular.fixed is None  # end of life: no fixed release exists


# ---------------------------------------------------------------- forms and login

def test_forms_without_csrf_token_and_password_over_http() -> None:
    by_id, _, _ = run({
        f"{BASE}/": home('<a href="/login">Log in</a><form method="get" action="/search"><input name="q"></form>'),
        f"{BASE}/login": home('<form method="post" action="/session"><input name="email">'
                              '<input type="password" name="password"></form>'
                              '<form method="post" action="/newsletter"><input type="hidden" name="csrf_token" value="x">'
                              '<input name="email"></form>', headers={**HARDENED, "content-security-policy": "default-src 'self'"}),
    })
    csrf = by_id["form_without_csrf_token"]
    assert [f.parameter for f in csrf] == [f"{BASE}/session"]  # the search form is GET, the newsletter has a token
    assert csrf[0].confidence == "low"  # needs a human to confirm
    assert by_id["password_over_http"][0].url == f"{BASE}/login"
    login = by_id["login_frameable"][0]
    assert login.url == f"{BASE}/login" and login.cwe == "CWE-1021"


def test_login_page_with_frame_protection_is_not_reported() -> None:
    by_id, _, _ = run({
        f"{BASE}/": home('<a href="/login">Log in</a>'),
        f"{BASE}/login": home('<input type="password" name="p">', headers={**HARDENED, "x-frame-options": "DENY"}),
    })
    assert "login_frameable" not in by_id


def test_https_form_posting_to_http_and_mixed_content() -> None:
    by_id, _, _ = run({
        f"{SECURE}/": FakePage(
            body='<form method="post" action="http://shop.example/login"><input type="hidden" name="token">'
                 '<input type="password" name="p"></form>'
                 '<script src="http://cdn.example/a.js"></script><img src="http://cdn.example/a.png" alt="">',
            headers={**HARDENED, "strict-transport-security": "max-age=31536000; includeSubDomains"},
        ),
    }, SECURE_SCOPE)
    assert by_id["form_posts_to_http"][0].severity == "high"  # it carries a password
    mixed = {f.evidence["tag"]: f.severity for f in by_id["mixed_content"]}
    assert mixed == {"script": "medium", "img": "low"}


def test_logout_and_delete_links_are_never_visited() -> None:
    _, fetcher, _ = run({f"{BASE}/": home('<a href="/logout">Out</a><a href="/account/delete">Delete</a><a href="/about">About</a>')})
    assert f"{BASE}/about" in fetcher.requests
    assert not any("logout" in url or "delete" in url for url in fetcher.requests)


# ---------------------------------------------------------------- redirects and methods

def test_open_redirect_is_proven_with_a_harmless_probe_address() -> None:
    probe = f"{BASE}/redirect?to=https%3A%2F%2Fsentinelqa-redirect-probe.invalid%2F"
    by_id, fetcher, _ = run({
        f"{BASE}/": home('<a href="/redirect?to=/home">Home</a><a href="/go?next=/a">A</a>'),
        probe: FakePage(status=302, headers={"location": REDIRECT_PROBE}),
        f"{BASE}/go?next=https%3A%2F%2Fsentinelqa-redirect-probe.invalid%2F": FakePage(status=302, headers={"location": "/a"}),
    })
    redirects = by_id["open_redirect"]
    assert [(f.parameter, f.cwe) for f in redirects] == [("to", "CWE-601")]  # /go ignores outside addresses
    assert not any("sentinelqa-redirect-probe.invalid" in url and not url.startswith(BASE) for url in fetcher.requests)


def test_dangerous_methods_are_asked_about_never_used() -> None:
    by_id, fetcher, _ = run({
        f"{BASE}/": home(),
        f"OPTIONS {BASE}/": FakePage(status=200, headers={"allow": "GET, HEAD, PUT, DELETE, OPTIONS"}),
        f"TRACE {BASE}/": FakePage(status=200, echo_request=True, content_type="message/http"),
    })
    assert by_id["dangerous_http_methods"][0].title == "Server says it accepts PUT, DELETE"
    assert by_id["trace_enabled"][0].confidence == "high"
    assert fetcher.methods == ["OPTIONS", "TRACE"]  # never PUT or DELETE


def test_trace_disabled_and_no_allow_header_report_nothing() -> None:
    by_id, _, _ = run({f"{BASE}/": home()})
    assert "trace_enabled" not in by_id and "dangerous_http_methods" not in by_id


# ---------------------------------------------------------------- TLS and HTTPS

def test_tls_problems_are_reported() -> None:
    report = TlsReport(host="shop.example", port=443, verify_error="certificate has expired",
                       not_after=datetime.now(UTC) + timedelta(days=5), legacy_accepted=["TLSv1", "TLSv1.1"], protocol="TLSv1.2")
    by_id, _, _ = run({f"{SECURE}/": home()}, SECURE_SCOPE, tls_inspector=lambda host, port: report)
    assert by_id["tls_certificate_invalid"][0].severity == "high"
    assert by_id["tls_certificate_expiring"][0].severity == "high"  # under a week left
    assert by_id["tls_legacy_protocol"][0].title == "Server still accepts TLSv1 and TLSv1.1"


def test_healthy_tls_and_https_redirect_report_nothing() -> None:
    report = TlsReport(host="shop.example", port=443, not_after=datetime.now(UTC) + timedelta(days=80), protocol="TLSv1.3")
    site = {
        f"{SECURE}/": home(headers={**HARDENED, "strict-transport-security": "max-age=31536000; includeSubDomains"}),
        "http://shop.example/": FakePage(status=301, headers={"location": f"{SECURE}/"}),
    }
    by_id, _, _ = run(site, SECURE_SCOPE, tls_inspector=lambda host, port: report)
    assert not {"tls_certificate_invalid", "tls_certificate_expiring", "tls_legacy_protocol", "no_https_redirect", "weak_hsts"} & set(by_id)


def test_missing_https_redirect_and_weak_hsts() -> None:
    by_id, _, _ = run({
        f"{SECURE}/": home(headers={**HARDENED, "strict-transport-security": "max-age=3600"}),
        "http://shop.example/": FakePage(body="<html>plain</html>"),
    }, SECURE_SCOPE)
    assert by_id["no_https_redirect"][0].url == "http://shop.example/"
    assert by_id["weak_hsts"][0].title == "HSTS max-age is too short"


def test_tls_checks_run_only_through_the_guard() -> None:
    calls: list[str] = []
    checks = PassiveChecks(FakeFetcher({f"{SECURE}/": home()}), SECURE_SCOPE, before_request=lambda: calls.append("guard"),
                           tls_inspector=lambda host, port: calls.append("tls") or TlsReport(host=host, port=port))  # type: ignore[func-returns-value]
    checks.run()
    assert calls.index("tls") > 0 and calls[calls.index("tls") - 1] == "guard"


# ---------------------------------------------------------------- headers, cookies, policy

def test_new_headers_and_security_txt() -> None:
    by_id, _, _ = run({f"{BASE}/": FakePage(body="<html><title>x</title></html>")})
    assert by_id["missing_permissions_policy"][0].severity == "low"
    assert by_id["missing_coop"][0].severity == "info"
    assert by_id["missing_corp"][0].severity == "info"
    assert by_id["missing_security_txt"][0].severity == "info"


def test_valid_and_expired_security_txt() -> None:
    future = (datetime.now(UTC) + timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
    good, _, _ = run({f"{BASE}/": home(), f"{BASE}/.well-known/security.txt":
                      FakePage(body=f"Contact: mailto:security@shop.example\nExpires: {future}\n", content_type="text/plain")})
    expired, _, _ = run({f"{BASE}/": home(), f"{BASE}/.well-known/security.txt":
                         FakePage(body="Contact: mailto:security@shop.example\nExpires: 2020-01-01T00:00:00Z\n", content_type="text/plain")})
    assert "missing_security_txt" not in good and "expired_security_txt" not in good
    assert expired["expired_security_txt"][0].severity == "low"


def test_cookie_lifetime_and_parent_domain() -> None:
    site = {f"{SECURE}/": home(cookies=[
        "session_id=x; Max-Age=7776000; Secure; HttpOnly; SameSite=Lax",
        "theme=dark; Domain=.example; Secure; HttpOnly; SameSite=Lax",
        "auth=y; Max-Age=3600; Secure; HttpOnly; SameSite=Strict",
    ])}
    by_id, _, _ = run(site, SECURE_SCOPE)
    assert [(f.parameter, f.evidence["lifetime_days"]) for f in by_id["cookie_long_lifetime"]] == [("session_id", 90)]
    assert [f.parameter for f in by_id["cookie_parent_domain"]] == ["theme"]


# ---------------------------------------------------------------- leaks

def test_internal_addresses_and_comments_are_reported_but_networks_are_not() -> None:
    by_id, _, _ = run({
        f"{BASE}/": home('<!-- TODO: remove test login, password is hunter2 --><!-- built by dev@shop.example -->'
                         '<script src="/config.js"></script>'),
        f"{BASE}/config.js": FakePage(body="const api = 'http://10.1.2.15:8080'; const allow = '10.0.0.0/8';",
                                      content_type="application/javascript"),
    })
    ips = by_id["internal_ip_disclosure"][0].evidence["addresses"]
    assert list(ips) == ["10.1.2.15"]
    comments = by_id["verbose_html_comments"][0]
    assert comments.severity == "low"
    assert "hunter2" not in str(comments.evidence)  # masked
    assert by_id["email_in_comments"][0].evidence["emails"] == ["dev@shop.example"]


# ---------------------------------------------------------------- safety

def test_every_request_stays_in_scope_and_passes_the_guard() -> None:
    calls: list[int] = []
    fetcher = FakeFetcher({
        f"{BASE}/": home('<a href="/a">A</a><a href="https://elsewhere.example/">B</a><script src="/x.js"></script>'
                         '<a href="/r?url=/a">R</a>'),
        f"{BASE}/a": home(),
    })
    checks = PassiveChecks(fetcher, SCOPE, before_request=lambda: calls.append(1))
    checks.run()
    assert all(url.startswith(BASE) for url in fetcher.requests)
    assert len(calls) == len(fetcher.requests) == checks.requests


@pytest.mark.parametrize("count", [3, 30])
def test_extra_pages_are_capped(count: int) -> None:
    links = "".join(f'<a href="/p{i}">{i}</a>' for i in range(count))
    site = {f"{BASE}/": home(links), **{f"{BASE}/p{i}": home() for i in range(count)}}
    _, fetcher, _ = run(site)
    visited = {url for url in fetcher.requests if url.startswith(f"{BASE}/p") and url.count("/") == 3 and "." not in url.rsplit("/", 1)[-1]}
    assert len(visited) == min(count, 15)


def test_steps_are_reported() -> None:
    steps: list[str] = []
    run({f"{BASE}/": home()}, on_step=steps.append)
    assert steps[0] == "Loading the start page"
    assert any("exposed files" in step for step in steps)

"""SentinelQA's own passive security checks.

"Passive" means these checks only send ordinary GET requests and read the
answers: no attack payloads, nothing that changes data. That makes them safe
for any authorized target, not only lab targets. (Active attacks come from
OWASP ZAP, and only against lab targets.)

Every finding carries:
- evidence: the exact request and the response values that prove it,
- reproduction steps, including a curl command,
- remediation and manual verification guidance,
- a CWE id and an OWASP Top 10 (2021) category.

Whether a finding is "confirmed" is decided by the caller, which runs the
checks twice and confirms only what reproduces (see worker/jobs.py).
"""

import re
import secrets
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from worker.scanner.fetcher import Fetcher, FetchError, FetchResponse
from worker.scanner.html import decode_body
from worker.scanner.scope import Scope

A02 = "A02:2021-Cryptographic Failures"
A05 = "A05:2021-Security Misconfiguration"
A08 = "A08:2021-Software and Data Integrity Failures"

REDIRECTS = frozenset({301, 302, 303, 307, 308})
SESSION_COOKIE_HINTS = re.compile(r"sess|token|auth|sid|jwt|login", re.IGNORECASE)
VERSION_IN_HEADER = re.compile(r"\d+\.\d+")
LISTING_PATTERNS = re.compile(r"<title>\s*(index of|listing directory)|directory listing for", re.IGNORECASE)
STACK_TRACE_PATTERNS = re.compile(
    r"at [\w$.<>]+ \([^)\n]*:\d+:\d+\)"  # Node.js / JavaScript
    r"|Traceback \(most recent call last\)"  # Python
    r"|\.java:\d+\)"  # Java
    r"|node_modules/"
    r"|SQLITE_ERROR|ORA-\d{5}|SQLSTATE\[",  # database errors
)
LINK_IN_LISTING = re.compile(r'href="([^"#?]+)"', re.IGNORECASE)
MAX_LISTING_ENTRIES_PROBED = 5
MAX_ROBOTS_PATHS = 20
CORS_PROBE_ORIGIN = "https://sentinelqa-cors-probe.invalid"


@dataclass
class FindingDraft:
    check_id: str
    title: str
    category: str
    severity: str  # critical | high | medium | low | info
    confidence: str  # high | medium | low
    url: str
    evidence: dict[str, Any]
    reproduction_steps: str
    remediation: str
    verification_guidance: str
    cwe: str | None
    owasp_category: str | None
    parameter: str | None = None

    @property
    def key(self) -> tuple[str, str, str | None]:
        return (self.check_id, self.url, self.parameter)


def _curl(url: str, extra: str = "") -> str:
    # The URL comes from the scanned site, so it is shell-quoted: a page linking to
    # "/x'; rm -rf ~" must not turn into a dangerous command when someone copies this line.
    return f"curl -s -D - -o /dev/null {extra}{shlex.quote(url)}".replace("  ", " ")


# ---------------------------------------------------------------- HTML helpers


class _ResourceParser(HTMLParser):
    """Collects <script src> and <link rel=stylesheet> tags with their integrity attribute."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: list[tuple[str, str, bool]] = []  # (tag, url, has_integrity)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: (value or "") for name, value in attrs}
        if tag == "script" and values.get("src"):
            self.resources.append(("script", values["src"], bool(values.get("integrity"))))
        elif tag == "link" and "stylesheet" in values.get("rel", "").lower() and values.get("href"):
            self.resources.append(("stylesheet", values["href"], bool(values.get("integrity"))))


def _is_same_or_parent(url: str, of: str) -> bool:
    """True if `url` is `of` itself or a folder above it (compared by whole path segments)."""
    url, of = url.rstrip("/"), of.rstrip("/")
    return of == url or of.startswith(url + "/")


# ---------------------------------------------------------------- the checks


class PassiveChecks:
    def __init__(
        self,
        fetcher: Fetcher,
        scope: Scope,
        *,
        before_request: Callable[[], None] = lambda: None,
    ) -> None:
        self.fetcher = fetcher
        self.scope = scope
        self.before_request = before_request
        self.requests = 0

    # -- requests -------------------------------------------------------

    def get(self, url: str, headers: dict[str, str] | None = None) -> FetchResponse | None:
        """GET, following redirects only while they stay inside the scope."""
        current = url
        for _ in range(5):
            self.before_request()
            self.requests += 1
            try:
                response = self.fetcher.fetch(current, read_body=True, headers=headers)
            except FetchError:
                return None
            location = response.headers.get("location")
            if response.status_code not in REDIRECTS or not location:
                return response
            following = self.scope.normalize(urljoin(current, location))
            if following is None or not self.scope.in_scope(following):
                return response
            current = following
        return None

    # -- individual checks ---------------------------------------------

    def headers(self, page: FetchResponse) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        h = page.headers
        csp = h.get("content-security-policy", "")
        evidence_base = {"request": f"GET {page.url}", "status": page.status_code}

        def missing(check_id: str, header: str, title: str, severity: str, cwe: str, why: str, fix: str) -> None:
            found.append(
                FindingDraft(
                    check_id=check_id,
                    title=title,
                    category="security_headers",
                    severity=severity,
                    confidence="high",
                    url=page.url,
                    evidence={**evidence_base, "header": header, "value": None},
                    reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Observe that no '{header}' header is present.",
                    remediation=fix,
                    verification_guidance=f"Check the response headers in the browser's developer tools (Network tab). {why}",
                    cwe=cwe,
                    owasp_category=A05,
                )
            )

        if page.is_html and not csp:
            missing(
                "missing_csp", "Content-Security-Policy", "Missing Content-Security-Policy header", "medium", "CWE-693",
                "Without a CSP, any injected script runs with the page's full privileges (XSS impact is larger).",
                "Send a Content-Security-Policy header, starting from default-src 'self' and allowing only the sources the page needs.",
            )
        if page.is_html and not h.get("x-frame-options") and "frame-ancestors" not in csp:
            missing(
                "missing_frame_protection", "X-Frame-Options", "Page can be framed by other sites (clickjacking)", "medium",
                "CWE-1021",
                "Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so other sites can embed the page invisibly.",
                "Send 'Content-Security-Policy: frame-ancestors 'self'' (or 'X-Frame-Options: DENY').",
            )
        if h.get("x-content-type-options", "").lower() != "nosniff":
            missing(
                "missing_nosniff", "X-Content-Type-Options", "Missing X-Content-Type-Options: nosniff", "low", "CWE-693",
                "Browsers may guess ('sniff') content types and run files as scripts.",
                "Send 'X-Content-Type-Options: nosniff' on every response.",
            )
        if page.url.startswith("https://") and "strict-transport-security" not in h:
            missing(
                "missing_hsts", "Strict-Transport-Security", "Missing Strict-Transport-Security (HSTS)", "low", "CWE-319",
                "Without HSTS, a user's first request can be downgraded to HTTP by an attacker on the network.",
                "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            )
        if "referrer-policy" not in h:
            missing(
                "missing_referrer_policy", "Referrer-Policy", "No Referrer-Policy header", "info", "CWE-200",
                "Full URLs (which may contain tokens) can leak to other sites through the Referer header.",
                "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
            )
        weak = [token for token in ("'unsafe-inline'", "'unsafe-eval'") if token in csp]
        if weak:
            found.append(
                FindingDraft(
                    check_id="weak_csp",
                    title=f"Content-Security-Policy allows {' and '.join(weak)}",
                    category="security_headers",
                    severity="low",
                    confidence="high",
                    url=page.url,
                    evidence={**evidence_base, "header": "Content-Security-Policy", "value": csp[:500]},
                    reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Read the Content-Security-Policy header.",
                    remediation="Remove 'unsafe-inline'/'unsafe-eval'; use nonces or hashes for the scripts that must run inline.",
                    verification_guidance="These keywords largely cancel the CSP's protection against injected scripts.",
                    cwe="CWE-693",
                    owasp_category=A05,
                )
            )
        return found

    def disclosure_headers(self, page: FetchResponse) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        for header in ("server", "x-powered-by"):
            value = page.headers.get(header)
            if not value or (header == "server" and not VERSION_IN_HEADER.search(value)):
                continue  # a bare "Server: nginx" reveals little; versions and frameworks do
            found.append(
                FindingDraft(
                    check_id=f"disclosure_{header}",
                    title=f"Technology disclosed in the {header.title()} header",
                    category="information_disclosure",
                    severity="low",
                    confidence="high",
                    url=page.url,
                    evidence={"request": f"GET {page.url}", "header": header.title(), "value": value[:200]},
                    reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Observe '{header.title()}: {value[:80]}'.",
                    remediation=f"Remove the {header.title()} header (or its version) so attackers cannot look up known vulnerabilities.",
                    verification_guidance="Confirm the value names a product or version. On its own this is low risk, but it speeds up targeted attacks.",
                    cwe="CWE-200",
                    owasp_category=A05,
                )
            )
        return found

    def cookies(self, page: FetchResponse) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        https = page.url.startswith("https://")
        for raw in page.set_cookies:
            name = raw.split("=", 1)[0].strip()
            attributes = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
            session_like = bool(SESSION_COOKIE_HINTS.search(name))
            problems: list[tuple[str, str, str, str, str]] = []
            if "httponly" not in attributes:
                problems.append(("cookie_no_httponly", "HttpOnly", "medium" if session_like else "low", "CWE-1004",
                                 "JavaScript (including injected scripts) can read this cookie."))
            if https and "secure" not in attributes:
                problems.append(("cookie_no_secure", "Secure", "medium", "CWE-614",
                                 "The cookie can be sent over unencrypted HTTP."))
            if "samesite" not in attributes:
                problems.append(("cookie_no_samesite", "SameSite", "low", "CWE-1275",
                                 "The cookie is sent on requests started by other sites (cross-site request forgery)."))
            for check_id, flag, severity, cwe, why in problems:
                found.append(
                    FindingDraft(
                        check_id=check_id,
                        title=f"Cookie '{name}' is missing the {flag} attribute",
                        category="cookies",
                        severity=severity,
                        confidence="high",
                        url=page.url,
                        parameter=name,
                        evidence={"request": f"GET {page.url}", "set_cookie": raw[:300], "missing": flag},
                        reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Find 'Set-Cookie: {name}=...' and note it has no {flag}.",
                        remediation=f"Set the {flag} attribute when issuing the '{name}' cookie.",
                        verification_guidance=f"{why} Check whether '{name}' carries anything sensitive; session cookies matter most.",
                        cwe=cwe,
                        owasp_category=A05,
                    )
                )
        return found

    def transport(self, page: FetchResponse) -> list[FindingDraft]:
        if not page.url.startswith("http://"):
            return []
        return [
            FindingDraft(
                check_id="plain_http",
                title="Site is served over unencrypted HTTP",
                category="transport",
                severity="medium",
                confidence="high",
                url=page.url,
                evidence={"request": f"GET {page.url}", "scheme": "http", "status": page.status_code},
                reproduction_steps=f"1. Open {page.url}\n2. Observe the connection is not HTTPS.",
                remediation="Serve the site only over HTTPS and redirect HTTP to HTTPS.",
                verification_guidance="Anyone on the same network can read or change the traffic, including passwords and session tokens. (Expected for a local lab target.)",
                cwe="CWE-319",
                owasp_category=A02,
            )
        ]

    def cors(self, page: FetchResponse) -> list[FindingDraft]:
        response = self.get(page.url, headers={"Origin": CORS_PROBE_ORIGIN})
        if response is None:
            return []
        allowed = response.headers.get("access-control-allow-origin", "")
        credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
        if allowed == CORS_PROBE_ORIGIN:
            severity, title = ("high" if credentials else "medium"), "CORS policy trusts any origin (reflects the Origin header)"
        elif allowed == "*":
            severity, title = "low", "CORS policy allows every origin (Access-Control-Allow-Origin: *)"
        else:
            return []
        return [
            FindingDraft(
                check_id="permissive_cors",
                title=title,
                category="cors",
                severity=severity,
                confidence="high",
                url=page.url,
                evidence={
                    "request": f"GET {page.url} with 'Origin: {CORS_PROBE_ORIGIN}'",
                    "access_control_allow_origin": allowed,
                    "access_control_allow_credentials": credentials,
                },
                reproduction_steps=f"1. Run: {_curl(page.url, f'-H \"Origin: {CORS_PROBE_ORIGIN}\" ')}\n"
                f"2. Observe 'Access-Control-Allow-Origin: {allowed}'.",
                remediation="Allow only the specific origins that need cross-site access; never reflect arbitrary origins with credentials.",
                verification_guidance="Check whether API responses with user data carry the same header. With credentials allowed, any website can read logged-in users' data.",
                cwe="CWE-942",
                owasp_category=A05,
            )
        ]

    def subresource_integrity(self, page: FetchResponse) -> list[FindingDraft]:
        if not page.is_html:
            return []
        parser = _ResourceParser()
        try:
            parser.feed(decode_body(page.body, page.content_type))
        except Exception:  # noqa: BLE001 - malformed HTML: skip this check
            return []
        found: list[FindingDraft] = []
        for tag, src, has_integrity in parser.resources:
            absolute = urljoin(page.url, src)
            if has_integrity or not urlsplit(absolute).netloc or self.scope.in_scope(absolute):
                continue
            found.append(
                FindingDraft(
                    check_id="missing_sri",
                    title=f"Third-party {tag} loaded without Subresource Integrity",
                    category="supply_chain",
                    severity="medium" if tag == "script" else "low",
                    confidence="high",
                    url=page.url,
                    parameter=absolute[:200],
                    evidence={"page": page.url, "resource": absolute[:300], "tag": tag, "integrity_attribute": None},
                    reproduction_steps=f"1. View the source of {page.url}\n2. Find the <{'script' if tag == 'script' else 'link'}> tag loading {absolute[:120]}; it has no integrity attribute.",
                    remediation="Add an integrity=\"sha384-...\" attribute (and crossorigin=\"anonymous\"), or host the file yourself.",
                    verification_guidance="If the third-party server is compromised, the changed file runs in your users' browsers unchecked. "
                    "SentinelQA's browser tests also show whether the page breaks when this file is unavailable.",
                    cwe="CWE-353",
                    owasp_category=A08,
                )
            )
        return found

    def robots_and_listings(self) -> list[FindingDraft]:
        robots_url = self.scope.origin + "/robots.txt"
        robots = self.get(robots_url)
        found: list[FindingDraft] = []
        if robots is None or robots.status_code != 200:
            return found
        paths = []
        for line in decode_body(robots.body, robots.content_type).splitlines():
            key, _, value = line.partition(":")
            value = value.split("#", 1)[0].strip()
            if key.strip().lower() == "disallow" and value.startswith("/") and not any(c in value for c in "*$"):
                paths.append(value)
        paths = list(dict.fromkeys(paths))[:MAX_ROBOTS_PATHS]
        if paths:
            found.append(
                FindingDraft(
                    check_id="robots_hidden_paths",
                    title="robots.txt lists paths the site wants hidden",
                    category="information_disclosure",
                    severity="info",
                    confidence="high",
                    url=robots_url,
                    evidence={"request": f"GET {robots_url}", "disallowed_paths": paths},
                    reproduction_steps=f"1. Open {robots_url}\n2. Read the Disallow lines.",
                    remediation="robots.txt is public and is not access control. Protect sensitive paths with authentication instead.",
                    verification_guidance="Check whether each listed path is reachable without logging in.",
                    cwe="CWE-200",
                    owasp_category=A05,
                )
            )
        for path in paths:
            url = self.scope.origin + path
            page = self.get(url)
            if page is None or page.status_code != 200 or not LISTING_PATTERNS.search(decode_body(page.body, page.content_type)):
                continue
            listing_url = page.url if self.scope.in_scope(page.url) else url
            # Resolve links exactly as a browser would: relative to the listing page's own URL.
            hrefs = LINK_IN_LISTING.findall(decode_body(page.body, page.content_type))
            entries = [self.scope.normalize(urljoin(listing_url, href)) for href in hrefs]
            entries = [
                entry
                for entry in dict.fromkeys(e for e in entries if e)
                # skip the listing itself and "go up" links to parent folders
                if self.scope.in_scope(entry) and not _is_same_or_parent(entry, listing_url)
            ]
            found.append(
                FindingDraft(
                    check_id="directory_listing",
                    title=f"Directory listing enabled at {path}",
                    category="information_disclosure",
                    severity="medium",
                    confidence="high",
                    url=listing_url,
                    evidence={"request": f"GET {url}", "status": page.status_code, "listed_entries": entries[:20]},
                    reproduction_steps=f"1. Open {url}\n2. Observe a list of files that can be browsed.",
                    remediation="Disable directory listing and remove files that should not be public (backups, configs).",
                    verification_guidance="Open the listed files: backups (.bak), configs and logs often contain secrets.",
                    cwe="CWE-548",
                    owasp_category=A05,
                )
            )
            found.extend(self._error_disclosure([entry for entry in entries[:MAX_LISTING_ENTRIES_PROBED] if entry]))
        return found

    def error_disclosure(self) -> list[FindingDraft]:
        probe = f"{self.scope.origin}/sentinelqa-missing-{secrets.token_hex(4)}"
        return self._error_disclosure([probe])

    def _error_disclosure(self, urls: list[str]) -> list[FindingDraft]:
        for url in urls:
            page = self.get(url)
            if page is None or page.status_code < 400:
                continue
            text = decode_body(page.body, page.content_type)
            match = STACK_TRACE_PATTERNS.search(text)
            if not match:
                continue
            start = max(0, match.start() - 120)
            return [
                FindingDraft(
                    check_id="stack_trace_disclosure",
                    title="Error page reveals a stack trace / internal details",
                    category="information_disclosure",
                    severity="medium",
                    confidence="high",
                    url=self.scope.origin + "/",
                    parameter=None,
                    evidence={"request": f"GET {url}", "status": page.status_code, "excerpt": text[start : match.end() + 200]},
                    reproduction_steps=f"1. Open {url}\n2. The error response shows file paths and code locations.",
                    remediation="Return a generic error page in production and log the details on the server only.",
                    verification_guidance="Stack traces reveal frameworks, file paths and sometimes queries, which help attackers plan exploits.",
                    cwe="CWE-209",
                    owasp_category=A05,
                )
            ]  # one finding is enough: the cause is the same error handler
        return []

    # -- run everything ------------------------------------------------

    def run(self) -> list[FindingDraft]:
        page = self.get(self.scope.start_url)
        if page is None:
            raise FetchError("connection", "The target's start page could not be loaded")
        findings: list[FindingDraft] = []
        findings += self.headers(page)
        findings += self.disclosure_headers(page)
        findings += self.cookies(page)
        findings += self.transport(page)
        findings += self.subresource_integrity(page)
        findings += self.cors(page)
        findings += self.robots_and_listings()
        if not any(finding.check_id == "stack_trace_disclosure" for finding in findings):
            findings += self.error_disclosure()
        unique: dict[tuple[str, str, str | None], FindingDraft] = {}
        for finding in findings:
            unique.setdefault(finding.key, finding)
        return list(unique.values())


def classify(first: list[FindingDraft], second: list[FindingDraft]) -> list[tuple[FindingDraft, str]]:
    """Confirmed = reproduced on an independent second run. Info-level findings are 'informational'."""
    reproduced = {finding.key for finding in second}
    result: list[tuple[FindingDraft, str]] = []
    for finding in first:
        if finding.severity == "info":
            status = "informational"
        elif finding.key in reproduced:
            status = "confirmed"
        else:
            status = "suspected"
            finding.evidence = {**finding.evidence, "note": "Not reproduced on the second run; verify manually."}
        result.append((finding, status))
    return result

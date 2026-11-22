"""SentinelQA's deeper passive checks: exposed files, forms, redirects, libraries, TLS and leaks.

Same rules as checks.py: ordinary requests only, no attack payloads, nothing that
changes data. The only non-GET requests are OPTIONS (asks which methods exist) and
one TRACE carrying a harmless marker header, which is how every scanner tests for
Cross-Site Tracing.
"""

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from worker.scanner.fetcher import FetchResponse
from worker.scanner.html import decode_body
from worker.scanner.scope import Scope
from worker.security import libraries
from worker.security.drafts import A01, A02, A05, A06, A07, SESSION_COOKIE_HINTS, FindingDraft, _curl
from worker.security.tls import TlsReport

Get = Callable[[str], FetchResponse | None]
# One request with any method, never following redirects: (method, url, extra headers).
Send = Callable[[str, str, dict[str, str] | None], FetchResponse | None]

REDIRECT_PROBE = "https://sentinelqa-redirect-probe.invalid/"
REDIRECT_PARAMS = frozenset({"next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnto",
                             "return_to", "returnurl", "continue", "dest", "destination", "goto", "to", "target"})
CSRF_FIELD = re.compile(r"csrf|xsrf|token|authenticity|nonce|requestverification|_wpnonce", re.IGNORECASE)
INTERNAL_IP = re.compile(
    r"(?<![\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d./])"
)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SENSITIVE_COMMENT = re.compile(r"password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|credential", re.IGNORECASE)
DEBUG_COMMENT = re.compile(r"\b(todo|fixme|hack|debug|xxx|temporary|remove (?:this|before))\b", re.IGNORECASE)
SOURCE_MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")
DANGEROUS_METHODS = ("PUT", "DELETE", "TRACE", "CONNECT")
SESSION_LIFETIME_LIMIT_DAYS = 30
TLS_EXPIRY_WARNING_DAYS = 30

MAX_SCRIPTS = 8
MAX_BACKUP_PROBES = 8
MAX_REDIRECT_PROBES = 6


def _days(seconds: float) -> int:
    return int(seconds // 86400)


# ---------------------------------------------------------------- exposed files

@dataclass(frozen=True)
class FileProbe:
    path: str
    title: str
    severity: str
    cwe: str
    looks_real: Callable[[bytes, str], bool]  # (body, content type) -> the file really is there
    why: str


def _text(body: bytes) -> str:
    return body[:20000].decode("utf-8", errors="replace")


FILE_PROBES: tuple[FileProbe, ...] = (
    FileProbe("/.env", "Environment file (.env) is publicly readable", "high", "CWE-538",
              lambda b, ct: "html" not in ct and bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", _text(b), re.MULTILINE)),
              ".env files usually hold database passwords, API keys and signing secrets."),
    FileProbe("/.git/config", "Git repository configuration is publicly readable", "high", "CWE-527",
              lambda b, ct: "[core]" in _text(b),
              "An exposed .git folder lets anyone download the full source code and its history, including removed secrets."),
    FileProbe("/.git/HEAD", "Git repository (.git/HEAD) is publicly readable", "high", "CWE-527",
              lambda b, ct: _text(b).startswith("ref: refs/"),
              "An exposed .git folder lets anyone download the full source code and its history, including removed secrets."),
    FileProbe("/.svn/entries", "Subversion metadata (.svn) is publicly readable", "medium", "CWE-527",
              lambda b, ct: "html" not in ct and bool(re.match(r"\s*(\d+\s*$|dir\b)", _text(b), re.MULTILINE)),
              "Subversion metadata reveals file names and can expose source code."),
    FileProbe("/.DS_Store", "macOS .DS_Store file lists the folder's contents", "low", "CWE-538",
              lambda b, ct: b[:8] == b"\x00\x00\x00\x01Bud1",
              ".DS_Store files list every file name in a folder, including ones that are not linked anywhere."),
    FileProbe("/backup.zip", "Backup archive (backup.zip) can be downloaded", "high", "CWE-530",
              lambda b, ct: b[:4] == b"PK\x03\x04",
              "Backup archives often contain the whole site, its configuration and database exports."),
    FileProbe("/backup.tar.gz", "Backup archive (backup.tar.gz) can be downloaded", "high", "CWE-530",
              lambda b, ct: b[:2] == b"\x1f\x8b",
              "Backup archives often contain the whole site, its configuration and database exports."),
    FileProbe("/db.sql", "Database dump (db.sql) can be downloaded", "critical", "CWE-530",
              lambda b, ct: "html" not in ct and bool(re.search(r"CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", _text(b), re.IGNORECASE)),
              "A database dump exposes every stored record: users, password hashes, orders."),
    FileProbe("/dump.sql", "Database dump (dump.sql) can be downloaded", "critical", "CWE-530",
              lambda b, ct: "html" not in ct and bool(re.search(r"CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", _text(b), re.IGNORECASE)),
              "A database dump exposes every stored record: users, password hashes, orders."),
    FileProbe("/.htpasswd", "Password file (.htpasswd) is publicly readable", "high", "CWE-538",
              lambda b, ct: bool(re.search(r"^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", _text(b), re.MULTILINE)),
              "The file contains user names and password hashes that can be cracked offline."),
    FileProbe("/phpinfo.php", "phpinfo() page is public", "medium", "CWE-200",
              lambda b, ct: "phpinfo()" in _text(b) or "PHP Version" in _text(b),
              "phpinfo shows server paths, versions, loaded modules and sometimes environment secrets."),
    FileProbe("/server-status", "Apache server-status page is public", "medium", "CWE-200",
              lambda b, ct: "Apache Server Status" in _text(b),
              "server-status shows every request in progress, including other users' URLs and IP addresses."),
)


# ---------------------------------------------------------------- HTML parsing

@dataclass
class FormInfo:
    action: str
    method: str
    fields: list[tuple[str, str]] = field(default_factory=list)  # (name, type)

    @property
    def has_password(self) -> bool:
        return any(kind == "password" for _, kind in self.fields)

    @property
    def has_csrf_token(self) -> bool:
        return any(kind == "hidden" and CSRF_FIELD.search(name) for name, kind in self.fields)


class _DeepParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[FormInfo] = []
        self.loose_password = False  # a password field outside any <form> (single-page apps)
        self.resources: list[tuple[str, str]] = []  # (tag, url) of things the page loads
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.comments: list[str] = []
        self.incomplete = False  # True when broken markup stopped the parser early
        self._form: FormInfo | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: (value or "") for name, value in attrs}
        if tag == "form":
            self._form = FormInfo(action=values.get("action", "").strip(), method=values.get("method", "get").strip().lower() or "get")
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select"):
            kind = values.get("type", "text").strip().lower() if tag == "input" else tag
            if self._form is not None:
                self._form.fields.append((values.get("name", ""), kind))
            elif kind == "password":
                self.loose_password = True
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"].strip())
        if tag == "script" and values.get("src"):
            self.scripts.append(values["src"].strip())
            self.resources.append(("script", values["src"].strip()))
        elif tag == "iframe" and values.get("src"):
            self.resources.append(("iframe", values["src"].strip()))
        elif tag == "link" and "stylesheet" in values.get("rel", "").lower() and values.get("href"):
            self.resources.append(("stylesheet", values["href"].strip()))
        elif tag in ("img", "audio", "video", "source") and values.get("src"):
            self.resources.append((tag, values["src"].strip()))
        elif tag == "object" and values.get("data"):
            self.resources.append(("object", values["data"].strip()))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None

    def handle_comment(self, data: str) -> None:
        if len(self.comments) < 200:
            self.comments.append(data.strip()[:500])


@dataclass
class AnalyzedPage:
    response: FetchResponse
    text: str
    parsed: _DeepParser

    @property
    def url(self) -> str:
        return self.response.url

    @property
    def has_password_field(self) -> bool:
        return self.parsed.loose_password or any(form.has_password for form in self.parsed.forms)


def analyze(response: FetchResponse) -> AnalyzedPage | None:
    if not response.is_html or response.status_code >= 400:
        return None
    text = decode_body(response.body, response.content_type)
    parser = _DeepParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML: keep what was parsed and say so
        parser.incomplete = True
    return AnalyzedPage(response, text, parser)


def _frame_protected(response: FetchResponse) -> bool:
    return bool(response.headers.get("x-frame-options")) or "frame-ancestors" in response.headers.get("content-security-policy", "")


# ---------------------------------------------------------------- the checks

class DeepChecks:
    """Runs on the start page plus up to ~15 other pages of the site."""

    def __init__(self, get: Get, send: Send, scope: Scope, *, other_methods: bool = True) -> None:
        self.get = get  # GET within the scope (follows in-scope redirects)
        self.send = send  # one request, any method, redirects not followed
        self.other_methods = other_methods  # False when the fetcher can only send GET
        self.scope = scope
        self._baseline: FetchResponse | None = None
        self._baseline_loaded = False
        self._scripts: dict[str, str | None] = {}

    # -- helpers ---------------------------------------------------------

    def baseline(self) -> FetchResponse | None:
        """What this server answers for a page that certainly does not exist (to spot 'soft 404s')."""
        if not self._baseline_loaded:
            self._baseline_loaded = True
            self._baseline = self.get(f"{self.scope.origin}/sentinelqa-nothing-{secrets.token_hex(4)}.txt")
        return self._baseline

    def _same_as_missing(self, response: FetchResponse) -> bool:
        missing = self.baseline()
        return missing is not None and missing.status_code == response.status_code and missing.body[:4000] == response.body[:4000]

    def _in_scope_url(self, base: str, href: str) -> str | None:
        absolute = self.scope.normalize(urljoin(base, href))
        return absolute if absolute and self.scope.in_scope(absolute) else None

    # -- exposed files ---------------------------------------------------

    def exposed_files(self, scripts: list[str], page_urls: list[str]) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        for probe in FILE_PROBES:
            url = self.scope.origin + probe.path
            response = self.get(url)
            if response is None or response.status_code != 200 or not response.body:
                continue
            if self._same_as_missing(response) or not probe.looks_real(response.body, response.content_type):
                continue
            found.append(self._file_finding("exposed_" + re.sub(r"[^a-z0-9]+", "_", probe.path.lower()).strip("_"),
                                            probe.title, probe.severity, probe.cwe, url, response, probe.why))

        # Backup copies of real files: main.js.bak, index.php.old ...
        candidates: list[str] = []
        for url in [*scripts, *page_urls]:
            path = urlsplit(url).path
            if "." in path.rsplit("/", 1)[-1]:
                for suffix in (".bak", ".old"):
                    candidate = f"{self.scope.origin}{path}{suffix}"
                    if candidate not in candidates:
                        candidates.append(candidate)
        for url in candidates[:MAX_BACKUP_PROBES]:
            response = self.get(url)
            if response is None or response.status_code != 200 or not response.body or self._same_as_missing(response):
                continue
            if "text/html" in response.content_type and not url.endswith((".html.bak", ".html.old", ".htm.bak", ".htm.old")):
                continue  # most likely the site's normal page served for any address
            found.append(self._file_finding("exposed_backup_copy", f"Backup copy {urlsplit(url).path} can be downloaded", "medium",
                                            "CWE-530", url, response,
                                            "Backup copies are served as plain files, so server-side code and secrets inside them can be read."))

        # Source maps: they rebuild the original, readable source code.
        for script_url, body in self._script_bodies(scripts):
            match = SOURCE_MAP_COMMENT.search(body[-2000:])
            map_url = self._in_scope_url(script_url, match.group(1)) if match else None
            if map_url is None:
                continue
            response = self.get(map_url)
            if response is None or response.status_code != 200:
                continue
            text = _text(response.body)
            if '"mappings"' in text and '"sources"' in text:
                found.append(self._file_finding("exposed_source_map", f"Source map {urlsplit(map_url).path} is public", "low",
                                                "CWE-540", map_url, response,
                                                "Source maps rebuild the original, readable source code, including comments and internal routes."))
        return found

    def _file_finding(self, check_id: str, title: str, severity: str, cwe: str, url: str, response: FetchResponse, why: str) -> FindingDraft:
        excerpt = _text(response.body)[:300] if response.body[:1].isascii() and b"\x00" not in response.body[:200] else f"<binary, {len(response.body)} bytes>"
        return FindingDraft(
            check_id=check_id,
            title=title,
            category="exposed_files",
            severity=severity,
            confidence="high",
            url=url,
            evidence={"request": f"GET {url}", "status": response.status_code, "content_type": response.content_type[:100],
                      "size_bytes": len(response.body), "excerpt": _redact(excerpt)},
            reproduction_steps=f"1. Run: {_curl(url).replace('-o /dev/null ', '')}\n2. The file's contents are returned (status 200).",
            remediation="Remove the file from the web server's public folder, block dot-files and backups in the server configuration, "
            "and rotate any secret it contained.",
            verification_guidance=f"{why} Open the address yourself; treat every secret inside as leaked.",
            cwe=cwe,
            owasp_category=A05,
        )

    def _script_bodies(self, scripts: list[str]) -> list[tuple[str, str]]:
        """In-scope scripts, each downloaded once per run."""
        bodies: list[tuple[str, str]] = []
        for url in scripts[:MAX_SCRIPTS]:
            if url not in self._scripts:
                response = self.get(url)
                ok = response is not None and response.status_code == 200 and "html" not in response.content_type
                self._scripts[url] = decode_body(response.body, response.content_type) if ok and response else None
            body = self._scripts[url]
            if body is not None:
                bodies.append((url, body))
        return bodies

    # -- outdated libraries ----------------------------------------------

    def outdated_libraries(self, page: AnalyzedPage, in_scope_scripts: list[str]) -> list[FindingDraft]:
        hits: dict[str, tuple[libraries.LibraryMatch, str]] = {}
        for src in page.parsed.scripts:
            absolute = urljoin(page.url, src)
            for match in libraries.from_url(absolute):
                hits.setdefault(f"{match.library_id}@{match.version}", (match, absolute))
        for script_url, body in self._script_bodies(in_scope_scripts):
            for match in libraries.from_source(body):
                hits.setdefault(f"{match.library_id}@{match.version}", (match, script_url))
        found: list[FindingDraft] = []
        for key, (match, where) in hits.items():
            upgrade = f"Upgrade {match.library} to {match.fixed} or later." if match.fixed else f"Replace {match.library}: it no longer receives security fixes."
            found.append(FindingDraft(
                check_id="vulnerable_js_library",
                title=f"{match.library} {match.version} has known vulnerabilities",
                category="vulnerable_components",
                severity=match.severity,
                confidence="high" if match.found_in == "file contents" else "medium",
                url=page.url,
                parameter=key,
                evidence={"page": page.url, "script": where[:300], "library": match.library, "version": match.version,
                          "version_found_in": match.found_in, "cves": list(match.cves), "fixed_in": match.fixed},
                reproduction_steps=f"1. View the source of {page.url}\n2. Find the script {where[:150]}\n"
                f"3. Its {'address' if match.found_in == 'address' else 'license banner'} shows version {match.version}.",
                remediation=f"{upgrade} Then retest the pages that use it.",
                verification_guidance=f"{match.summary} Known issues: {', '.join(match.cves)}. "
                "Check whether the site passes untrusted data to the affected functions; the risk is real only if it does.",
                cwe="CWE-1104",
                owasp_category=A06,
            ))
        return found

    # -- forms -----------------------------------------------------------

    def forms(self, page: AnalyzedPage) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        on_http = page.url.startswith("http://")
        if on_http and page.has_password_field:
            found.append(FindingDraft(
                check_id="password_over_http",
                title="Password field on an unencrypted (HTTP) page",
                category="authentication",
                severity="high",
                confidence="high",
                url=page.url,
                evidence={"page": page.url, "scheme": "http", "password_field": True},
                reproduction_steps=f"1. Open {page.url}\n2. The page asks for a password but the address starts with http://.",
                remediation="Serve every page that shows or receives a password over HTTPS only, and redirect HTTP to HTTPS.",
                verification_guidance="Anyone on the same network (public Wi-Fi) can read the password as it is typed and sent. "
                "Expected only for a local lab target.",
                cwe="CWE-319",
                owasp_category=A02,
            ))
        for form in page.parsed.forms:
            action = urljoin(page.url, form.action) if form.action else page.url
            if page.url.startswith("https://") and action.startswith("http://"):
                found.append(FindingDraft(
                    check_id="form_posts_to_http",
                    title="Form on an HTTPS page sends its data over unencrypted HTTP",
                    category="transport",
                    severity="high" if form.has_password else "medium",
                    confidence="high",
                    url=page.url,
                    parameter=action[:200],
                    evidence={"page": page.url, "form_action": action[:300], "method": form.method, "has_password": form.has_password},
                    reproduction_steps=f"1. View the source of {page.url}\n2. Find <form action=\"{form.action[:100]}\">: it submits to http://.",
                    remediation="Make the form submit to an https:// address (or a relative path).",
                    verification_guidance="The page looks secure, but the data typed into the form travels unencrypted when it is sent.",
                    cwe="CWE-319",
                    owasp_category=A02,
                ))
            if form.method == "post" and not form.has_csrf_token:
                found.append(FindingDraft(
                    check_id="form_without_csrf_token",
                    title="Form that changes data has no anti-CSRF token",
                    category="csrf",
                    severity="medium",
                    confidence="low",
                    url=page.url,
                    parameter=action[:200],
                    evidence={"page": page.url, "form_action": action[:300], "method": "POST",
                              "fields": [name for name, _ in form.fields if name][:20]},
                    reproduction_steps=f"1. View the source of {page.url}\n2. Find the POST form sending to {action[:150]}\n"
                    "3. It has no hidden field holding a per-session token (csrf, xsrf, token ...).",
                    remediation="Add a per-session anti-CSRF token to the form and check it on the server, and set SameSite=Lax or Strict on session cookies.",
                    verification_guidance="Some frameworks protect forms another way (a custom header or SameSite cookies). "
                    "Confirm by submitting the form from another site while logged in: if it works, the finding is real.",
                    cwe="CWE-352",
                    owasp_category=A01,
                ))
        return found

    def login_clickjacking(self, page: AnalyzedPage, start_url: str) -> list[FindingDraft]:
        if not page.has_password_field or _frame_protected(page.response):
            return []
        return [FindingDraft(
            check_id="login_frameable",
            title="Login page can be embedded by other sites (clickjacking on the login form)",
            category="security_headers",
            severity="medium",
            confidence="high",
            url=page.url,
            evidence={"page": page.url, "password_field": True, "x_frame_options": None,
                      "csp_frame_ancestors": None, "is_start_page": page.url == start_url},
            reproduction_steps=f"1. Run: {_curl(page.url)}\n2. There is no X-Frame-Options header and no CSP frame-ancestors rule.\n"
            f"3. A page containing <iframe src=\"{page.url}\"> shows the login form.",
            remediation="Send 'Content-Security-Policy: frame-ancestors 'self'' (or 'X-Frame-Options: DENY') on the login page and everything behind it.",
            verification_guidance="An attacker's page can show your login form invisibly on top of its own content and trick people into typing into it.",
            cwe="CWE-1021",
            owasp_category=A05,
        )]

    # -- open redirects --------------------------------------------------

    def open_redirects(self, pages: list[AnalyzedPage]) -> list[FindingDraft]:
        candidates: dict[tuple[str, str], str] = {}  # (path, parameter) -> URL with the probe value
        for page in pages:
            for href in page.parsed.links + [page.url]:
                url = self._in_scope_url(page.url, href)
                if url is None:
                    continue
                parts = urlsplit(url)
                query = parse_qsl(parts.query, keep_blank_values=True)
                for index, (name, _) in enumerate(query):
                    if name.lower() in REDIRECT_PARAMS and (parts.path, name) not in candidates:
                        probe_query = [(n, REDIRECT_PROBE if i == index else v) for i, (n, v) in enumerate(query)]
                        candidates[(parts.path, name)] = urlunsplit(parts._replace(query=urlencode(probe_query)))
        found: list[FindingDraft] = []
        probe_host = urlsplit(REDIRECT_PROBE).hostname
        for (path, name), url in list(candidates.items())[:MAX_REDIRECT_PROBES]:
            response = self.get(url)
            if response is None:
                continue
            location = response.headers.get("location", "")
            refresh = response.headers.get("refresh", "")
            if probe_host and (urlsplit(urljoin(url, location)).hostname == probe_host or probe_host in refresh):
                found.append(FindingDraft(
                    check_id="open_redirect",
                    title=f"Open redirect through the '{name}' parameter",
                    category="redirects",
                    severity="medium",
                    confidence="high",
                    url=f"{self.scope.origin}{path}",
                    parameter=name,
                    evidence={"request": f"GET {url}", "status": response.status_code, "location": location[:300] or refresh[:300]},
                    reproduction_steps=f"1. Run: {_curl(url)}\n2. The response redirects to {REDIRECT_PROBE}, an address SentinelQA chose.",
                    remediation="Only redirect to relative paths or to an allow-list of your own addresses; reject anything else.",
                    verification_guidance="Attackers use links on your trusted domain to send people to phishing pages.",
                    cwe="CWE-601",
                    owasp_category=A01,
                ))
        return found

    # -- HTTP methods ----------------------------------------------------

    def http_methods(self, url: str) -> list[FindingDraft]:
        if not self.other_methods:
            return []
        found: list[FindingDraft] = []
        options = self.send("OPTIONS", url, None)
        allowed: list[str] = []
        if options is not None and options.status_code < 400:
            header = options.headers.get("allow", "")
            allowed = [m.strip().upper() for m in header.split(",") if m.strip().upper() in ("PUT", "DELETE", "CONNECT")]
        if allowed and options is not None:
            found.append(FindingDraft(
                check_id="dangerous_http_methods",
                title=f"Server says it accepts {', '.join(allowed)}",
                category="http_methods",
                severity="medium" if {"PUT", "DELETE"} & set(allowed) else "low",
                confidence="low",
                url=url,
                evidence={"request": f"OPTIONS {url}", "status": options.status_code, "allow": options.headers.get("allow", "")[:200]},
                reproduction_steps=f"1. Run: {_curl(url, '-X OPTIONS ')}\n2. Read the Allow header.",
                remediation="Disable PUT, DELETE and CONNECT on the web server unless an API needs them, and require authentication where it does.",
                verification_guidance="SentinelQA only asked; it never sends PUT or DELETE. In a lab, try uploading a harmless file with PUT to confirm.",
                cwe="CWE-650",
                owasp_category=A05,
            ))
        marker = f"sentinelqa-{secrets.token_hex(6)}"
        trace = self.send("TRACE", url, {"X-SentinelQA-Trace": marker})
        if trace is not None and trace.status_code == 200 and marker in _text(trace.body):
            found.append(FindingDraft(
                check_id="trace_enabled",
                title="TRACE method is enabled (Cross-Site Tracing)",
                category="http_methods",
                severity="medium",
                confidence="high",
                url=url,
                evidence={"request": f"TRACE {url} with a marker header", "status": trace.status_code, "marker_echoed": True},
                reproduction_steps=f"1. Run: {_curl(url, '-X TRACE -H \"X-Test: hello\" ').replace('-o /dev/null ', '')}\n"
                "2. The response body repeats the request, including the X-Test header.",
                remediation="Disable TRACE (Apache: TraceEnable off; most other servers have it off by default).",
                verification_guidance="TRACE echoes request headers, which has been used to read cookies that HttpOnly should protect.",
                cwe="CWE-693",
                owasp_category=A05,
            ))
        return found

    # -- TLS -------------------------------------------------------------

    def tls(self, report: TlsReport) -> list[FindingDraft]:
        if not report.reachable:
            return []
        target = f"https://{report.host}:{report.port}/"
        steps = f"1. Run: openssl s_client -connect {report.host}:{report.port} -servername {report.host} </dev/null\n"
        found: list[FindingDraft] = []

        def add(check_id: str, title: str, severity: str, cwe: str, evidence: dict[str, object], fix: str, why: str, step: str) -> None:
            found.append(FindingDraft(check_id=check_id, title=title, category="tls", severity=severity, confidence="high",
                                      url=target, evidence={"host": report.host, "port": report.port, **evidence},
                                      reproduction_steps=steps + step, remediation=fix, verification_guidance=why,
                                      cwe=cwe, owasp_category=A02))

        if report.verify_error:
            reason = report.verify_error
            add("tls_certificate_invalid", f"HTTPS certificate is not trusted ({reason})", "high", "CWE-295",
                {"verify_error": reason},
                "Install a valid certificate for this exact host name from a trusted authority (Let's Encrypt is free) and renew it automatically.",
                "Browsers show a full-page warning; people who click through can be intercepted without noticing.",
                f"2. Look for 'Verify return code' (here: {reason}).")
        days = report.days_left
        if days is not None and days < TLS_EXPIRY_WARNING_DAYS:
            add("tls_certificate_expiring", f"HTTPS certificate expires in {days} day(s)", "medium" if days >= 7 else "high", "CWE-298",
                {"not_after": report.not_after.isoformat() if report.not_after else None, "days_left": days, "issuer": report.issuer},
                "Renew the certificate now and turn on automatic renewal.",
                "When it expires, every visitor gets a security warning and many will leave.",
                "2. Read the 'NotAfter' date of the certificate.")
        if report.legacy_accepted:
            add("tls_legacy_protocol", f"Server still accepts {' and '.join(report.legacy_accepted)}", "medium", "CWE-326",
                {"legacy_protocols": report.legacy_accepted, "modern_protocol": report.protocol},
                "Allow only TLS 1.2 and TLS 1.3 in the web server configuration.",
                "TLS 1.0 and 1.1 have known weaknesses and are rejected by current browsers and PCI DSS.",
                f"2. Repeat with -tls1 or -tls1_1: the handshake succeeds ({', '.join(report.legacy_accepted)}).")
        return found

    def https_redirect(self, scope: Scope) -> list[FindingDraft]:
        if scope.scheme != "https" or scope.port != 443:
            return []
        http_url = f"http://{scope.host}/"
        response = self.send("GET", http_url, None)  # one request: the redirect itself is what matters
        if response is None:
            return []  # nothing listens on port 80: fine
        location = response.headers.get("location", "")
        if response.status_code in (301, 302, 303, 307, 308) and location.startswith("https://"):
            return []
        return [FindingDraft(
            check_id="no_https_redirect",
            title="HTTP version of the site does not redirect to HTTPS",
            category="transport",
            severity="medium",
            confidence="high",
            url=http_url,
            evidence={"request": f"GET {http_url}", "status": response.status_code, "location": location[:300] or None},
            reproduction_steps=f"1. Run: {_curl(http_url)}\n2. The answer is not a redirect to https://.",
            remediation="Redirect every http:// request to the same https:// address with a 301, and send HSTS.",
            verification_guidance="People who type the address without https:// stay on an unencrypted connection.",
            cwe="CWE-319",
            owasp_category=A02,
        )]

    # -- security.txt ----------------------------------------------------

    def security_txt(self) -> list[FindingDraft]:
        url = f"{self.scope.origin}/.well-known/security.txt"
        response = self.get(url)
        text = _text(response.body) if response is not None else ""
        real = (response is not None and response.status_code == 200 and "html" not in response.content_type
                and "contact:" in text.lower() and not self._same_as_missing(response))
        if not real:
            return [FindingDraft(
                check_id="missing_security_txt",
                title="No security.txt (no published way to report vulnerabilities)",
                category="security_policy",
                severity="info",
                confidence="high",
                url=url,
                evidence={"request": f"GET {url}", "status": response.status_code if response else None},
                reproduction_steps=f"1. Open {url}\n2. No security.txt file with a Contact line is returned.",
                remediation="Publish /.well-known/security.txt with Contact and Expires lines (RFC 9116).",
                verification_guidance="Without it, people who find a problem may not know how to tell you, or may post it publicly.",
                cwe=None,
                owasp_category=A05,
            )]
        expires = re.search(r"^expires:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE)
        if expires:
            try:
                when = datetime.fromisoformat(expires.group(1).replace("Z", "+00:00"))
            except ValueError:
                return []
            if when.tzinfo and when < datetime.now(UTC):
                return [FindingDraft(
                    check_id="expired_security_txt",
                    title="security.txt has expired",
                    category="security_policy",
                    severity="low",
                    confidence="high",
                    url=url,
                    evidence={"request": f"GET {url}", "expires": expires.group(1)},
                    reproduction_steps=f"1. Open {url}\n2. The Expires date ({expires.group(1)}) is in the past.",
                    remediation="Update the Expires date (at most one year ahead) and check the contact details are still correct.",
                    verification_guidance="An expired file tells researchers the contact information may be out of date.",
                    cwe=None,
                    owasp_category=A05,
                )]
        return []

    # -- page content ----------------------------------------------------

    def mixed_content(self, page: AnalyzedPage) -> list[FindingDraft]:
        if not page.url.startswith("https://"):
            return []
        found: list[FindingDraft] = []
        for tag, src in page.parsed.resources:
            absolute = urljoin(page.url, src)
            if not absolute.startswith("http://"):
                continue
            active = tag in ("script", "iframe", "stylesheet", "object")
            found.append(FindingDraft(
                check_id="mixed_content",
                title=f"{'Active' if active else 'Passive'} mixed content: {tag} loaded over HTTP",
                category="transport",
                severity="medium" if active else "low",
                confidence="high",
                url=page.url,
                parameter=absolute[:200],
                evidence={"page": page.url, "tag": tag, "resource": absolute[:300]},
                reproduction_steps=f"1. View the source of {page.url}\n2. Find the <{tag}> loading {absolute[:150]} over http://.",
                remediation="Load every resource over https:// (or use a relative address).",
                verification_guidance="An attacker on the network can replace this file. For scripts and styles that means taking over the page; "
                "browsers block active mixed content, which also breaks the page.",
                cwe="CWE-319",
                owasp_category=A02,
            ))
        return found

    def leaks(self, page: AnalyzedPage, script_bodies: list[tuple[str, str]]) -> list[FindingDraft]:
        found: list[FindingDraft] = []
        own_host = self.scope.host
        sources = [(page.url, page.text), *script_bodies]
        ips: dict[str, str] = {}
        for where, text in sources:
            for match in INTERNAL_IP.finditer(text[:500_000]):
                if match.group(1) != own_host and not match.group(1).endswith(".0"):  # x.x.x.0 is a network, not a machine
                    ips.setdefault(match.group(1), where)
        if ips:
            found.append(FindingDraft(
                check_id="internal_ip_disclosure",
                title="Internal IP address(es) revealed in the page or its scripts",
                category="information_disclosure",
                severity="low",
                confidence="medium",
                url=page.url,
                evidence={"addresses": dict(list(ips.items())[:10])},
                reproduction_steps=f"1. View the source of {page.url} (and the listed scripts)\n2. Search for {next(iter(ips))}.",
                remediation="Remove internal addresses from pages, scripts and error messages; use public host names in configuration.",
                verification_guidance="Internal addresses map the private network behind the site, which helps an attacker who gets a foothold.",
                cwe="CWE-200",
                owasp_category=A05,
            ))
        sensitive: list[str] = []
        debug: list[str] = []
        emails: list[str] = []
        for comment in page.parsed.comments:
            if SENSITIVE_COMMENT.search(comment):
                sensitive.append(comment[:200])
            elif DEBUG_COMMENT.search(comment):
                debug.append(comment[:200])
            emails.extend(EMAIL.findall(comment))
        if sensitive or debug:
            found.append(FindingDraft(
                check_id="verbose_html_comments",
                title="HTML comments mention passwords, keys or tokens" if sensitive else "HTML comments contain developer notes",
                category="information_disclosure",
                severity="low" if sensitive else "info",
                confidence="medium",
                url=page.url,
                evidence={"page": page.url, "comments": [_redact(c) for c in (sensitive + debug)[:5]]},
                reproduction_steps=f"1. View the source of {page.url}\n2. Search for '<!--'.",
                remediation="Strip comments from production HTML (most build tools can do it) and never put secrets in front-end code.",
                verification_guidance="Read each comment: credentials or internal hints must be removed and, if real, rotated.",
                cwe="CWE-615",
                owasp_category=A05,
            ))
        if emails:
            found.append(FindingDraft(
                check_id="email_in_comments",
                title="Email address(es) in HTML comments",
                category="information_disclosure",
                severity="info",
                confidence="high",
                url=page.url,
                evidence={"page": page.url, "emails": sorted(set(emails))[:10]},
                reproduction_steps=f"1. View the source of {page.url}\n2. Search for '@' inside '<!-- -->' comments.",
                remediation="Remove developers' addresses from comments; publish one role address (security@...) instead.",
                verification_guidance="Addresses in comments are harvested for spam and targeted phishing of the people who build the site.",
                cwe="CWE-615",
                owasp_category=A05,
            ))
        return found


def cookie_lifetime_and_scope(page: FetchResponse) -> list[FindingDraft]:
    """Session cookies that live too long, and cookies shared with every subdomain of a parent domain."""
    found: list[FindingDraft] = []
    host = (urlsplit(page.url).hostname or "").lower()
    for raw in page.set_cookies:
        name = raw.split("=", 1)[0].strip()
        attributes: dict[str, str] = {}
        for part in raw.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            attributes[key.strip().lower()] = value.strip()
        lifetime_days: int | None = None
        if "max-age" in attributes:
            try:
                lifetime_days = _days(float(attributes["max-age"]))
            except ValueError:
                lifetime_days = None
        elif "expires" in attributes:
            try:
                lifetime_days = _days((parsedate_to_datetime(attributes["expires"]) - datetime.now(UTC)).total_seconds())
            except (TypeError, ValueError):
                lifetime_days = None
        if SESSION_COOKIE_HINTS.search(name) and lifetime_days is not None and lifetime_days > SESSION_LIFETIME_LIMIT_DAYS:
            found.append(FindingDraft(
                check_id="cookie_long_lifetime",
                title=f"Session cookie '{name}' stays valid for {lifetime_days} days",
                category="cookies",
                severity="low",
                confidence="medium",
                url=page.url,
                parameter=name,
                evidence={"request": f"GET {page.url}", "set_cookie": raw[:300], "lifetime_days": lifetime_days},
                reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Find 'Set-Cookie: {name}=...' and read Max-Age / Expires.",
                remediation=f"Keep session cookies short-lived (hours, or a session cookie with no expiry) and at most {SESSION_LIFETIME_LIMIT_DAYS} days "
                "for 'remember me', renewed on use and revoked at logout.",
                verification_guidance="A stolen long-lived session cookie keeps working for weeks.",
                cwe="CWE-613",
                owasp_category=A07,
            ))
        domain = attributes.get("domain", "").lstrip(".").lower()
        if domain and host and domain != host and host.endswith("." + domain):
            found.append(FindingDraft(
                check_id="cookie_parent_domain",
                title=f"Cookie '{name}' is shared with every subdomain of {domain}",
                category="cookies",
                severity="low" if not SESSION_COOKIE_HINTS.search(name) else "medium",
                confidence="high",
                url=page.url,
                parameter=name,
                evidence={"request": f"GET {page.url}", "set_cookie": raw[:300], "domain": domain, "host": host},
                reproduction_steps=f"1. Run: {_curl(page.url)}\n2. Find 'Set-Cookie: {name}=...; Domain={domain}'.",
                remediation=f"Leave out the Domain attribute so the cookie stays on {host} only.",
                verification_guidance=f"Every site under {domain}, including forgotten or third-party ones, receives this cookie and can set its own.",
                cwe="CWE-668",
                owasp_category=A05,
            ))
    return found


def _redact(text: str) -> str:
    """Hide the values of likely secrets in evidence, keeping enough to recognise them."""
    return re.sub(
        r"(?i)((?:password|passwd|pwd|secret|key|token)[\w-]*(?:\s*[=:]\s*|\s+is\s+)['\"]?)([^\s'\"]{1,2})[^\s'\"]*",
        r"\1\2••••",
        text,
    )

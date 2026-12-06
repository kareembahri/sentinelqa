# SentinelQA — Architecture

> Status: written as the **design** in Phase 1, and kept as the reference. Everything in
> sections 1-6 is built, with the differences listed in [What changed while building](#9-what-changed-while-building).
> Sections 7 and 8 describe the code **as built**.

---

## 1. Requirements summary

### 1.1 What the platform does
SentinelQA lets an authenticated user register an **authorized target**, run scans against it, and get evidence-backed reports.

| Capability | Module | Type of activity |
|---|---|---|
| Availability, crawl, broken links, redirects, metadata, response times, basic accessibility | A — Scanner | Passive (normal HTTP GETs) |
| Login, registration, forms, invalid/empty/boundary input, navigation, search, session, logout, responsive layout | B — QA automation | Browser-driven (Playwright + Pytest) |
| Security headers, cookie flags, HTTP config, info disclosure, SQLi/XSS indicators, auth & access-control checks | C — Security | Passive checks + **active** OWASP ZAP scans (lab targets only) |
| Summaries, root-cause hints, remediation, requirement → draft tests, missing-scenario detection | D — AI (optional) | LLM via backend only |
| PDF / HTML / JSON reports | E — Reporting | Read-only over stored results |

### 1.2 Non-negotiable rules (they shape the whole design)
1. **No scan runs against a host that is not on the server-side allowlist.** The allowlist comes from environment configuration, not from the UI.
2. **Active security testing** (ZAP active scan, injection payloads) is only permitted for targets flagged `is_lab = true`, and only an `admin` can create such a target.
3. **Findings are classified** as `confirmed`, `suspected`, or `informational`. A scanner alert alone is never `confirmed`; confirmation requires a deterministic re-check or a human verification.
4. **AI output is stored separately** (`ai_insights` table) and is always labelled as AI-generated. It can never change a finding's status or a test's outcome.
5. **Test results only come from executed tests.** A result row is written by the runner after Pytest reports; there is no code path that writes "passed" by default.

---

## 2. High-level architecture

```mermaid
flowchart LR
    subgraph Browser["User's browser"]
        UI["React + TypeScript dashboard<br/>(Tailwind, Recharts)"]
    end

    subgraph Backend["Backend container"]
        API["FastAPI REST API<br/>auth · RBAC · CSRF · rate limit"]
        GUARD["Target guard<br/>allowlist · DNS/IP checks · scope"]
    end

    subgraph Worker["Worker container"]
        Q["Job runner<br/>(polls jobs table)"]
        SCAN["Surface Reconnaissance<br/>Crawler / link checker"]
        QA["Functional Assurance<br/>Pytest + Playwright"]
        SEC["Vulnerability Assessment<br/>Passive checks + ZAP client"]
        REP["Module E<br/>Report builder"]
        AI["Module D<br/>LLM client (optional)"]
    end

    DB[("PostgreSQL")]
    FILES[("Artifacts volume<br/>screenshots · reports")]
    ZAP["OWASP ZAP<br/>(daemon, API key)"]
    JUICE["OWASP Juice Shop<br/>(lab target)"]
    LLM["LLM provider API"]

    UI -- "HTTPS JSON (cookie session + CSRF header)" --> API
    API --> GUARD
    API <--> DB
    Q <--> DB
    Q --> SCAN & QA & SEC & REP & AI
    SCAN -- "GET only, in scope" --> JUICE
    QA -- "headless Chromium" --> JUICE
    SEC -- "REST API" --> ZAP
    ZAP -- "spider / passive / active" --> JUICE
    AI -- "server-side key" --> LLM
    QA & REP --> FILES
    API -- "authorized download" --> FILES
```

**Why a separate worker?** Scans take minutes. Running them inside an HTTP request would time out and block the API. The API only *creates a job*; the worker executes it and writes progress to the database, which the dashboard polls.

**Why no Redis/Celery?** We use a `jobs` table with `SELECT … FOR UPDATE SKIP LOCKED`. It is one less service to run and secure, it is easy to explain in an interview, and it is reliable at the scale of a single-team tool. (If you later need many workers, swapping in a queue is a contained change.)

---

## 3. Data flow (one security scan)

```mermaid
sequenceDiagram
    autonumber
    actor U as User (tester)
    participant FE as Dashboard
    participant API as FastAPI
    participant G as Target guard
    participant DB as PostgreSQL
    participant W as Worker
    participant Z as OWASP ZAP
    participant T as Juice Shop (lab)

    U->>FE: Start "security" scan on target #3
    FE->>API: POST /api/scans {target_id, type, options} + X-CSRF-Token
    API->>API: authenticate, check role, rate-limit
    API->>G: validate(target, scan_type)
    G-->>API: ok (host allowlisted, is_lab = true)
    API->>DB: INSERT scan(status=queued) + job
    API->>DB: INSERT audit_log(scan.created)
    API-->>FE: 202 {scan_id}
    W->>DB: claim job (FOR UPDATE SKIP LOCKED)
    W->>G: re-validate (DNS may have changed)
    W->>Z: new context limited to target scope
    Z->>T: spider + passive scan
    Z->>T: active scan (lab only)
    W->>Z: fetch alerts
    W->>W: normalize → finding(status = suspected)
    W->>T: deterministic re-check where possible
    W->>DB: findings (confirmed / suspected / informational), progress updates
    FE->>API: GET /api/scans/{id} (polling)
    API-->>FE: progress, then results
    U->>FE: Generate PDF report
    FE->>API: POST /api/reports {scan_id, format: pdf}
    API-->>FE: report id → download link (auth-checked)
```

---

## 4. Technology choices (and why)

| Area | Choice | Reason |
|---|---|---|
| Language | Python 3.12 | Required; mature typing; best Playwright/Pytest/ZAP tooling. |
| API | FastAPI + Pydantic v2 | Typed request/response validation out of the box, automatic OpenAPI docs (useful for API testing and for recruiters). |
| ORM / migrations | SQLAlchemy 2 + Alembic | Industry standard; explicit migrations show professional DB practice. |
| Database | **PostgreSQL** in Docker; SQLite only for fast unit tests | Postgres gives row locking for the job queue, proper JSONB, and concurrency. |
| Browser automation | Playwright (Python) | Auto-waiting, reliable selectors, screenshots/traces on failure, headless Chromium in Docker. |
| Test runner | Pytest | Fixtures, parametrization (boundary values), JUnit XML output that the worker parses into results. |
| Security scanner | OWASP ZAP (official Docker image, daemon mode) | Industry-standard DAST; controlled through its REST API with an API key, called with `httpx` (no extra client library). |
| HTTP client | httpx | Sync + async, timeouts, redirect control (needed for redirect analysis and SSRF safety). |
| HTML parsing | BeautifulSoup + lxml | Link extraction, titles/meta, form/label checks. |
| Passwords | Argon2id (argon2-cffi) | Current OWASP recommendation for password hashing. |
| Sessions | Signed JWT in `HttpOnly; Secure; SameSite=Strict` cookie + CSRF double-submit token | Token is unreachable from JavaScript (XSS-resistant); CSRF token protects state-changing requests. |
| Rate limiting | slowapi | Small, FastAPI-compatible; protects login and scan endpoints. |
| Reports | Jinja2 (HTML), WeasyPrint (PDF from the same HTML), JSON from Pydantic | One template → two formats, so PDF and HTML never disagree. |
| AI | Provider-agnostic interface; first adapter for the Anthropic API | Optional; disabled when no key is set; key lives only in backend env. |
| Frontend | React + TypeScript + Vite, Tailwind CSS, TanStack Query, React Router, Recharts | Typed UI, cached/polling data fetching, charts. |
| Packaging | Docker Compose | One command brings up API, worker, DB, ZAP, Juice Shop, frontend. |
| CI | GitHub Actions | Lint, type-check, unit/API tests, browser tests against Juice Shop service container. |

Exact versions are pinned in Phase 2 (`backend/requirements.lock`, `frontend/package-lock.json`) after checking them against each other.

---

## 5. Security design

### 5.1 Target guard (SSRF and scope protection)
A scan target is accepted only if **all** checks pass, both when it is registered **and again in the worker immediately before every request batch**:

1. Scheme is `http` or `https`; no credentials in the URL; no fragments used for scope.
2. Hostname is in `ALLOWED_TARGET_HOSTS` (environment variable, exact match, lower-cased).
3. The hostname resolves, and **every** resolved IP is checked: cloud metadata ranges (`169.254.0.0/16`, `fd00:ec2::254`) are always blocked; loopback/private ranges are allowed **only** if the host is also listed in `ALLOWED_PRIVATE_LAB_HOSTS`.
4. Redirects are followed manually; every hop is re-validated. Leaving the target's origin ends that branch and is recorded as an "out-of-scope redirect" observation.
5. Crawl limits: max pages, max depth, max duration, per-request timeout, and a politeness delay — all with hard upper bounds enforced server-side.
6. Active security scans require `target.is_lab = true`, which only an admin can set and which requires the host to be in `ALLOWED_PRIVATE_LAB_HOSTS`.

Result: even a compromised `tester` account cannot point the platform at the internet or at internal services.

### 5.2 Platform security controls
| Control | Implementation |
|---|---|
| Authentication | Email + password, Argon2id, lockout/backoff after repeated failures |
| Authorization (RBAC) | `admin` (users, targets, lab flag, config), `tester` (run scans, verify findings, reports), `viewer` (read-only) |
| CSRF | Double-submit token on all POST/PUT/PATCH/DELETE |
| Rate limiting | Login: strict per IP + per account; scan creation: per user |
| Input validation | Pydantic schemas with length/format limits on every field |
| Error handling | Generic messages to clients; full detail only in server logs with a correlation ID |
| Secrets | `.env` (never committed) → container env; `.env.example` contains placeholders only |
| Audit log | Login success/failure, user/role changes, target changes, scan start/cancel, finding status changes, report downloads |
| Subprocess safety | Pytest launched with an argument list (never `shell=True`), fixed working directory, timeout, minimal env |
| File safety | Reports and screenshots stored under generated UUID names; downloads authorized per scan; no user-controlled paths |
| Headers | API and frontend send CSP, HSTS (when TLS), X-Content-Type-Options, frame-ancestors none |

A full STRIDE threat model is delivered in Phase 9 (`docs/THREAT_MODEL.md`).

### 5.3 Finding classification
| Status | Meaning | How it is reached |
|---|---|---|
| `suspected` | A tool reported something that may be a vulnerability | Default for every ZAP alert and heuristic indicator |
| `confirmed` | Reproduced deterministically or verified by a person | Automated re-check with stored request/response evidence, **or** a tester marks it verified (audited) |
| `informational` | Useful observation, not a vulnerability | e.g. server banner, missing optional header on a static asset |
| `false_positive` | Verified as not an issue | Tester action, audited |

Every finding stores: source, severity (`critical/high/medium/low/info`), confidence (`high/medium/low`), evidence (request, response excerpt, parameter), reproduction steps, remediation, CWE / OWASP Top 10 mapping, and manual verification guidance.

---

## 6. Database schema

```mermaid
erDiagram
    users ||--o{ targets : creates
    users ||--o{ scans : starts
    users ||--o{ audit_logs : performs
    targets ||--o{ scans : "scanned by"
    scans ||--|| jobs : "executed via"
    scans ||--o{ pages : discovers
    scans ||--o{ links : checks
    scans ||--o{ test_results : produces
    scans ||--o{ findings : produces
    scans ||--o{ reports : "rendered as"
    scans ||--o{ ai_insights : "explained by"
    findings ||--o{ ai_insights : "explained by"
    test_cases ||--o{ test_results : "executed as"

    users {
        uuid id PK
        string email UK
        string password_hash
        enum role "admin|tester|viewer"
        bool is_active
        int failed_logins
        timestamptz locked_until
        timestamptz created_at
    }
    targets {
        uuid id PK
        string name
        string base_url
        string host
        bool is_lab
        jsonb scope "include/exclude path patterns"
        jsonb auth_profile_ref "names of env-held test creds, never values"
        uuid created_by FK
        timestamptz created_at
    }
    scans {
        uuid id PK
        uuid target_id FK
        uuid started_by FK
        enum type "crawl|qa|security|full"
        enum status "queued|running|completed|failed|cancelled"
        jsonb config
        int progress_pct
        string error_message
        timestamptz queued_at
        timestamptz started_at
        timestamptz finished_at
    }
    jobs {
        uuid id PK
        uuid scan_id FK
        enum state "pending|claimed|done|failed"
        int attempts
        string worker_id
        timestamptz claimed_at
        timestamptz heartbeat_at
    }
    pages {
        uuid id PK
        uuid scan_id FK
        string url
        int status_code
        int response_ms
        int depth
        string title
        jsonb meta "description, robots, canonical, viewport"
        jsonb a11y_issues "missing labels, alt, lang"
    }
    links {
        uuid id PK
        uuid scan_id FK
        string source_url
        string target_url
        bool internal
        int status_code
        jsonb redirect_chain
        enum result "ok|broken|redirect_issue|out_of_scope|timeout"
    }
    test_cases {
        uuid id PK
        string key UK "e.g. auth.login.invalid_password"
        string module
        enum kind "positive|negative|boundary|edge"
        string description
        enum origin "builtin|ai_draft|user"
    }
    test_results {
        uuid id PK
        uuid scan_id FK
        uuid test_case_id FK
        enum outcome "passed|failed|skipped|error"
        int duration_ms
        string failure_message
        string screenshot_path
        string trace_path
        jsonb diagnostics "console errors, failed requests, url"
    }
    findings {
        uuid id PK
        uuid scan_id FK
        string source "zap|header_check|cookie_check|..."
        string title
        string category
        enum severity "critical|high|medium|low|info"
        enum confidence "high|medium|low"
        enum status "suspected|confirmed|informational|false_positive"
        string url
        string parameter
        jsonb evidence
        text reproduction_steps
        text remediation
        text verification_guidance
        string cwe
        string owasp_category
        uuid verified_by FK
        timestamptz verified_at
    }
    ai_insights {
        uuid id PK
        uuid scan_id FK
        uuid finding_id FK "nullable"
        enum kind "summary|explanation|root_cause|remediation|draft_tests|missing_scenarios"
        text content
        string model
        timestamptz created_at
    }
    reports {
        uuid id PK
        uuid scan_id FK
        enum format "pdf|html|json"
        string file_path
        string sha256
        uuid created_by FK
        timestamptz created_at
    }
    audit_logs {
        bigint id PK
        uuid user_id FK
        string action
        string object_type
        string object_id
        string ip
        jsonb details
        timestamptz created_at
    }
```

Test credentials for target logins (e.g. a Juice Shop test account) are **never stored in the database**; `auth_profile_ref` only names environment variables.

---

## 7. Folder structure (as built)

```
sentinelqa/
├── backend/
│   ├── app/                       # the API (FastAPI)
│   │   ├── main.py                # app factory, security headers, CSRF middleware, error handling
│   │   ├── config.py, db.py       # settings from environment variables; database session
│   │   ├── models.py, schemas.py  # database tables; request/response models
│   │   ├── api/                   # routers: auth, users, targets, scans, findings, stats, ai, reports, audit, health
│   │   ├── security/              # passwords, tokens + CSRF, roles, rate limit, target guard (SSRF)
│   │   ├── reports/               # report model, builder, HTML, PDF (Playwright), JSON Schema
│   │   ├── ai/                    # optional AI client and prompts
│   │   ├── redaction.py, audit.py, cli.py
│   ├── worker/                    # runs the scans
│   │   ├── runner.py, jobs.py     # job loop; crawl, QA and security scan logic
│   │   ├── scanner/               # Surface Reconnaissance: crawler, link checker, HTML analysis, scope
│   │   ├── qa/                    # Functional Assurance: launches pytest, parses JUnit XML
│   │   └── security/              # Vulnerability Assessment: passive checks, ZAP client, alert grouping
│   ├── qa_suites/                 # Playwright + pytest suites run AGAINST a target website
│   │   ├── generic/               # safe for any site: availability, responsive layouts
│   │   └── juice_shop/            # lab only: login, registration, search, session, navigation
│   ├── tests/                     # tests OF SentinelQA itself: unit, api, integration, security
│   ├── scripts/                   # check.sh (code checkers), CI helper, sample report export
│   ├── alembic/                   # database migrations
│   └── Dockerfile
├── frontend/                      # the dashboard (React, TypeScript, Tailwind, Vite)
│   ├── src/api, auth, components, lib, pages, test
│   ├── Dockerfile.dev             # development server (port 5173)
│   ├── Dockerfile, nginx.conf     # production build served by nginx (port 8080)
├── docs/                          # this file, roadmap, threat model, guides, images
├── samples/reports/               # sample reports from real Juice Shop scans
├── .github/workflows/ci.yml       # automatic checks on every push
├── docker-compose.yml             # + docker-compose.prod.yml, docker-compose.home.yml
├── .env.example, SECURITY.md, README.md
```

Note the distinction between `qa_suites/` (tests the platform runs **against a target website**) and `tests/` (tests that check **SentinelQA itself**).

---

## 8. API (as built)

Every endpoint and the lowest role allowed to use it is listed in
`backend/tests/security/test_route_protection.py`; that test fails if an endpoint is added
without being listed. All paths start with `/api`.

| Area | Endpoints |
|---|---|
| Auth | `GET /auth/csrf`, `POST /auth/register` (ask for an account; an admin approves it), `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `PATCH /auth/me` (your display name), `POST /auth/login/2fa` (second login step), `POST /auth/2fa/setup`, `/2fa/enable`, `/2fa/disable` |
| Users (admin) | `GET /users`, `POST /users`, `PATCH /users/{id}` |
| Targets | `GET /targets`, `POST /targets`, `GET /targets/{id}`, `PATCH /targets/{id}`, `DELETE /targets/{id}` (admin) |
| Scans | `GET /scans`, `POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /scans/{id}/pages`, `GET /scans/{id}/links`, `GET /scans/{id}/tests`, `GET /scans/{id}/tests/{result_id}/screenshot`, `GET /scans/{id}/compare` (new, fixed, still open) |
| Findings | `GET /findings` (filters: scan, severity, status, source, text), `GET /findings/{id}`, `PATCH /findings/{id}` (verdict + note) |
| Reports (testers and admins) | `GET /reports/scans/{id}?format=html\|pdf\|json`, `GET /reports/targets/{id}?format=...`, `GET /reports/schema` |
| AI (optional) | `GET /ai/status`, `GET /ai/insights`, `POST /ai/findings/{id}/explanation`, `POST /ai/scans/{id}/summary` |
| Dashboard | `GET /stats/overview`, `GET /stats/scores` (A-F grade per website), `GET /stats/activity` (live feed) |
| Scheduled scans | `GET /schedules`, `POST /schedules` (tester), `PATCH /schedules/{id}` (pause or resume), `DELETE /schedules/{id}` |
| Audit (admin) | `GET /audit` |
| Health | `GET /health` |

---

## 9. What changed while building

| Design | As built | Why |
|---|---|---|
| Reports built by the worker and stored | Built by the API on each download, from stored results (`GET /reports/...`; the `reports` table exists but is not used yet) | Always up to date; nothing extra to store or protect |
| AI called by the worker | Called by the API, only when a person clicks | The key stays in one container; AI is off by default |
| AI draft tests from requirements | Not built | Explanations and summaries came first; draft tests are a possible next step |
| Dashboard pages: Tests, Vulnerabilities, History, Reports, Configuration | Overview, Targets, Scans, Findings, Test results, Activity log, Settings; reports are download buttons | Fewer pages, same features |
| Playwright tests of the dashboard (`frontend/e2e`) | Component tests with Vitest; dashboard phone layouts checked by hand | See the roadmap's open items |
| `CONTRIBUTING.md`, `LICENSE` | Not added | The code is public to read, all rights reserved (see README) |

# SentinelQA

[![CI](https://github.com/kareembahri/sentinelqa/actions/workflows/ci.yml/badge.svg)](https://github.com/kareembahri/sentinelqa/actions/workflows/ci.yml)

**A web application quality and security testing platform.**
Point it at a website you are allowed to test. It crawls the site, runs real browser tests,
looks for security problems, and produces evidence-backed reports that separate what was
**proven** from what is only **suspected**.

Python · FastAPI · PostgreSQL · Playwright · pytest · OWASP ZAP · React · TypeScript · Tailwind · Docker · GitHub Actions

![SentinelQA overview](docs/images/overview.png)

## What it does

| Module | What happens | Output |
|---|---|---|
| **Surface Reconnaissance** | Crawls up to 500 pages of the target (and only the target), respects robots.txt crawl-delay, checks every link, measures response times, detects the technologies in use, and maps every form, input field and URL parameter | Attack-surface map, technologies, broken links, redirect chains longer than 3 steps, pages slower than 3 s, duplicate titles, missing descriptions, accessibility problems |
| **Functional Assurance** | Playwright + pytest suites in real Chrome, each run on phone (390x844), tablet (820x1180) and desktop (1440x900): axe-core accessibility scan of every page, keyboard navigation and visible focus, WCAG AA colour contrast, JavaScript and console errors, broken images and failed files on every page, title/language/viewport, form labels, performance on a simulated mid-range phone (LCP, layout shift, page weight). On lab targets also login, registration, field-level error messages, logout (Back and reload), session handling and a login rate-limit test | Pass/fail per test, with a screenshot, a short video, console errors and failed requests for every failure |
| **Vulnerability Assessment** | Passive checks run twice (confirmed only if reproduced): security headers (CSP, framing, HSTS strength, Permissions-Policy, COOP, CORP), cookie flags, lifetime and scope, TLS certificate and old TLS versions, HTTP-to-HTTPS redirect, exposed files (.env, .git, backups, database dumps, source maps), dangerous HTTP methods and TRACE, CSRF tokens and password forms, open redirects, outdated JavaScript libraries with known CVEs, mixed content, internal IPs and secrets in comments, security.txt, CORS, version disclosure, directory listing, verbose errors. On lab targets only, an OWASP ZAP spider and active scan | Findings with severity, CWE, OWASP Top 10 category, evidence, reproduction steps and fix advice |
| **Review** | A person records a verdict on each finding (confirmed, false positive, informational) with a required note | An audited trail of who decided what, and why |
| **Reports** | One scan or a whole target, as PDF, HTML or JSON (with a published JSON Schema) | Sample reports below |
| **Security grade** | Each website gets a grade from A to F, worked out from its open findings, so anyone can understand the result at a glance | Overview and Targets pages |
| **Scheduled scans** | Any scan can repeat every day or every week; the worker starts it by itself, with the same safety checks as a scan started by hand | Scans page |
| **Compare scans** | Each Vulnerability Assessment shows what is **new**, what was **fixed** and what is **still open** since the previous one | Scan detail page |
| **Two-factor login** | Optional codes from an authenticator app (Google or Microsoft Authenticator), with single-use recovery codes | Settings page |
| **Accounts and roles** | People can ask for an account; you approve it. Viewers follow scans and read results; testers also see the evidence, run scans and download reports; admins manage everything | Activity log of every login and change |

**Honest results by design.** OWASP ZAP alerts are never confirmed automatically. SentinelQA's
own simple checks (such as a missing security header) count as *confirmed* only when an
independent second run gives the same result; everything else stays *suspected* until a person
reproduces it and records a note (the server refuses a verdict without one). Reports keep
confirmed, suspected and informational findings in separate sections.

## Screenshots

| Findings | A finding, confirmed by hand |
|---|---|
| ![Findings list](docs/images/findings.png) | ![SQL injection detail](docs/images/finding-detail.png) |

**A failed browser test, with what the browser saw:**

![Test results](docs/images/test-results.png)

The dashboard also has a dark mode, phone layouts, a live activity feed, and a search box that opens with **Ctrl + K** to jump to any page or finding.

## Real results on OWASP Juice Shop

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is a deliberately vulnerable shop,
bundled as the lab target. On it, SentinelQA:

- ran **46 browser tests**: 45 passed, and 1 found a real robustness problem: the start page
  throws JavaScript errors when its third-party scripts (cookie banner, jQuery from a CDN) cannot load;
- found **33 security findings**: 10 from its own passive checks (8 of them confirmed
  automatically because the same check gave the same result twice, such as missing security
  headers) and 23 grouped from **751 OWASP ZAP alerts**, including a high-severity
  **SQL injection** in the product search (`/rest/products/search?q=`);
- that SQL injection was then **verified by hand** (`q=qwert')) OR 1=1--` returned every product,
  including deleted ones) and marked *confirmed*, with the note in the audit log.

Sample reports generated from these scans: [samples/reports/](samples/reports/)
([PDF](samples/reports/sample-report.pdf) · [HTML](samples/reports/sample-report.html) · [JSON](samples/reports/sample-report.json)).

## Architecture

```mermaid
flowchart LR
    user(["Tester&nbsp;in<br/>a&nbsp;browser&nbsp;&nbsp;"]) -->|HTTPS in production| web["Dashboard<br/>React<br/>TypeScript<br/>nginx"]
    web -->|/api| api["API<br/>FastAPI"]
    api --> db[(PostgreSQL)]
    worker["Worker<br/>crawler<br/>Playwright<br/>checks"] -->|picks up jobs| db
    worker -->|only allowed hosts| target["Target&nbsp;website&nbsp;&nbsp;"]
    worker --> zap["OWASP&nbsp;ZAP&nbsp;&nbsp;"]
    subgraph lab [Lab network, no internet]
        zap --> juice["OWASP<br/>Juice&nbsp;Shop&nbsp;&nbsp;"]
    end
    api -.->|optional, off by default| ai["AI&nbsp;explanations&nbsp;&nbsp;"]
```

- The **API** never scans anything itself: it stores a job, and the **worker** runs it.
- Every target passes a **target guard** before every request and redirect: a host allowlist,
  a check of every resolved IP address, and a permanent block on cloud metadata and other
  internal ranges (SSRF protection).
- **Active attacks** (ZAP) only run against lab targets, from a ZAP container on an internal
  network with no internet access.

More detail: [Architecture](docs/ARCHITECTURE.md) · [Threat model (STRIDE)](docs/THREAT_MODEL.md) · [Security policy](SECURITY.md)

## Quick start

You need **Docker Desktop** and **Git**. Commands are for Windows PowerShell; they work the same
on macOS and Linux (use `cp` instead of `Copy-Item`).

```powershell
git clone https://github.com/kareembahri/sentinelqa.git
cd sentinelqa
Copy-Item .env.example .env
```

Open `.env` and replace each `CHANGE_ME` (`POSTGRES_PASSWORD`, `SECRET_KEY`, `ZAP_API_KEY`) with a
long random value. One way to make one:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Then start everything and create your admin account (you choose the password; there is no default):

```powershell
docker compose up -d --build
docker compose run --rm api python -m app.cli create-admin --email you@example.com
```

The first start downloads a few GB (browsers, ZAP, Juice Shop) and takes several minutes.

| Open | Address |
|---|---|
| Dashboard | http://localhost:5173 |
| API documentation | http://localhost:8000/docs |
| Juice Shop (lab target) | http://localhost:3000 |

Everything listens on `127.0.0.1` only, so nobody else on your network can reach it.

## Demo walkthrough (about 15 minutes)

1. Log in at http://localhost:5173. In **Settings**, set your name (reports show your name, never your email).
2. **Targets**: add `Juice Shop` with the address `http://juice-shop:3000`, and tick
   *This is a lab target I own*.
3. **Scans**: choose the target and **Surface Reconnaissance**. Watch the progress bar, then open the scan
   to see pages, links and response times.
4. Run **Functional Assurance** with the *Juice Shop* test profile. In **Test results**, open the failed
   test to see its screenshot and the reason.
5. Run a **Vulnerability Assessment** with ZAP active scanning switched on (the AJAX spider finds more).
   In **Findings**, filter by *High*.
6. Open a finding, follow **How to reproduce**, and record your verdict with a note.
7. On **Targets**, download the **full report** (latest scans) as PDF, HTML or JSON.
8. As admin, open **Activity log** to see every login, scan, verdict and download.

## How it is tested

| What | How many | Where |
|---|---|---|
| Backend: unit, API, integration, security and error-handling tests | 554 | `backend/tests/` |
| Dashboard: component and page tests | 83 | `frontend/src/**/*.test.tsx` |
| Browser QA suites against a live Juice Shop | 46 | `backend/qa_suites/` |
| Code checks | ruff, mypy, bandit, pip-audit, npm audit, TypeScript | `backend/scripts/check.sh` |
| Secret scanning of the whole git history | gitleaks | CI |

Security tests include SSRF bypass attempts (decimal and hex IPs, DNS pointing at private
addresses, redirects to cloud metadata), CSRF on every endpoint, a role check for **every**
endpoint (a test fails if a new endpoint is not listed), rate limits and path traversal.

All of this runs on every push in GitHub Actions ([ci.yml](.github/workflows/ci.yml)), with Juice Shop
started as a service for the browser suites. Test results, screenshots and the built website are
kept as downloadable artifacts on each run.

Run the tests yourself:

```powershell
docker compose run --rm api pytest
docker compose run --rm api sh scripts/check.sh
docker compose run --rm frontend npm test
```

## Production-style run

```powershell
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

Serves the built dashboard from nginx at http://localhost:8080 with a strict Content-Security-Policy
and security headers. Before putting SentinelQA on a real network, put it behind HTTPS and set
`COOKIE_SECURE=true` (see [SECURITY.md](SECURITY.md)).

## Troubleshooting

| Problem | Fix |
|---|---|
| `error during connect` | Docker Desktop is not running. Open it and wait for *Engine running*. |
| `required variable ... is missing a value` | `.env` is missing or still has `CHANGE_ME`. It must be named exactly `.env`. |
| Dashboard does not open | It is still installing the first time: `docker compose logs -f frontend` |
| Scan stays *queued* | The worker is not running: `docker compose ps`, then `docker compose logs worker` |
| ZAP stage fails: "not reachable" | ZAP needs about a minute to start. Wait and scan again. |
| `password authentication failed` | The database was created with an older password. `docker compose down -v` (deletes data) and start again. |

Full list: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#troubleshooting).

## Optional: AI explanations

SentinelQA can ask an AI model to explain a finding in plain words or summarise a scan. It is
**off** unless you add `LLM_API_KEY` to `.env`; without it, the buttons show "Not switched on yet".
When on, only redacted, stored evidence is sent; the AI cannot change findings or test results,
and every answer is labelled as AI-generated and not checked by a person.

## Responsible use

**Only test websites you own or have written permission to test.** Scanning other people's
sites without permission can be illegal.

- SentinelQA refuses targets that are not on a server-side allowlist (`ALLOWED_TARGET_HOSTS`).
- Active attacks run only against lab targets (`ALLOWED_PRIVATE_LAB_HOSTS`), such as the bundled Juice Shop.
- Scan results can contain cookies or personal data from the scanned site; they are redacted in
  reports, and scan output is never committed to git.

Found a security problem in SentinelQA itself? See [SECURITY.md](SECURITY.md).

## Project documents

- [Getting started](docs/GETTING_STARTED.md): step by step for beginners, from installing the tools
- [Architecture](docs/ARCHITECTURE.md): design, data flow, database schema
- [Threat model](docs/THREAT_MODEL.md) and [security policy](SECURITY.md)
- [Development guide](docs/DEVELOPMENT.md): every command, plus troubleshooting
- [Roadmap and acceptance criteria](docs/ROADMAP.md)
- [Presenting SentinelQA](docs/PRESENTATION.md): short pitch, demo script, interview questions

## Author and rights

Designed and built by **Kareem Bahri**.

© 2026 Kareem Bahri. All rights reserved. The code is public so it can be read and reviewed;
it is not licensed for copying, reuse or redistribution without written permission.

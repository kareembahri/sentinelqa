# Development Guide

How to run, test and troubleshoot SentinelQA on your computer.
All commands are run in **PowerShell** from the project folder:

```powershell
cd $HOME\Projects\sentinelqa
```

## First-time setup

1. Create your local secrets file:
   ```powershell
   Copy-Item .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Open `.env` in VS Code (`code .env`). Replace each `CHANGE_ME` (`POSTGRES_PASSWORD`, `SECRET_KEY`,
   `ZAP_API_KEY`) with its own generated value (run the python line once per value). Save.
2. Build and start everything (large download the first time, several minutes):
   ```powershell
   docker compose up -d --build
   ```
   The database tables are created automatically: the API applies the migrations in
   `backend/alembic/versions/` every time it starts.
3. Create your admin account (you choose the password; there is no default):
   ```powershell
   docker compose run --rm api python -m app.cli create-admin --email you@gmail.com
   ```
   Use a real email domain. Special-use domains such as `.local` or `.test` are rejected by the email validator.

## Trying the API in the browser (http://localhost:8000/docs)

The docs page adds the CSRF token to every POST, PATCH and DELETE automatically, so you never copy tokens by hand. (Other clients, such as scripts, must send the `sqa_csrf` cookie value in the `X-CSRF-Token` header.)

1. **POST /api/auth/login**: *Try it out*, enter your email and password, *Execute*. Leave the X-CSRF-Token field empty. Expect **200**.
2. **GET /api/auth/me** shows who you are.
3. Create a target with **POST /api/targets**: `{"name": "Juice Shop", "base_url": "http://juice-shop:3000", "is_lab": true}`.

**Real result vs example.** After *Execute*, the real answer appears under **Server response** (just below *Request URL*). The block labelled **Example Value | Schema** further down is documentation; its ID `3fa85f64-5717-4562-b3fc-2c963f66afa6` and `"string"` values are placeholders.

**Reading results in a browser tab.** GET endpoints also open directly once you are logged in, for example http://localhost:8000/api/targets. Tick *Pretty print* to format the JSON.

Sessions last 60 minutes (ACCESS_TOKEN_MINUTES). After that, log in again.

## Running a website scan (Phase 3)

The API only queues a scan; the **worker** container runs it in the background.

1. In /docs, **POST /api/scans** (with X-CSRF-Token), body: `{"target_id": "<id of your Juice Shop target>"}`.
   The response is `202 Accepted` with `"status": "queued"`. Copy the scan `id`.
2. **GET /api/scans/{scan_id}**: repeat until `status` is `completed`. `progress_pct` and `summary` update as it runs.
3. Results:
   - **GET /api/scans/{scan_id}/pages**: every page with status, response time, title, metadata and accessibility issues.
   - **GET /api/scans/{scan_id}/links?result=broken**: broken links. Other filters: `redirect_issue`, `out_of_scope`, `timeout`, `ok`.
4. Optional limits in the body, for example `{"target_id": "...", "options": {"max_pages": 20, "max_depth": 2}}`.
5. **POST /api/scans/{scan_id}/cancel** stops a scan; pages found so far are kept.

Watch the worker: `docker compose logs -f worker`.

**What the crawler can and cannot see.** It reads the HTML the server sends. Juice Shop is a single-page app: most of its screens are drawn by JavaScript in the browser, so the crawler sees the start page, its scripts and styles, and paths found in robots.txt (such as `/ftp`). Phase 4 adds a real browser (Playwright) for the JavaScript-rendered screens.


## Running browser QA tests (Phase 4)

QA scans open a real Chromium browser (Playwright) and run the Pytest suites in `backend/qa_suites/` against the target.

1. In /docs, **POST /api/scans** with:
   ```json
   {"target_id": "<Juice Shop target id>", "type": "qa", "options": {"profile": "juice_shop"}}
   ```
   Profiles: `generic` (read-only checks, any authorized site) and `juice_shop` (also registers test users and logs in, **lab targets only**).
2. Wait until **GET /api/scans/{scan_id}** shows `"status": "completed"` (a few minutes). `tests` shows passed/failed counts.
3. **GET /api/scans/{scan_id}/tests** lists every test with its kind (positive, negative, boundary, edge), outcome, duration and failure message. Add `?outcome=failed` for failures only.
4. Failed tests have `"has_screenshot": true`. Open the screenshot in the browser:
   `http://localhost:8000/api/scans/{scan_id}/tests/{result_id}/screenshot`

A failed test is a **finding about the target**, not a broken scan: the scan still ends as `completed`. A scan ends as `failed` only when the test run itself could not finish (timeout, crash, no results).

**Running the suites by hand** (useful while writing new tests):
```powershell
docker compose exec worker sh -c "cd qa_suites && SQA_TARGET_URL=http://juice-shop:3000/ python -m pytest -v generic juice_shop"
```

## Security scans (Phase 5)

1. In /docs, **POST /api/scans**: `{"target_id": "<id>", "type": "security"}`.
   This runs SentinelQA's **passive** checks: ordinary GET requests only, no attack payloads, so it is allowed on any authorized target. It checks security headers, Content-Security-Policy quality, cookie flags, HTTPS, CORS, Subresource Integrity on third-party scripts, technology disclosure, robots.txt, directory listings and stack traces in error pages.
2. When the scan is `completed`, **GET /api/findings?scan_id=<scan id>** lists findings, most severe first. Filters: `severity`, `status`, `source`, `category`, `q` (text search).
3. **GET /api/findings/{id}** shows the evidence, a curl command to reproduce it, the fix, verification guidance, the CWE and the OWASP Top 10 category.

**Finding status.** Every check runs **twice**. A finding seen both times is `confirmed`; seen only once it stays `suspected` with a note. Info-level observations are `informational`. After checking a finding by hand, record your verdict (audited):
```json
PATCH /api/findings/{id}
{"status": "false_positive", "note": "Header is set by the reverse proxy in production"}
```

### Active scans with OWASP ZAP (lab targets only)

Active scanning sends real attack payloads (SQL injection, XSS, path traversal...). SentinelQA only allows it on targets marked `is_lab` that are in `ALLOWED_PRIVATE_LAB_HOSTS`, such as Juice Shop.

1. Add `ZAP_API_KEY` to `.env` (generate it with the command at the top of `.env.example`), then `docker compose up -d`.
2. **POST /api/scans**:
   ```json
   {"target_id": "<juice shop id>", "type": "security", "options": {"active": true}}
   ```
   Optional: `zap_spider_minutes` (1-15, default 3), `zap_active_scan_minutes` (1-60, default 10), `zap_ajax_spider` (true to let ZAP explore with a real browser; slower).
3. The scan runs the passive checks first, then ZAP: spider, active scan, then alert collection. Expect 10-20 minutes with the defaults. Progress shows in **GET /api/scans/{id}**.
4. ZAP findings have `source: "zap"` and are **always `suspected`** (or `informational`). Each one stores the request ZAP sent and an excerpt of the response. Repeat the request, decide, then PATCH the finding to `confirmed` or `false_positive`.

Tip: run a crawl of the same target first. ZAP starts from the pages that crawl found, which matters for single-page apps like Juice Shop.

How ZAP is contained:
- ZAP is only on the internal Docker network `lab` (no internet), together with Juice Shop and the worker. It has no published port.
- Its API needs the key, which only the worker has.
- ZAP runs in *protect* mode with a context that contains only the target, and every stage has a time limit and can be cancelled.

## The dashboard (Phase 6)

Open **http://localhost:5173** and log in with your SentinelQA account.

- The first `docker compose up -d` after Phase 6 downloads the website libraries (a few minutes). Follow it with `docker compose logs -f frontend` until you see `Local: http://localhost:5173/`, then press Ctrl+C to stop following.
- Edits to files in `frontend/src` appear in the browser automatically.
- Dashboard tests: `docker compose run --rm frontend npm test`
- Type check: `docker compose run --rm frontend npm run typecheck`
- The dashboard only talks to `/api` on its own address; Vite forwards that to the API container, so the session and CSRF cookies work exactly as in /docs.

## AI explanations (Phase 7, optional)

AI is **off** unless `LLM_API_KEY` is set in `.env`. While it is off, the dashboard shows the
"Explain with AI" and "Summarize with AI" boxes with a greyed-out "Not switched on yet" button,
and the API answers 503 to any request to generate.

To switch it on:
1. Create an API key at https://console.anthropic.com (this is a paid service; each answer costs a few cents).
2. Put it in `.env`: `LLM_API_KEY=...` (never commit it; `.env` is git-ignored).
3. Run `docker compose up -d api` so the API restarts with the key.

Safety rules (each covered by tests in `backend/tests/api/test_ai.py`):
- Answers are saved in their own table (`ai_insights`) and always labelled "AI-generated · not checked by a person".
- The AI can never change a finding, a verdict or a test result.
- Only data SentinelQA already stored is sent, after cookies, tokens, passwords and Authorization headers are removed.
- Text from scanned websites is marked as untrusted data, so instructions hidden in a web page are not followed.
- Asking needs the tester role, is limited to 10 requests per minute, and is written to the activity log.
- The key stays in the API container; it is never sent to the browser or returned by any endpoint.

## Reports (Phase 8)

- **One scan:** open a completed scan in the dashboard → **Report** → PDF, HTML or JSON.
- **Everything about a site:** **Targets** page → **Full report (latest scans)**. It combines the latest completed crawl, browser-test run and security scan of that target.
- API: `GET /api/reports/scans/{id}?format=pdf|html|json`, `GET /api/reports/targets/{id}?format=...`. Login required; every download is written to the activity log.

What a report contains: target and scan settings, dates, a plain-language summary computed from the numbers, findings by severity, separate sections for **confirmed**, **suspected**, **informational** and **dismissed** findings (with proof, reproduction steps and fixes), browser test results, crawl problems, any AI summary (clearly labelled) and the limitations of automated testing.

Safety: cookies, tokens, passwords and authorization headers are removed from the proof; everything from scanned websites is escaped (shown as text, never run); the PDF is printed by the built-in Chromium with JavaScript off and no network access.

**JSON format:** every JSON report follows `backend/report.schema.json` (also served at `GET /api/reports/schema`). After changing `app/reports/model.py`, regenerate it:
```
docker compose run --rm api python -m app.reports.schema report.schema.json
```

## Code checks (Phase 9)

```
docker compose run --rm api sh scripts/check.sh
docker compose run --rm frontend npm audit
```

`check.sh` runs **ruff** (style and common bugs), **mypy** (types), **bandit** (security patterns) and
**pip-audit** (known vulnerable libraries), and ends with `ALL CHECKS PASSED` or `SOME CHECKS FAILED`.
Where a rule is switched off or a line is marked `# nosec` / `# noqa`, the reason is written next to it.
Accepted `npm audit` findings are listed in `SECURITY.md`.

After changing `requirements.txt`, rebuild and refresh the lockfile:
```
docker compose build api worker
docker compose run --rm api pip freeze | Out-File -Encoding utf8 backend/requirements.lock
```

## Production-style dashboard (Phase 10)

The development server (port 5173) reloads on every change. To try the finished website the
way it would really be served (built once, nginx, strict security headers):

```
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

Open **http://localhost:8080**. To go back to the development server:

```
docker compose up -d --build frontend
```

## Security grades and scheduled scans

- **Grade (A-F):** every website starts at 100 points and loses points for each open problem in its
  latest completed security scan: critical 40, high 20, medium 6, low 2 (suspected ones count half;
  informational notes and false positives count nothing). A 90+, B 80+, C 70+, D 60+, F below.
  The rules are in `backend/app/scoring.py`.
- **Scheduled scans:** on the Scans page, *Add schedule* repeats a scan every day or every week. The
  first one starts within a minute. The worker checks every rule again each time (allowlist, lab-only
  attacks, valid options) and skips a run, with the reason shown, if something is wrong or the previous
  scheduled scan is still running, or the person who created it is no longer allowed to start scans.
  Schedules only run while SentinelQA (the worker) is running.
- **Search:** press **Ctrl + K** (Cmd + K on a Mac) anywhere in the dashboard.
- **Compare scans:** a completed security scan shows what is new, fixed and still open compared with the
  previous completed security scan of the same website (matched by tool, title, parameter and address).

## Two-factor login

**Settings → Two-factor login → Set up**: scan the QR code with an authenticator app (Google
Authenticator, Microsoft Authenticator, Authy…), type the 6-digit code, and **save the 10 recovery
codes** somewhere safe. From then on, logging in asks for the code after the password.

- Lost phone: log in with one of the recovery codes (each works once), or ask an admin to use
  **Reset 2FA** in Settings → Users. You can then set it up again on the new phone.
- "That code is not right": the phone's clock is probably off. Turn on automatic time on the phone.
- The same code cannot be used twice; wait for the next one (every 30 seconds).

## The three assessment areas

| Area (scan type) | What it adds | Where the code is |
|---|---|---|
| Surface Reconnaissance (`crawl`) | Up to 500 pages, robots.txt `Crawl-delay` respected (capped at 10 s), technologies, forms and URL parameters (the attack surface), duplicate titles, missing descriptions, slow pages, long redirect chains | `worker/scanner/crawler.py`, `worker/scanner/tech.py`, `_recon()` in `app/api/scans.py` |
| Functional Assurance (`qa`) | Every generic test on phone, tablet and desktop; axe-core; keyboard; contrast; every-page errors; performance; form labels; on Juice Shop also logout/Back/reload, login rate limit and field-level errors; a video of every failed test | `qa_suites/generic/`, `qa_suites/juice_shop/test_security_behaviour.py`, limits in `qa_suites/thresholds.json` |
| Vulnerability Assessment (`security`) | Exposed files, HTTP methods and TRACE, TLS and HTTPS redirect, HSTS strength, CSRF tokens, password forms, open redirects, outdated JavaScript libraries, mixed content, leaks in comments, security.txt, cookie lifetime and scope, Permissions-Policy, COOP, CORP | `worker/security/deep_checks.py`, `worker/security/tls.py`, `worker/security/libraries.py` + `vulnerable_libraries.json` |

The stored type values (`crawl`, `qa`, `security`) did not change, so older scans keep working.

**Live progress.** The worker writes each real step to the scan's log (`scans.activity`, the
last 300 lines) and the current step to `scans.current_step`. The scan page shows them like a
terminal and estimates the time left from the real progress. A scan is marked completed the
moment its work is done; there is no artificial waiting.

**axe-core** (the accessibility engine) is downloaded into the worker image at build time by
`scripts/fetch_axe.py`, and checked against the sha512 value npm publishes. If the download
fails, the image still builds and the accessibility test reports "skipped".

**Thresholds** for performance and contrast are in `backend/qa_suites/thresholds.json`.
**Vulnerable library versions** are in `backend/worker/security/vulnerable_libraries.json`;
update it when a library publishes a security release.

**Checking everything at once (Windows):** double-click `Check SentinelQA.bat` on the Desktop.
It rebuilds the images and writes every result (code checks, migrations, backend tests,
dashboard type check, tests and build) to the `check-results` folder.

## Opening the dashboard on your phone (home Wi-Fi only)

Normally only this computer can open SentinelQA. To use it on your phone at home:

1. Make sure the computer and the phone are on **your home Wi-Fi**.
2. Switch it on:
   ```
   docker compose -f docker-compose.yml -f docker-compose.home.yml up -d frontend
   ```
3. Find the computer's address on the Wi-Fi: run `ipconfig` and look under
   **Wireless LAN adapter Wi-Fi** for **IPv4 Address** (for example `192.168.1.5`).
4. On the phone, open `http://<that address>:5173` (for example `http://192.168.1.5:5173`) and log in.

Switch it off when you are done, and always before leaving home:
```
docker compose up -d frontend
```
A plain `docker compose up -d` also switches it off, so it is never left on by accident.

**Never switch it on on a shared Wi-Fi** (cafe, university, hotel, airport): everyone on that
network could reach the login page, and the connection has no padlock (plain HTTP).

If the phone cannot connect: check that both devices are on the same Wi-Fi, that the address
is the current one (it can change), and allow Docker Desktop through Windows Firewall on
**private** networks only. Some routers have "guest" or "AP isolation" modes that block this.

## Automatic checks on GitHub (Phase 10)

Every push to `main` runs `.github/workflows/ci.yml` on GitHub's computers:

| Job | What it does |
|---|---|
| Backend | ruff, mypy, bandit, pip-audit, then all backend tests (including a real PDF print) |
| Dashboard | type check, tests, production build, `npm audit` for what ships to browsers |
| Browser QA suites | starts OWASP Juice Shop and runs the same Playwright suites a QA scan runs; only the known Juice Shop finding may fail |
| Secrets | gitleaks scans the whole git history for passwords or keys (test files with fake secrets are excluded in `.gitleaks.toml`) |

Results, screenshots and the built website are kept as downloadable *artifacts* on each run's page
(GitHub → **Actions** → click a run).

## Everyday commands

| Task | Command |
|---|---|
| Start everything | `docker compose up -d` |
| Status of containers | `docker compose ps` |
| API logs (Ctrl + C to stop watching) | `docker compose logs -f api` |
| Worker logs (scans) | `docker compose logs -f worker` |
| Restart after editing code | `docker compose restart api worker` |
| Run the platform's tests | `docker compose run --rm api pytest` |
| Run one test file | `docker compose run --rm api pytest tests/api/test_health.py -v` |
| Stop everything (keeps data) | `docker compose down` |
| Stop and **delete** the database | `docker compose down -v` |
| Rebuild after changing requirements | `docker compose build api` |
| Open a database shell | `docker compose exec db psql -U sentinelqa -d sentinelqa` |
| Create another admin | `docker compose run --rm api python -m app.cli create-admin --email x@gmail.com` |

Open in your browser:
- API documentation: http://localhost:8000/docs
- Health check: http://localhost:8000/api/health
- OWASP Juice Shop (lab target): http://localhost:3000

## Database changes (Alembic)

When a model in `backend/app/models.py` changes:
```powershell
docker compose run --rm api alembic revision --autogenerate -m "describe the change"
# read the generated file in backend/alembic/versions/ before applying it
docker compose run --rm api alembic upgrade head
```
Always read generated migrations. Autogenerate can miss renames (it sees a drop plus an add).

## Lockfile

`requirements.txt` pins the packages we use directly. To record the exact version of *every* installed package:
```powershell
docker compose run --rm api pip freeze | Out-File -Encoding utf8 backend/requirements.lock
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `required variable SECRET_KEY is missing a value` | `.env` is missing or not filled in. Repeat first-time setup step 1. The file must be named exactly `.env` in the project folder (not `.env.txt`). |
| `SECRET_KEY must be at least 32 characters` | Paste a generated value, not a short word. |
| `error during connect` / `cannot find the file specified` | Docker Desktop is not running. Open it and wait for **Engine running**. |
| `port is already allocated` for 8000 | Another program uses port 8000. Stop it, or change the left number in `docker-compose.yml` (for example `127.0.0.1:8001:8000`) and use that port in the browser. |
| `/api/health` returns `"database": "unavailable"` | Check `docker compose ps` (db should be `healthy`) and `docker compose logs db`. If you changed `POSTGRES_PASSWORD` after the first start, the old password is still stored: run `docker compose down -v` (deletes DB data) and start again. |
| `password authentication failed` | Same as above: the database volume was created with a different password. |
| `Permission denied` writing to `alembic/versions` (only when creating a new migration) | Run that one command as root: add `--user root` after `run --rm`. |
| `Target database is not up to date` | Apply migrations: `docker compose run --rm api alembic upgrade head`. |
| `403 CSRF token missing or invalid` | In /docs: reload the page (F5) and try again, leaving the X-CSRF-Token field empty. From scripts: send the `sqa_csrf` cookie value in the X-CSRF-Token header. |
| `401 Invalid email or password` although the password is right | After 5 wrong attempts the account is locked for 15 minutes. Wait, or have another admin unlock it with PATCH /api/users/{id} `{"unlock": true}`. |
| `429 Too many requests` | More than 5 login attempts in a minute from your computer. Wait 60 seconds. |
| `Target host could not be resolved` for juice-shop | The juice-shop container is not running: `docker compose up -d juice-shop`. |
| `value is not a valid email address` in create-admin | Use a normal email domain (for example gmail.com), not `.local` or `.test`. |
| Scan stays `queued` forever | The worker is not running. `docker compose ps` should list `worker` as running; check `docker compose logs worker`. |
| Scan `failed`: "Target failed the authorization check" | The target's host is no longer in ALLOWED_TARGET_HOSTS, or it now resolves to a blocked address. Check `.env` and `docker compose ps juice-shop`. |
| `409 You already have 3 scans queued or running` | Wait for one to finish, or cancel one with POST /api/scans/{id}/cancel. |
| Scan `failed`: "The worker stopped unexpectedly" | The worker was restarted mid-scan. Start the scan again. |
| QA scan `failed`: "pytest exit code 4" or "produced no test results" | The suites could not start. Run them by hand (command above) to see the error, and check `docker compose logs worker`. |
| QA scan `failed`: "hit its time limit" | Raise `max_duration_s` (up to 1800) or check that Juice Shop is responding: `docker compose ps juice-shop`. |
| `Executable doesn't exist at /ms-playwright/...` | The image was built before Phase 4. Run `docker compose build` again. |
| Many QA tests fail with timeouts | Juice Shop may still be starting. Wait a minute, then start the scan again. |
| `required variable ZAP_API_KEY is missing a value` | Add `ZAP_API_KEY=<generated value>` to `.env` (Phase 5B). |
| Vulnerability Assessment `failed`: "The OWASP ZAP stage failed: OWASP ZAP is not reachable" | ZAP needs about a minute to start. Check `docker compose ps zap` and `docker compose logs zap`, then scan again. The passive findings of the failed scan are kept. |
| ZAP stage fails with "HTTP 403" | The worker and ZAP have different keys. Run `docker compose up -d` after changing `.env`, so both restart with the new key. |
| `400 Active scanning needs OWASP ZAP` | The API has no ZAP_URL: the stack was started with an old `docker-compose.yml`. Run `docker compose up -d`. |
| http://localhost:5173 does not open | The dashboard is still installing. Check `docker compose logs frontend`. |
| Dashboard says "Cannot reach the SentinelQA API" | The API container is down: `docker compose ps`, then `docker compose up -d`. |
| `npm error` in `docker compose logs frontend` | Usually a download problem. Check your internet, then `docker compose restart frontend`. |
| The dashboard ignores a new API feature, or the API behaves like before your change | The API and worker load the backend code only when they start. After changing files in `backend/`, run `docker compose restart api worker`. |
| AI button says "Not switched on yet" after adding a key | Run `docker compose up -d api` (a restart alone does not re-read `.env`). |
| AI answer fails with "refused the API key" | The key in `.env` is wrong or was revoked. Create a new one and run `docker compose up -d api`. |
| PDF download says "The PDF could not be created" | Download the HTML report instead, and check `docker compose logs api`. Rebuilding the API image (`docker compose up -d --build api`) reinstalls the browser. |
| Test fails: "The report model changed. Regenerate" | Run `docker compose run --rm api python -m app.reports.schema report.schema.json`. |
| `FAILED to resolve 'db'` | The command was run outside Compose. Use `docker compose run --rm api ...` so the container joins the project network. |

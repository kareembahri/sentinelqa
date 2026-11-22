# Security policy

SentinelQA is a security testing tool, so it is held to a higher standard than a
normal web app: it must never become the easiest way into the systems it tests.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.
Use GitHub's private reporting instead: **Security → Report a vulnerability** on this
repository. Include what you found, how to reproduce it, and what an attacker could do.
You will get a reply within 7 days. Please give a reasonable time to fix the problem
before publishing details.

## Supported versions

Only the latest version on the `main` branch receives fixes.

## Using SentinelQA responsibly

- Only scan websites you own or have **written permission** to test. Scanning other
  sites can be illegal.
- Active attack tests (OWASP ZAP) run only against **lab targets** listed in
  `ALLOWED_PRIVATE_LAB_HOSTS`, such as the bundled OWASP Juice Shop.
- The passive Vulnerability Assessment is safe for any authorized site: it sends ordinary
  GET requests, one OPTIONS request (which only asks which methods exist) and one TRACE
  request with a harmless marker header. It **never** sends PUT, DELETE or attack payloads.
  Open-redirect checks use an address that cannot exist (`sentinelqa-redirect-probe.invalid`),
  and the TLS check only performs handshakes. Secrets found in exposed files or comments are
  masked in the evidence (only the first two characters are kept).
- Functional Assurance tests that send many wrong passwords or create accounts (the
  rate-limit and registration tests) run only in the lab-only Juice Shop profile.
  Logout, delete and unsubscribe links are never followed by any check.
- SentinelQA is meant to run on your own computer or a private network. All ports are
  bound to `127.0.0.1` by default. Before exposing it to a network, put it behind HTTPS
  and set `COOKIE_SECURE=true`.
  The optional `docker-compose.home.yml` opens only the dashboard to your own home Wi-Fi;
  never use it on a shared network.

## How SentinelQA protects itself

| Area | Protection | Where it is tested |
|---|---|---|
| Logins | Argon2id password hashes; 5 failed logins lock an account for 15 minutes; 5 login attempts per minute per address (see Known limitations) | `tests/api/test_auth.py` |
| Two-factor login | Optional one-time codes from an authenticator app (TOTP, RFC 6238, tested against the official values); a used code cannot be reused; wrong codes count towards the account lock; 10 single-use recovery codes stored only as hashes; turning it off needs the password and a code; an admin can reset it for a lost phone | `tests/api/test_two_factor.py`, `tests/unit/test_totp.py` |
| Sessions | Signed token in an HttpOnly, SameSite=Strict cookie; logout and role changes invalidate every copy of the cookie | `tests/api/test_auth.py`, `tests/api/test_users_and_rbac.py` |
| CSRF | Every change (POST/PATCH/PUT/DELETE) needs a signed token in a header that other sites cannot read | `tests/security/test_route_protection.py` |
| Permissions | Three roles (viewer, tester, admin); **every** endpoint is listed with its required role and tested automatically | `tests/security/test_route_protection.py` |
| New accounts | Anyone can ask for an account, but it starts switched off with the lowest role (viewer) until an admin approves it; the form gives the same answer for known and new emails and is rate limited | `tests/api/test_register.py` |
| Viewers | See results and progress, but not evidence, reproduction steps or reports (those explain how to attack the site) | `tests/api/test_findings.py`, `tests/api/test_reports.py` |
| Who can be scanned (SSRF) | Allowlist of hosts; every resolved IP address checked; cloud metadata and other dangerous ranges always blocked; checked again before every request and redirect | `tests/security/test_target_guard.py`, `tests/unit/test_crawler.py` |
| Active attacks | Only on lab targets; ZAP is on an internal Docker network without internet; ZAP runs in protect mode with a target-only scope | `tests/integration/test_worker_security.py`, `tests/unit/test_zap_active.py` |
| Scheduled scans | Only testers and admins create them; the same rules as a hand-started scan are checked when the schedule is saved and again every time it runs (allowlist, DNS, lab-only attacks, valid options); at most 20 schedules; every run is audited | `tests/api/test_schedules.py` |
| Honest results | ZAP findings are never auto-confirmed; SentinelQA's own checks are confirmed only if an independent second run agrees; a person's "confirmed" or "false positive" verdict needs a note and is audited | `tests/api/test_findings.py`, `tests/unit/test_security_checks.py` |
| Data from scanned sites | Treated as untrusted: shown as text, never run (dashboard, reports); marked as untrusted data in AI prompts | `FindingDetailPage.test.tsx`, `tests/api/test_reports.py`, `tests/api/test_ai.py` |
| Secrets | `.env` is never committed; cookies, tokens and passwords are removed from evidence before reports or AI; the AI key never reaches the browser | `tests/unit/test_redaction.py`, `tests/api/test_ai.py` |
| Errors | Generic error messages with a request ID; details only in the server log | `tests/security/test_error_handling.py` |
| HTTP headers | Strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, `no-store` on API answers | `tests/security/test_error_handling.py` |
| Audit trail | Logins, scans, verdicts, user changes, AI use and report downloads are logged with user and IP | several API tests |
| Dependencies | `pip-audit`, `npm audit`, `bandit`, `ruff` and `mypy` run on every change | `backend/scripts/check.sh`, CI |

The full list of threats and how each is handled is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Dependency findings we accept (for now)

Checked with `pip-audit` and `npm audit` on 12 Nov 2026, and again on 13 Nov 2026 after adding the QR-code library (`qrcode`), which added no new findings. All backend findings were fixed by
upgrading (FastAPI 0.162.4, Starlette 1.10.0, PyJWT 2.15.1, pytest 9.2.0). These remain:

| Package | Advisory | Why it is accepted | Plan |
|---|---|---|---|
| vitest 2.1.9, @vitest/mocker, tinypool | GHSA-82fw-gwwq-j7x9, GHSA-qxg6-89mg-rqv8, GHSA-5gmw-xhrv-c9v3 | Test runner only. It runs our own test files on a developer machine and is never part of the website. | Move to Vitest 5 together with Vite 7+ (breaking upgrade). |
| esbuild (inside Vite 5) | GHSA-67mh-4wv8-2f99 | Affects esbuild's own dev server, which Vite does not use; the dev server is bound to 127.0.0.1. Not in the production build. | Same upgrade as above. |
| react-router 6.30.6 | GHSA-wrjc-x8rr-h8h6, GHSA-337j-9hxr-rhxg | The open-redirect case is blocked in our code: after login SentinelQA only returns to internal paths (`safeInternalPath`, tested). The second advisory needs server-side rendering, which SentinelQA does not use. | Move to React Router 7. |

## Known limitations

- There is no self-service password reset yet. People choose a password when they ask for an account; an admin must approve it.
- Two-factor secrets are stored in the database as they are (the database is only reachable inside Docker). Encrypting them would need an extra cryptography library.
- The development setup serves plain HTTP on `127.0.0.1`. That is fine on one computer,
  not on a network.
- Automated scanning cannot prove a website is secure; reports say so explicitly.
- When you use the dashboard, the API sees every request as coming from the dashboard's
  container, not from your device. So the address in the activity log, and the
  "5 login attempts per minute" limit, are shared by everyone using the dashboard. The
  account lock (5 wrong passwords lock that account for 15 minutes) still works per
  account. Telling devices apart would need the proxy to pass on the real address and
  the API to trust it only from that proxy; on Docker Desktop the real address is often
  not visible inside containers anyway.

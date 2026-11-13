# Threat model (STRIDE)

This document lists what could go wrong with SentinelQA itself, and how each risk is
handled. It uses **STRIDE**, a common checklist of six kinds of threats:
**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service and **E**levation of privilege.

## What we protect

| Asset | Why it matters |
|---|---|
| User accounts and sessions | Whoever holds a session can start scans and change verdicts. |
| The scanner's reach | SentinelQA sends requests on the user's behalf. Misused, it could attack sites without permission or reach internal services (SSRF). |
| Findings and verdicts | Reports are trusted by clients; results must not be faked or silently changed. |
| Evidence | May contain cookies, tokens or personal data from scanned sites. |
| Secrets | `SECRET_KEY`, database password, `ZAP_API_KEY`, `LLM_API_KEY`. |

## Who might attack

- **Outside attacker** on the network or the internet, without an account.
- **A malicious website** being scanned: it controls every byte SentinelQA receives
  (HTML, headers, redirects, error messages) and may try to attack the scanner back.
- **A logged-in user with a low role** (viewer, tester) trying to do more than allowed.
- **Another website open in the user's browser** trying to act through their session (CSRF).

## Trust boundaries

```
 Browser ──(1)── Dashboard / API ──(2)── PostgreSQL
                      │
                      ├──(3)── Worker ──(4)── Target website (untrusted)
                      │           └──(5)── OWASP ZAP ── lab network only ── Juice Shop
                      └──(6)── AI service (optional, outside)
```

1. Browser to API: user input, cookies, CSRF tokens.
2. API to database: only through the ORM with bound parameters.
3. API to worker: through the jobs table, never directly.
4. Worker to target: everything that comes back is untrusted data.
5. Worker to ZAP: internal Docker network, API key, no internet for ZAP.
6. API to AI: only redacted, stored data leaves; answers come back as untrusted text.

## Threats and controls

### S: Spoofing (pretending to be someone else)

| Threat | Control | Status |
|---|---|---|
| Password guessing | Argon2id hashes, 5 attempts/minute per address, account lock after 5 failures | Done, tested |
| Stolen or guessed password | Optional two-factor login with authenticator-app codes; codes cannot be replayed; recovery codes hashed and single-use | Done, tested |
| Stolen session cookie used after logout | Token version in every session; logout or role change invalidates all copies | Done, tested |
| Session cookie read by a script on the page | HttpOnly cookie; strict CSP; no third-party scripts in the dashboard | Done |
| Login over plain HTTP | Local-only by default; `COOKIE_SECURE=true` and HSTS for real deployments | Documented |

### T: Tampering (changing data without permission)

| Threat | Control | Status |
|---|---|---|
| Another website submits actions in the user's name (CSRF) | Signed double-submit token required on every change, plus SameSite=Strict cookies | Done; every endpoint tested |
| SQL injection into SentinelQA | SQLAlchemy ORM with bound parameters; no SQL built from strings | Done; checked by bandit |
| A scanned site plants HTML/JS that runs in the dashboard or a report | All values rendered as text (React, `html.escape`); reports have no JavaScript and a CSP; PDF printed with JavaScript off and no network | Done, tested |
| Prompt injection: a web page tells the AI to mark a finding as confirmed | Untrusted text wrapped in `<data>` blocks with instructions not to obey it; the AI endpoint cannot change findings at all | Done, tested |
| Results edited to hide a problem | Only testers/admins can change a verdict; every change is audited with old and new value and a note | Done, tested |

### R: Repudiation (denying having done something)

| Threat | Control | Status |
|---|---|---|
| "I never confirmed that finding" | Audit log: user, time, IP, old/new status and note | Done |
| Untracked scans or report downloads | Scan creation, cancellation, AI use and report downloads are audited | Done |
| Audit entries deleted | No API can edit or delete audit entries; admin read-only view | Done |

### I: Information disclosure (leaking data)

| Threat | Control | Status |
|---|---|---|
| **SSRF**: the scanner is pointed at internal services or cloud metadata | Host allowlist; every resolved IP checked; metadata and special ranges always blocked; decimal/hex/IPv6 tricks rejected; re-checked before every request and redirect | Done, extensively tested |
| Secrets from scanned sites end up in reports or AI prompts | Redaction of cookies, tokens, passwords, Authorization headers and secret-named fields | Done, tested |
| Error messages reveal internals | Generic 500 answer with request ID; stack traces only in the server log | Done, tested |
| Screenshot download reads other files (path traversal) | Paths resolved and required to stay inside the scan's folder | Done, tested |
| Secrets committed to git | `.env` git-ignored; `.env.example` holds placeholders only; gitleaks scans the whole history in CI | Done |
| AI key exposed to the browser | Key only in the API container; never returned by any endpoint | Done, tested |
| Report shared with a client reveals the tester's email | Reports show a display name or "a SentinelQA user" | Done, tested |

### D: Denial of service (making it unusable)

| Threat | Control | Status |
|---|---|---|
| Flooding the login or scan endpoints | Rate limits (login, scans, AI, reports) | Done, tested |
| A target with endless pages or huge responses | Page, depth, size and time limits per scan; response bodies capped | Done |
| A scan that never ends | Time limits per stage, cancel button, heartbeat and stale-job recovery | Done, tested |
| Too many scans at once | At most 3 queued or running scans per user | Done, tested |

### E: Elevation of privilege (getting more rights)

| Threat | Control | Status |
|---|---|---|
| A viewer calls tester/admin endpoints directly | Role checked on the server for every endpoint; a test fails if any endpoint is missing from the role table | Done, tested |
| A user makes themselves admin | Role changes are admin-only; the profile endpoint rejects `role` and `email`; admins cannot demote themselves | Done, tested |
| Active attacks against a real (non-lab) site | Lab flag only for hosts in `ALLOWED_PRIVATE_LAB_HOSTS`; checked when the scan is created and again in the worker; ZAP has no internet route | Done, tested |
| Compromised scanner container reaches other systems | Containers run as a non-root user; ports bound to `127.0.0.1`; ZAP on an internal network | Done |

## Accepted risks (for now)

- **No self-service password reset.** Acceptable for a local, single-team tool; would be
  required before offering it as an online service. (Two-factor login is available.)
- **Plain HTTP in development.** Only `127.0.0.1` can reach it, unless the optional home Wi-Fi
  switch (`docker-compose.home.yml`) is on; that is meant for your own home network only.
- **One address for every dashboard user.** Requests reach the API through the dashboard's
  proxy, so the per-address login limit and the IP in the audit log refer to the proxy.
  The per-account lock still applies. See SECURITY.md, Known limitations.
- **The QA browser runs third-party JavaScript from the target.** It runs inside the
  worker container, with requests outside the target blocked by the scope guard.

## Review

Revisit this document whenever a new kind of input, output or integration is added
(for example: login to target sites, scheduled scans, webhooks).

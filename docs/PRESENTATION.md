# Presenting SentinelQA

How to explain SentinelQA to a recruiter, an interviewer, or someone who does not work in tech.

## In one sentence

> SentinelQA is a tool I built that checks websites for bugs and security holes automatically,
> and then writes a report that is honest about what is proven and what is only suspected.

## For someone outside tech (30 seconds)

> Before a shop opens, someone walks through it: do the doors open, do the tills work, are the
> locks strong? SentinelQA does that for websites. It visits every page, clicks through the site
> like a real customer, and tries the tricks a burglar would try, but only on practice websites
> made for that. At the end it writes a report: what works, what is broken, and which locks are weak.

## For a QA or security interviewer (1 minute)

> SentinelQA is a full-stack testing platform: FastAPI and PostgreSQL behind a React dashboard, all
> in Docker. It has three engines. A crawler maps the site and checks every link. A Playwright and
> pytest engine runs browser test suites (login, registration, forms, boundary values, sessions,
> responsive layouts) and keeps a screenshot of every failure. A security engine runs passive checks
> and, on lab targets only, an OWASP ZAP active scan.
>
> The part I care most about is honesty: scanner alerts are never reported as confirmed. On OWASP
> Juice Shop, ZAP raised 751 alerts. SentinelQA grouped them into 23 findings, and I verified the
> SQL injection by hand before marking it confirmed. The tool itself is hardened: SSRF protection,
> CSRF, role checks tested on every endpoint, a STRIDE threat model, and CI with gitleaks.

## Demo script (5 minutes)

Have everything running before you start (`docker compose up -d`), and be logged in.

| Time | Show | Say |
|---|---|---|
| 0:00 | **Overview** page | "This is the summary of the latest scans: findings by severity and the browser test pass rate." |
| 0:45 | **Targets** | "You can only add websites on an allowlist. Active attacks are only allowed on lab targets like this practice shop." |
| 1:15 | **Scans**, open a completed scan | "Each scan runs in the background in a separate worker. Here are the pages it found, broken links and response times." |
| 2:00 | **Test results**, open the failed test | "45 of 46 tests passed. This one found a real problem: when outside scripts are blocked, the shop's start page crashes. Here is the screenshot the browser took." |
| 2:45 | **Findings**, filter *High*, open SQL Injection | "ZAP suspected a SQL injection. I reproduced it myself; here is how to reproduce it, and my verdict is recorded with a note." |
| 3:45 | **Activity log** | "Every login, scan, decision and download is recorded: who did it and when." |
| 4:15 | Download the **PDF report** from Targets | "This is what a client would get. Confirmed, suspected and informational findings are in separate sections, and it shows my name, not my email." |
| 4:45 | GitHub **Actions** tab | "Every change runs about 600 tests and five code checkers automatically." |

## Likely interview questions

**Why not just use ZAP or Burp on its own?**
ZAP finds candidates. SentinelQA adds browser QA tests, groups hundreds of alerts into findings a
person can review, keeps a record of human verdicts, and produces client-ready reports.

**How do you avoid false positives in reports?**
Nothing a scanner says is marked confirmed. A person must reproduce it and write a note. Reports
keep confirmed, suspected and informational findings apart, and false positives are not counted.

**What stops someone from using SentinelQA to attack a site they do not own?**
A server-side allowlist of hosts, checked again before every request and redirect. Active attacks
need a separate lab allowlist, and ZAP sits on a network with no internet access.

**What is SSRF, and how did you prevent it?**
SSRF is tricking a server into calling internal addresses for you, such as the cloud metadata
service that holds secret keys. SentinelQA resolves every address, blocks private and special
ranges, rejects tricks like decimal or hex IP addresses, and checks again after each redirect.
There are tests for each bypass attempt.

**How do you know every endpoint is protected?**
A test lists every endpoint with the lowest role allowed to use it. If someone adds an endpoint
and forgets to list it, the test fails. It checks logged-out users, lower roles and missing CSRF tokens.

**A scanned website could contain malicious code. What happens to it?**
It is treated as untrusted data: shown as text in the dashboard and reports, never run. The PDF is
printed with JavaScript switched off and no network. If AI is switched on, the page content is
marked as data that must not be obeyed.

**What was the hardest part?**
Pick one you can talk about honestly. Good examples: turning 751 ZAP alerts into findings a person
can actually review; making the scope check hold up against redirects; making the browser tests
reliable enough to run in CI against a live Juice Shop.

**What would you add next?**
Logging in to target sites for authenticated scans, a "retest" button that proves a fix
worked, and notifications by email or Slack when a scheduled scan finds something new.
(Scheduled scans, scan comparison and two-factor login are already built.)

## Numbers worth remembering

| | |
|---|---|
| Backend tests | 554 |
| Dashboard tests | 83 |
| Functional Assurance run against Juice Shop | 46 (45 pass, 1 real problem found) |
| Security findings on Juice Shop | 33 (10 from SentinelQA's own checks, 23 grouped from 751 ZAP alerts) |
| Confirmed by hand | SQL injection in product search (high) |
| Code checkers in CI | ruff, mypy, bandit, pip-audit, npm audit, gitleaks |

## Before you share it

- Do not show your `.env` file or your passwords on screen.
- Crop or cover your email in screenshots.
- Only demo on Juice Shop or another site you have written permission to test.

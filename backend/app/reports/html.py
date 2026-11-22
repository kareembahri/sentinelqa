"""Turn a Report into one self-contained HTML page (also the source of the PDF).

Safety: every value is escaped with html.escape, so text from scanned websites
(which may contain <script> or other HTML) is shown as text, never run. The page
has no JavaScript, loads nothing from the internet, and carries a strict
Content-Security-Policy in case it is opened from disk.
"""

import json
from datetime import datetime
from html import escape
from typing import Any

from app.reports.model import Report, ReportFinding

COLORS = {"critical": "#9f1239", "high": "#dc2626", "medium": "#d97706", "low": "#0284c7", "info": "#64748b"}
STATUS_TITLES = {
    "confirmed": ("Confirmed findings", "Proven problems: reproduced on an independent second check, or verified by a person. Fix these first."),
    "suspected": ("Suspected findings", "Reported by a tool but not proven yet. A person should repeat the check and decide."),
    "informational": ("Informational notes", "Useful observations that are not vulnerabilities by themselves."),
    "false_positive": ("Checked and dismissed (false positives)", "A person checked these and decided they are not real problems. They are not counted above."),
}

CSS = """
*{box-sizing:border-box}body{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#0f172a;margin:0;background:#fff;font-size:13px;line-height:1.5}
main{max-width:900px;margin:0 auto;padding:32px 24px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;padding-bottom:6px;border-bottom:2px solid #0f172a}
h3{font-size:14px;margin:0}p{margin:6px 0}.muted{color:#64748b}.small{font-size:11px}
.cover{border-bottom:4px solid #10b981;padding-bottom:16px;margin-bottom:8px}.brand{font-weight:700;color:#059669;letter-spacing:.04em;text-transform:uppercase;font-size:11px}
table{width:100%;border-collapse:collapse;margin:8px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}th{background:#f8fafc;font-size:11px;text-transform:uppercase;letter-spacing:.03em;color:#475569}
.stats{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.stat{flex:1 1 140px;border:1px solid #e2e8f0;border-radius:6px;padding:10px}.stat b{display:block;font-size:20px}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:600;text-transform:capitalize}
.finding{border:1px solid #e2e8f0;border-left-width:5px;border-radius:6px;padding:12px;margin:10px 0;page-break-inside:avoid}
.finding dl{display:grid;grid-template-columns:150px 1fr;gap:4px 12px;margin:8px 0}.finding dt{color:#64748b;font-size:11px;text-transform:uppercase}.finding dd{margin:0;word-break:break-word}
pre{white-space:pre-wrap;word-break:break-all;background:#f1f5f9;border-radius:4px;padding:8px;font-size:11px;margin:4px 0;max-height:none}
code{font-family:ui-monospace,Consolas,monospace;font-size:11px;word-break:break-all}
.ai{border:1px solid #c4b5fd;background:#f5f3ff;border-radius:6px;padding:12px;margin:10px 0}.label{display:inline-block;background:#ede9fe;color:#5b21b6;border-radius:999px;padding:1px 8px;font-size:11px;font-weight:600}
.ok{color:#047857}.bad{color:#b91c1c}ul{margin:6px 0;padding-left:20px}
@media print{main{padding:0}h2{page-break-after:avoid}}
"""


def e(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _date(value: datetime | None) -> str:
    return value.strftime("%d %b %Y, %H:%M UTC") if value else "—"


def _evidence(evidence: dict[str, Any]) -> str:
    if not evidence:
        return "<p class='muted'>No evidence stored.</p>"
    rows = []
    for key, value in evidence.items():
        if value in (None, "", [], {}):
            continue
        text = value if isinstance(value, str) else json.dumps(value, indent=1, ensure_ascii=False, default=str)
        body = f"<pre>{e(text)}</pre>" if ("\n" in text or len(text) > 90) else f"<code>{e(text)}</code>"
        rows.append(f"<dt>{e(key.replace('_', ' '))}</dt><dd>{body}</dd>")
    return f"<dl>{''.join(rows)}</dl>"


def _finding(finding: ReportFinding, detailed: bool) -> str:
    color = COLORS[finding.severity]
    meta = [
        ("Where", f"<code>{e(finding.url)}</code>" + (f" · parameter <code>{e(finding.parameter)}</code>" if finding.parameter else "")),
        ("Found by", e(finding.found_by) + f" · tool confidence {e(finding.confidence)}"),
        ("Classification", " · ".join(e(x) for x in (finding.cwe, finding.owasp_category) if x) or "—"),
    ]
    if finding.verified_at:
        meta.append(("Verified", e(_date(finding.verified_at))))
    parts = [
        f"<div class='finding' style='border-left-color:{color}'>",
        f"<h3><span class='sev' style='background:{color}'>{e(finding.severity)}</span> {e(finding.title)}</h3>",
        "<dl>" + "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in meta) + "</dl>",
    ]
    if detailed:
        if finding.reproduction_steps:
            parts.append(f"<p><b>How to reproduce</b></p><pre>{e(finding.reproduction_steps)}</pre>")
        parts.append(f"<p><b>Evidence</b></p>{_evidence(finding.evidence)}")
        if finding.remediation:
            parts.append(f"<p><b>How to fix</b></p><p>{e(finding.remediation)}</p>")
        if finding.verification_guidance and finding.status == "suspected":
            parts.append(f"<p><b>How to verify</b></p><p>{e(finding.verification_guidance)}</p>")
    parts.append("</div>")
    return "".join(parts)


def _findings_section(report: Report) -> str:
    out = ["<h2>Vulnerability Assessment</h2>"]
    for status in ("confirmed", "suspected", "informational", "false_positive"):
        items: list[ReportFinding] = getattr(report.findings, status)
        title, intro = STATUS_TITLES[status]
        out.append(f"<h3 style='margin-top:18px'>{e(title)} ({len(items)})</h3><p class='muted'>{e(intro)}</p>")
        if not items:
            out.append("<p class='muted'>None.</p>")
        elif status in ("confirmed", "suspected"):
            out.extend(_finding(item, detailed=True) for item in items)
        else:
            rows = "".join(
                f"<tr><td><span class='sev' style='background:{COLORS[i.severity]}'>{e(i.severity)}</span></td>"
                f"<td>{e(i.title)}</td><td><code>{e(i.url)}</code></td></tr>"
                for i in items
            )
            out.append(f"<table><tr><th>Severity</th><th>Note</th><th>Where</th></tr>{rows}</table>")
    return "".join(out)


def _tests_section(report: Report) -> str:
    tests = report.tests
    if tests is None:
        return ""
    rate = "—" if tests.pass_rate is None else f"{round(tests.pass_rate * 100)}%"
    out = [
        "<h2>Functional Assurance</h2>",
        f"<p>{tests.total} automated browser tests: <span class='ok'>{tests.passed} passed</span>, "
        f"<span class='bad'>{tests.failed} failed</span>, {tests.error} errors, {tests.skipped} skipped. Pass rate: <b>{rate}</b>.</p>",
    ]
    problems = [t for t in tests.results if t.outcome in ("failed", "error")]
    if problems:
        out.append("<h3 style='margin-top:12px'>Failed tests</h3>")
        for test in problems:
            out.append(
                f"<div class='finding' style='border-left-color:#dc2626'><h3>{e(test.description)}</h3>"
                f"<p class='muted small'>{e(test.module)} · {e(test.kind)}</p>"
                f"<pre>{e(test.failure_message or 'No message recorded.')}</pre></div>"
            )
    rows = "".join(
        f"<tr><td>{e(t.description)}</td><td>{e(t.module)}</td><td class='{'ok' if t.outcome == 'passed' else 'bad' if t.outcome in ('failed', 'error') else 'muted'}'>{e(t.outcome)}</td></tr>"
        for t in tests.results
    )
    out.append(f"<h3 style='margin-top:12px'>All tests</h3><table><tr><th>Test</th><th>Area</th><th>Result</th></tr>{rows}</table>")
    return "".join(out)


def _crawl_section(report: Report) -> str:
    crawl = report.crawl
    if crawl is None:
        return ""
    avg = "—" if crawl.avg_response_ms is None else f"{crawl.avg_response_ms} ms"
    out = [
        "<h2>Surface Reconnaissance</h2>",
        f"<p>{crawl.pages} pages checked · {crawl.error_pages} error pages · average response {avg} · "
        f"{crawl.accessibility_issues} accessibility issues.</p>",
    ]
    if crawl.problem_links:
        rows = "".join(
            f"<tr><td><code>{e(link.target_url)}</code></td><td>{e(link.result)}{' (' + e(link.status_code) + ')' if link.status_code else ''}</td>"
            f"<td>{e(link.detail)}</td><td><code>{e(link.source_url)}</code></td></tr>"
            for link in crawl.problem_links
        )
        out.append(f"<table><tr><th>Link</th><th>Problem</th><th>Detail</th><th>Found on</th></tr>{rows}</table>")
    else:
        out.append("<p class='ok'>No broken or problem links were found.</p>")
    return "".join(out)


def render_html(report: Report) -> str:
    s = report.summary
    # Only show the boxes for what this report covers (no empty "Tests passed: —" on a security-only report).
    kinds = {scan.type for scan in report.scans}
    stats: list[tuple[str, object]] = []
    if "security" in kinds:
        stats += [
            ("Confirmed", s.findings_by_status["confirmed"]),
            ("Suspected", s.findings_by_status["suspected"]),
            ("Critical / high", s.findings_by_severity["critical"] + s.findings_by_severity["high"]),
        ]
    if "qa" in kinds:
        stats.append(("Tests passed", f"{s.tests_passed}/{s.tests_total}" if s.tests_total else "none ran"))
    if "crawl" in kinds:
        stats.append(("Pages crawled", s.pages_crawled))
    scans = "".join(
        f"<tr><td>{e(sc.type)}</td><td>{e(sc.status)}</td><td>{e(_date(sc.started_at))}</td><td>{e(_date(sc.finished_at))}</td>"
        f"<td><code>{e(', '.join(f'{k}={v}' for k, v in sc.settings.items()))}</code></td></tr>"
        for sc in report.scans
    )
    severity_rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[level]}'>{e(level)}</span></td><td>{count}</td></tr>"
        for level, count in s.findings_by_severity.items()
    )
    ai = "".join(
        f"<div class='ai'><span class='label'>{e(item.label)}</span> <span class='muted small'>{e(item.model)} · {e(_date(item.created_at))}</span>"
        f"<pre style='background:transparent;padding:0;font-family:inherit;font-size:13px'>{e(item.content)}</pre></div>"
        for item in report.ai_summaries
    )
    body = [
        "<main>",
        "<div class='cover'><div class='brand'>SentinelQA</div>",
        f"<h1>{e(report.title)}</h1>",
        f"<p class='muted'>Target: <code>{e(report.target.base_url)}</code>{' · lab target' if report.target.is_lab else ''}<br>"
        f"Generated {e(_date(report.generated_at))} by {e(report.generated_by)} · {e(report.tool)}</p></div>",
        "<h2>Summary</h2>",
        "<div class='stats'>" + "".join(f"<div class='stat'><span class='muted small'>{e(k)}</span><b>{e(v)}</b></div>" for k, v in stats) + "</div>",
        "<ul>" + "".join(f"<li>{e(line)}</li>" for line in s.highlights) + "</ul>",
        (
            f"<table style='max-width:320px'><tr><th>Severity</th><th>Findings</th></tr>{severity_rows}</table>"
            "<p class='muted small'>Counts exclude false positives.</p>"
            if "security" in kinds
            else ""
        ),
        ("<h2>AI summary</h2>" + ai) if ai else "",
        "<h2>Scope</h2>",
        f"<table><tr><th>Scan</th><th>Status</th><th>Started</th><th>Finished</th><th>Settings</th></tr>{scans}</table>",
        _findings_section(report) if "security" in kinds else "",
        _tests_section(report),
        _crawl_section(report),
        "<h2>Limitations</h2><ul>" + "".join(f"<li>{e(item)}</li>" for item in report.limitations) + "</ul>",
        "</main>",
    ]
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{e(report.title)}</title><style>{CSS}</style></head><body>{''.join(body)}</body></html>"
    )

"""Turn OWASP ZAP alerts into SentinelQA findings.

Rules:
- ZAP alerts are never stored as "confirmed". A scanner reporting a
  suspicious response is not proof; a person confirms or rejects it later
  (PATCH /api/findings/{id}), and that verdict is audited.
- Informational alerts become "informational"; everything else "suspected".
- Alerts ZAP itself marked as "False Positive" are dropped.
- Payload alerts: one finding per URL/parameter. Header-type alerts: one
  finding per rule, listing the affected URLs.
- Evidence includes the HTTP request and a response excerpt from ZAP's history,
  so a reviewer can see exactly what was sent and what came back.
"""

from collections.abc import Callable
from typing import Any

from worker.security.checks import FindingDraft

RISK = {"3": "high", "2": "medium", "1": "low", "0": "info", "high": "high", "medium": "medium", "low": "low", "informational": "info"}
CONFIDENCE = {"high": "high", "medium": "medium", "low": "low", "confirmed": "high", "user confirmed": "high"}

OWASP_2021 = {
    "A01": "A01:2021-Broken Access Control",
    "A02": "A02:2021-Cryptographic Failures",
    "A03": "A03:2021-Injection",
    "A04": "A04:2021-Insecure Design",
    "A05": "A05:2021-Security Misconfiguration",
    "A06": "A06:2021-Vulnerable and Outdated Components",
    "A07": "A07:2021-Identification and Authentication Failures",
    "A08": "A08:2021-Software and Data Integrity Failures",
    "A09": "A09:2021-Security Logging and Monitoring Failures",
    "A10": "A10:2021-Server-Side Request Forgery",
}

MAX_FINDINGS = 300
REQUEST_CHARS = 2000
RESPONSE_CHARS = 1500

MessageFetcher = Callable[[str], dict[str, Any] | None]


def owasp_category(tags: Any) -> str | None:
    """ZAP tags look like {"OWASP_2021_A03": "https://owasp.org/..."}."""
    if not isinstance(tags, dict):
        return None
    for key in sorted(tags):
        if key.startswith("OWASP_2021_"):
            code = key.removeprefix("OWASP_2021_")[:3]
            if code in OWASP_2021:
                return OWASP_2021[code]
    return None


def _cwe(value: Any) -> str | None:
    try:
        number = int(str(value))
    except ValueError:
        return None
    return f"CWE-{number}" if number > 0 else None


def _response_excerpt(message: dict[str, Any], evidence: str) -> str:
    header = str(message.get("responseHeader", ""))
    body = str(message.get("responseBody", ""))
    if evidence and evidence in body:
        position = body.index(evidence)
        start = max(0, position - 300)
        snippet = ("..." if start else "") + body[start : position + len(evidence) + 300]
    else:
        snippet = body[:600]
    return (header + "\n" + snippet)[:RESPONSE_CHARS]


def _risk_code(alert: dict[str, Any]) -> int:
    value = str(alert.get("riskcode", "0"))
    return int(value) if value.isdigit() else 0


def normalize_alerts(alerts: list[dict[str, Any]], fetch_message: MessageFetcher | None = None) -> list[tuple[FindingDraft, str]]:
    """Return (finding, status) pairs, most important first.

    Alerts with an attack payload (SQL injection, XSS, ...) stay one finding per
    URL/parameter, because each one must be verified on its own. Alerts without
    a payload (a missing header seen on 200 pages) are the same problem
    everywhere, so they become one finding listing the affected URLs.
    """
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for alert in sorted(alerts, key=lambda a: -_risk_code(a)):
        if str(alert.get("confidence", "")).strip().lower() in ("false positive", "0"):
            continue
        plugin = str(alert.get("pluginId", "")) or str(alert.get("alert", ""))
        param = str(alert.get("param", ""))
        method = str(alert.get("method", "GET")) or "GET"
        if alert.get("attack"):
            key: tuple[str, ...] = ("attack", plugin, str(alert.get("url", "")), param, method)
        else:
            key = ("passive", plugin, param)
        groups.setdefault(key, []).append(alert)

    results: list[tuple[FindingDraft, str]] = []
    for members in groups.values():
        if len(results) >= MAX_FINDINGS:
            break
        results.append(_to_finding(members, fetch_message))
    return results


def _to_finding(members: list[dict[str, Any]], fetch_message: MessageFetcher | None) -> tuple[FindingDraft, str]:
    alert = members[0]
    confidence_raw = str(alert.get("confidence", "")).strip().lower()
    risk_raw = str(alert.get("riskcode", "")).strip().lower()
    severity = RISK.get(risk_raw) or RISK.get(str(alert.get("risk", "")).strip().lower(), "info")

    name = str(alert.get("alert") or alert.get("name") or "ZAP alert")[:300]
    plugin = str(alert.get("pluginId", ""))
    url = str(alert.get("url", ""))
    param = str(alert.get("param", "")) or None
    method = str(alert.get("method", "GET")) or "GET"
    attack = str(alert.get("attack", ""))
    evidence_text = str(alert.get("evidence", ""))

    evidence: dict[str, Any] = {
        "zap_rule": name,
        "plugin_id": plugin,
        "method": method,
        "url": url,
        "parameter": param,
        "attack": attack or None,
        "evidence": evidence_text[:500] or None,
        "other_info": str(alert.get("other", alert.get("otherinfo", "")))[:1000] or None,
    }
    if len(members) > 1:
        urls = sorted({str(member.get("url", "")) for member in members})
        evidence["affected_urls"] = urls[:25]
        evidence["affected_url_count"] = len(urls)

    message_id = str(alert.get("messageId", ""))
    if fetch_message is not None and message_id and severity != "info":
        message = fetch_message(message_id)
        if message:
            request = str(message.get("requestHeader", "")) + str(message.get("requestBody", ""))
            evidence["request"] = request[:REQUEST_CHARS]
            evidence["response_excerpt"] = _response_excerpt(message, evidence_text)

    steps = [f"1. Send {method} {url}"]
    if param and attack:
        steps[0] += f" with the parameter '{param}' set to: {attack}"
    if evidence_text:
        steps.append(f"2. Look in the response for: {evidence_text[:200]}")
    steps.append(f"{len(steps) + 1}. Compare with a normal request: the difference is what ZAP flagged (rule {plugin}).")

    reference = str(alert.get("reference", "")).split("\n")[0].strip()
    guidance = (
        "Reported automatically by OWASP ZAP and not yet proven. Repeat the request above (for example in "
        "ZAP, Burp or curl), check whether the behaviour really allows an attack, then mark the finding "
        "'confirmed' or 'false_positive'."
    )
    if reference:
        guidance += f" Reference: {reference}"

    draft = FindingDraft(
        check_id=f"zap_{plugin or 'alert'}",
        title=name,
        category="dast",
        severity=severity,
        confidence=CONFIDENCE.get(confidence_raw, "medium"),
        url=url,
        parameter=param,
        evidence=evidence,
        reproduction_steps="\n".join(steps),
        remediation=str(alert.get("solution", "")).strip() or "See the ZAP rule documentation.",
        verification_guidance=guidance,
        cwe=_cwe(alert.get("cweid")),
        owasp_category=owasp_category(alert.get("tags")),
    )
    return draft, ("informational" if severity == "info" else "suspected")

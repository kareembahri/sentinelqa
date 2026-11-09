"""Unit tests for the ZAP orchestration and alert mapping (fake ZAP, no network)."""

import re

import pytest

from tests.fake_zap import SQLI_ALERT, FakeZap, header_alert
from worker.scanner.scope import Scope
from worker.security.active import ActiveScanPlan, ZapUnavailable, run_active_scan, scope_regex
from worker.security.zap_alerts import MAX_FINDINGS, normalize_alerts, owasp_category

BASE = "http://juice-shop:3000"
SCOPE = Scope.from_base_url(f"{BASE}/")


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def run(zap: FakeZap, plan: ActiveScanPlan | None = None, **kwargs):  # type: ignore[no-untyped-def]
    clock = Clock()
    return run_active_scan(
        zap, SCOPE, plan or ActiveScanPlan(start_url=f"{BASE}/"), sleep=clock.sleep, clock=clock, **kwargs
    )


def test_full_run_order_and_safety_settings() -> None:
    zap = FakeZap()
    progress: list[int] = []
    outcome = run(zap, on_progress=progress.append)
    names = [call[0] for call in zap.calls]
    # protect mode and the scope context are set before anything touches the target
    assert names[:5] == ["version", "new_session", "protect", "context", "access"]
    assert names.index("spider") < names.index("ascan")
    assert outcome.alerts == [SQLI_ALERT]
    assert not outcome.stopped
    assert progress == sorted(progress) and progress[-1] == 95
    assert "OWASP ZAP 2.16.1" in outcome.notes


def test_scope_regex_only_matches_the_target() -> None:
    pattern = re.compile(scope_regex(Scope.from_base_url(f"{BASE}/shop/")))
    assert pattern.match(f"{BASE}/shop/rest/x?q=1")
    assert pattern.match(f"{BASE}/shop")
    assert not pattern.match(f"{BASE}/admin")
    assert not pattern.match("http://juice-shop:30000/shop/")
    assert not pattern.match("http://evil.example/?u=http://juice-shop:3000/shop/")


def test_waits_for_zap_to_start() -> None:
    zap = FakeZap(unavailable_for=3)
    outcome = run(zap)
    assert [c for c in zap.calls if c[0] == "version"] == [("version",)] * 4
    assert outcome.alerts


def test_gives_up_if_zap_never_starts() -> None:
    with pytest.raises(ZapUnavailable):
        run(FakeZap(unavailable_for=10_000))


def test_seed_urls_out_of_scope_are_not_sent() -> None:
    zap = FakeZap()
    run(zap, ActiveScanPlan(start_url=f"{BASE}/", seed_urls=(f"{BASE}/ftp", "http://evil.example/")))
    assert [c[1] for c in zap.calls if c[0] == "access"] == [f"{BASE}/", f"{BASE}/ftp"]


def test_cancel_stops_the_active_scan() -> None:
    zap = FakeZap(scan_steps=100)
    polls = {"n": 0}

    def should_stop() -> bool:
        polls["n"] += 1
        return polls["n"] > 4

    outcome = run(zap, should_stop=should_stop)
    assert outcome.stopped
    assert ("stop_ascan",) in zap.calls
    assert outcome.alerts == []


def test_time_limit_stops_a_stage() -> None:
    zap = FakeZap(scan_steps=10_000)
    outcome = run(zap, ActiveScanPlan(start_url=f"{BASE}/", active_minutes=1))
    assert ("stop_ascan",) in zap.calls
    assert not outcome.stopped  # a time limit is a normal end; alerts found so far are kept
    assert any("1-minute limit" in note for note in outcome.notes)


def test_ajax_spider_only_when_asked() -> None:
    zap = FakeZap()
    run(zap)
    assert not any(c[0] == "ajax" for c in zap.calls)
    run(zap := FakeZap(), ActiveScanPlan(start_url=f"{BASE}/", ajax_spider=True, ajax_minutes=2))
    assert ("ajax", f"{BASE}/", 2) in zap.calls


def test_alerts_outside_scope_are_dropped() -> None:
    outside = {**SQLI_ALERT, "url": "http://other-host/x"}
    outcome = run(FakeZap(alerts=[SQLI_ALERT, outside]))
    assert outcome.alerts == [SQLI_ALERT]


# ------------------------------------------------------------- alert mapping


def test_injection_alert_becomes_a_suspected_finding_with_evidence() -> None:
    zap = FakeZap()
    [(finding, status)] = normalize_alerts([SQLI_ALERT], zap.message)
    assert status == "suspected"  # never auto-confirmed
    assert finding.severity == "high"
    assert finding.confidence == "medium"
    assert finding.cwe == "CWE-89"
    assert finding.owasp_category == "A03:2021-Injection"
    assert finding.parameter == "q"
    assert finding.evidence["attack"] == "'"
    assert finding.evidence["request"].startswith("GET http://juice-shop:3000/rest/products/search")
    assert "SQLITE_ERROR" in finding.evidence["response_excerpt"]
    assert "parameter 'q'" in finding.reproduction_steps
    assert finding.remediation == "Use parameterised queries."
    assert "https://owasp.org/www-community/attacks/SQL_Injection" in finding.verification_guidance
    assert "example/other" not in finding.verification_guidance


def test_header_alerts_on_many_pages_become_one_finding() -> None:
    alerts = [header_alert(f"{BASE}/page{i}") for i in range(40)]
    [(finding, status)] = normalize_alerts(alerts)
    assert status == "suspected"
    assert finding.evidence["affected_url_count"] == 40
    assert len(finding.evidence["affected_urls"]) == 25


def test_payload_alerts_stay_separate_per_url_and_parameter() -> None:
    other_param = {**SQLI_ALERT, "param": "id"}
    duplicate = dict(SQLI_ALERT)
    results = normalize_alerts([SQLI_ALERT, duplicate, other_param])
    assert [finding.parameter for finding, _ in results] == ["q", "id"]


def test_informational_and_false_positive_alerts() -> None:
    info = {**header_alert(f"{BASE}/"), "pluginId": "10027", "riskcode": "0", "alert": "Suspicious Comments"}
    false_positive = {**SQLI_ALERT, "confidence": "False Positive"}
    results = normalize_alerts([info, false_positive])
    assert [(f.title, s) for f, s in results] == [("Suspicious Comments", "informational")]


def test_most_severe_first_and_capped() -> None:
    low = {**header_alert(f"{BASE}/"), "pluginId": "1", "riskcode": "1"}
    results = normalize_alerts([low, SQLI_ALERT])
    assert [f.severity for f, _ in results] == ["high", "low"]
    many = [{**SQLI_ALERT, "url": f"{BASE}/x{i}"} for i in range(MAX_FINDINGS + 50)]
    assert len(normalize_alerts(many)) == MAX_FINDINGS


@pytest.mark.parametrize(
    ("tags", "expected"),
    [({"OWASP_2021_A01": "x", "OWASP_2017_A05": "y"}, "A01:2021-Broken Access Control"), ({}, None), (None, None)],
)
def test_owasp_mapping(tags: object, expected: str | None) -> None:
    assert owasp_category(tags) == expected


def test_bad_cwe_values_are_ignored() -> None:
    [(finding, _)] = normalize_alerts([{**SQLI_ALERT, "cweid": "-1"}])
    assert finding.cwe is None

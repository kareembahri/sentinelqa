"""A security grade for each website, A (best) to F, worked out from its open findings.

It starts at 100 points and loses points for every open problem in the latest completed
security scan. Serious problems cost much more than small ones; a problem that is only
suspected costs half, because it has not been proven yet. Informational notes and
false positives cost nothing.

    A 90-100   B 80-89   C 70-79   D 60-69   F below 60

The grade is a summary to make results easy to understand at a glance, not a guarantee:
automated scans cannot prove that a website is secure.
"""

from dataclasses import dataclass

from app.models import FindingStatus, Severity

POINTS = {Severity.CRITICAL: 40, Severity.HIGH: 20, Severity.MEDIUM: 6, Severity.LOW: 2, Severity.INFO: 0}
SUSPECTED_SHARE = 0.5
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))


@dataclass(frozen=True)
class Grade:
    score: int
    letter: str


def grade_for(findings: list[tuple[Severity, FindingStatus]]) -> Grade:
    lost = 0.0
    for severity, status in findings:
        if status == FindingStatus.CONFIRMED:
            lost += POINTS[severity]
        elif status == FindingStatus.SUSPECTED:
            lost += POINTS[severity] * SUSPECTED_SHARE
    score = max(0, round(100 - lost))
    letter = next((letter for minimum, letter in GRADES if score >= minimum), "F")
    return Grade(score=score, letter=letter)

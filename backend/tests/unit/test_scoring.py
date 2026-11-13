"""Unit tests for the A-F security grade."""

import pytest

from app.models import FindingStatus, Severity
from app.scoring import grade_for

CONF, SUSP = FindingStatus.CONFIRMED, FindingStatus.SUSPECTED


def test_no_open_problems_is_a_perfect_a() -> None:
    assert grade_for([]) == grade_for([(Severity.INFO, FindingStatus.INFORMATIONAL), (Severity.HIGH, FindingStatus.FALSE_POSITIVE)])
    assert grade_for([]).score == 100 and grade_for([]).letter == "A"


def test_suspected_problems_cost_half() -> None:
    assert grade_for([(Severity.HIGH, CONF)]).score == 80
    assert grade_for([(Severity.HIGH, SUSP)]).score == 90


@pytest.mark.parametrize(
    ("findings", "letter"),
    [
        ([(Severity.LOW, CONF)] * 5, "A"),  # 90
        ([(Severity.MEDIUM, CONF)] * 2, "B"),  # 88
        ([(Severity.HIGH, CONF), (Severity.LOW, CONF)], "C"),  # 78
        ([(Severity.HIGH, CONF), (Severity.MEDIUM, CONF), (Severity.MEDIUM, CONF)], "D"),  # 68
        ([(Severity.CRITICAL, CONF), (Severity.CRITICAL, SUSP)], "F"),  # 40
    ],
)
def test_letters(findings: list[tuple[Severity, FindingStatus]], letter: str) -> None:
    assert grade_for(findings).letter == letter


def test_score_never_goes_below_zero() -> None:
    assert grade_for([(Severity.CRITICAL, CONF)] * 10).score == 0

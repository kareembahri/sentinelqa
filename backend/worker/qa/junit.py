"""Read pytest's JUnit XML report into plain Python objects.

JUnit XML is the standard test-report format understood by CI systems
(GitHub Actions, Jenkins, GitLab), so the QA suites can also run on their own
and still produce reports other tools can read.
"""

import json
import re

# The XML file is written by our own pytest run inside the worker, not by the target website,
# and Python 3.12 with expat 2.6 refuses entity-expansion attacks. defusedxml is not needed here.
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SAFE_ARTIFACT_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,200}\.png$")
SAFE_VIDEO_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,200}\.webm$")
VALID_KINDS = frozenset({"positive", "negative", "boundary", "edge"})
MAX_MESSAGE_CHARS = 5000
MAX_DIAGNOSTICS_CHARS = 20000


@dataclass
class ParsedCase:
    key: str  # e.g. "juice_shop.test_login.test_wrong_password_is_rejected"
    module: str  # e.g. "login"
    kind: str
    description: str
    outcome: str  # passed | failed | skipped | error
    duration_ms: int
    failure_message: str | None = None
    screenshot: str | None = None  # file name inside the scan's artifacts folder
    video: str | None = None  # .webm recording of a failed test, same folder
    diagnostics: dict[str, Any] = field(default_factory=dict)


class JUnitError(ValueError):
    """The report file is missing or unreadable."""


def _properties(testcase: ET.Element) -> dict[str, str]:
    return {
        prop.get("name", ""): prop.get("value", "")
        for prop in testcase.iterfind("./properties/property")
    }


def parse_junit(path: Path) -> list[ParsedCase]:
    try:
        # Trusted file written by our own pytest run (see the comment at the imports).
        root = ET.parse(path).getroot()  # nosec B314  # noqa: S314
    except (OSError, ET.ParseError) as exc:
        raise JUnitError(f"Could not read the test report: {exc.__class__.__name__}") from exc

    cases: list[ParsedCase] = []
    for testcase in root.iter("testcase"):
        classname = testcase.get("classname", "")
        name = testcase.get("name", "")
        props = _properties(testcase)

        failure = testcase.find("failure")
        error = testcase.find("error")
        skipped = testcase.find("skipped")
        if failure is not None:
            outcome, problem = "failed", failure
        elif error is not None:
            outcome, problem = "error", error
        elif skipped is not None:
            outcome, problem = "skipped", skipped
        else:
            outcome, problem = "passed", None

        message = None
        if problem is not None:
            message = (problem.get("message") or problem.text or "").strip()[:MAX_MESSAGE_CHARS] or None

        screenshot = props.get("screenshot")
        if screenshot and not SAFE_ARTIFACT_NAME.match(screenshot):
            screenshot = None  # never trust a path coming out of a test run

        video = props.get("video")
        if video and not SAFE_VIDEO_NAME.match(video):
            video = None

        diagnostics: dict[str, Any] = {}
        raw = props.get("diagnostics", "")
        if raw and len(raw) <= MAX_DIAGNOSTICS_CHARS:
            try:
                loaded = json.loads(raw)
                diagnostics = loaded if isinstance(loaded, dict) else {}
            except json.JSONDecodeError:
                diagnostics = {}

        kind = props.get("kind", "positive")
        try:
            seconds = float(testcase.get("time", "0") or 0)
        except ValueError:
            seconds = 0.0
        module_file = classname.split(".")[-1] if classname else "unknown"

        cases.append(
            ParsedCase(
                key=f"{classname}.{name}"[:200] if classname else name[:200],
                module=module_file.removeprefix("test_")[:50],
                kind=kind if kind in VALID_KINDS else "positive",
                description=(props.get("description") or name)[:1000],
                outcome=outcome,
                duration_ms=int(seconds * 1000),
                failure_message=message,
                screenshot=screenshot,
                video=video,
                diagnostics=diagnostics,
            )
        )
    return cases

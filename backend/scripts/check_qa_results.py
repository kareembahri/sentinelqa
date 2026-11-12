"""Check the QA suites' JUnit report in CI.

Juice Shop has one real, known problem that a test reports on purpose: its start
page throws JavaScript errors when third-party scripts are blocked. That failure is
expected. Anything else failing, or too few tests running, fails the CI job.

Usage: python scripts/check_qa_results.py qa-artifacts/junit.xml
"""

import sys
import xml.etree.ElementTree as ET  # nosec B405 - our own report from the CI run
from pathlib import Path

EXPECTED_FAILURES = {"test_no_uncaught_javascript_errors_on_start_page"}
MINIMUM_TESTS = 40


def main(path: str) -> int:
    report = Path(path)
    if not report.exists():
        print(f"No JUnit report at {report}: the suites did not run.")
        return 1
    cases = ET.parse(report).getroot().iter("testcase")  # nosec B314  # noqa: S314
    total, failed = 0, []
    for case in cases:
        total += 1
        if case.find("failure") is not None or case.find("error") is not None:
            failed.append(case.get("name", "?"))
    unexpected = sorted(set(failed) - EXPECTED_FAILURES)
    print(f"{total} tests ran; failed: {sorted(failed) or 'none'}")
    if total < MINIMUM_TESTS:
        print(f"Expected at least {MINIMUM_TESTS} tests.")
        return 1
    if unexpected:
        print(f"Unexpected failures: {unexpected}")
        return 1
    print("OK: only the known Juice Shop finding failed (or nothing failed).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "qa-artifacts/junit.xml"))

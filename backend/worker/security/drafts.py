"""The shape of a finding before it is stored, shared by every SentinelQA check."""

import re
import shlex
from dataclasses import dataclass
from typing import Any

A01 = "A01:2021-Broken Access Control"
A02 = "A02:2021-Cryptographic Failures"
A05 = "A05:2021-Security Misconfiguration"
A06 = "A06:2021-Vulnerable and Outdated Components"
A07 = "A07:2021-Identification and Authentication Failures"
A08 = "A08:2021-Software and Data Integrity Failures"

# Cookie names that usually hold a login session.
SESSION_COOKIE_HINTS = re.compile(r"sess|token|auth|sid|jwt|login", re.IGNORECASE)


@dataclass
class FindingDraft:
    check_id: str
    title: str
    category: str
    severity: str  # critical | high | medium | low | info
    confidence: str  # high | medium | low
    url: str
    evidence: dict[str, Any]
    reproduction_steps: str
    remediation: str
    verification_guidance: str
    cwe: str | None
    owasp_category: str | None
    parameter: str | None = None

    @property
    def key(self) -> tuple[str, str, str | None]:
        return (self.check_id, self.url, self.parameter)


def _curl(url: str, extra: str = "") -> str:
    # The URL comes from the scanned site, so it is shell-quoted: a page linking to
    # "/x'; rm -rf ~" must not turn into a dangerous command when someone copies this line.
    return f"curl -s -D - -o /dev/null {extra}{shlex.quote(url)}".replace("  ", " ")




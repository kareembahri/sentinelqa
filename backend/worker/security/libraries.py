"""Find JavaScript libraries with known vulnerabilities, by version.

Versions are read from script addresses (".../jquery/2.2.4/jquery.min.js") and
from the license banner at the top of the file. The list of vulnerable versions
lives in vulnerable_libraries.json so it can be updated without code changes.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).with_name("vulnerable_libraries.json")
BANNER_BYTES = 6000  # banners sit at the top of the file


@dataclass(frozen=True)
class LibraryMatch:
    library: str  # display name
    library_id: str
    version: str
    found_in: str  # "address" or "file contents"
    severity: str
    cves: tuple[str, ...]
    summary: str
    fixed: str | None


@dataclass(frozen=True)
class _Library:
    name: str
    library_id: str
    url_patterns: tuple[re.Pattern[str], ...]
    banner_patterns: tuple[re.Pattern[str], ...]
    ranges: tuple[dict[str, Any], ...]


def version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in version.split("."):
        digits = re.match(r"\d+", piece)
        parts.append(int(digits.group()) if digits else 0)
    return tuple(parts)


@lru_cache(maxsize=1)
def _libraries() -> tuple[_Library, ...]:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return tuple(
        _Library(
            name=item["name"],
            library_id=item["id"],
            url_patterns=tuple(re.compile(p, re.IGNORECASE) for p in item["url_patterns"]),
            banner_patterns=tuple(re.compile(p, re.DOTALL) for p in item["banner_patterns"]),
            ranges=tuple(item["ranges"]),
        )
        for item in data["libraries"]
    )


def _vulnerable(library: _Library, version: str, found_in: str) -> LibraryMatch | None:
    current = version_tuple(version)
    hits = [
        r for r in library.ranges
        if version_tuple(r["introduced"]) <= current and (r["fixed"] is None or current < version_tuple(r["fixed"]))
    ]
    if not hits:
        return None
    order = ("critical", "high", "medium", "low", "info")
    fixes = [r["fixed"] for r in hits]
    return LibraryMatch(
        library=library.name,
        library_id=library.library_id,
        version=version,
        found_in=found_in,
        severity=min((r["severity"] for r in hits), key=order.index),
        cves=tuple(dict.fromkeys(cve for r in hits for cve in r["cves"])),
        summary=" ".join(dict.fromkeys(r["summary"] for r in hits)),
        fixed=None if None in fixes else max(fixes, key=version_tuple),
    )


def from_url(url: str) -> list[LibraryMatch]:
    found: list[LibraryMatch] = []
    for library in _libraries():
        for pattern in library.url_patterns:
            match = pattern.search(url)
            if match:
                hit = _vulnerable(library, match.group(1), "address")
                if hit:
                    found.append(hit)
                break
    return found


def from_source(text: str) -> list[LibraryMatch]:
    head = text[:BANNER_BYTES]
    found: list[LibraryMatch] = []
    for library in _libraries():
        for pattern in library.banner_patterns:
            match = pattern.search(head)
            if match:
                hit = _vulnerable(library, match.group(1), "file contents")
                if hit:
                    found.append(hit)
                break
    return found

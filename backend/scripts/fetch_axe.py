"""Download axe-core (the accessibility engine) into the worker image at build time.

The file comes from the official npm registry and is checked against the sha512
"integrity" value npm publishes for that exact version, so a corrupted or swapped
download is refused. Run by the Dockerfile; never at scan time.
"""

import base64
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "4.10.2"
PACKAGE = f"https://registry.npmjs.org/axe-core/{VERSION}"
DESTINATION = Path("/opt/axe/axe.min.js")


def fetch(url: str) -> bytes:
    if not url.startswith("https://registry.npmjs.org/"):
        raise ValueError("Only the npm registry is allowed")
    with urllib.request.urlopen(url, timeout=60) as response:  # nosec B310  # noqa: S310 - fixed https URL checked above
        return response.read()


def main() -> int:
    meta = json.loads(fetch(PACKAGE))
    tarball_url = meta["dist"]["tarball"]
    algorithm, _, expected = meta["dist"]["integrity"].partition("-")
    if algorithm != "sha512":
        print(f"Unexpected integrity algorithm {algorithm}", file=sys.stderr)
        return 1
    tarball = fetch(tarball_url)
    actual = base64.b64encode(hashlib.sha512(tarball).digest()).decode()
    if actual != expected:
        print("axe-core download does not match the registry's integrity value; refusing it", file=sys.stderr)
        return 1
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        member = archive.getmember("package/axe.min.js")
        extracted = archive.extractfile(member)
        if extracted is None:
            return 1
        DESTINATION.parent.mkdir(parents=True, exist_ok=True)
        DESTINATION.write_bytes(extracted.read())
    print(f"axe-core {VERSION} installed at {DESTINATION} (sha512 verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

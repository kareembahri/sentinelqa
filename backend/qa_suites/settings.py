"""Settings for the QA suites, read from environment variables set by the SentinelQA worker."""

import os
from pathlib import Path
from urllib.parse import urlsplit

TARGET_URL = os.environ.get("SQA_TARGET_URL", "").strip()
_parts = urlsplit(TARGET_URL)
TARGET_ORIGIN = f"{_parts.scheme}://{_parts.netloc}"
BASE_URL = TARGET_URL.rstrip("/")
ARTIFACTS_DIR = Path(os.environ.get("SQA_ARTIFACTS_DIR", "qa-artifacts"))
TIMEOUT_MS = int(os.environ.get("SQA_TIMEOUT_MS", "15000"))


def same_origin(url: str) -> bool:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" == TARGET_ORIGIN

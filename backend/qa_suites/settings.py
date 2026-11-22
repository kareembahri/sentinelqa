"""Settings for the QA suites, read from environment variables set by the SentinelQA worker."""

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

TARGET_URL = os.environ.get("SQA_TARGET_URL", "").strip()
_parts = urlsplit(TARGET_URL)
TARGET_ORIGIN = f"{_parts.scheme}://{_parts.netloc}"
BASE_URL = TARGET_URL.rstrip("/")
ARTIFACTS_DIR = Path(os.environ.get("SQA_ARTIFACTS_DIR", "qa-artifacts"))
TIMEOUT_MS = int(os.environ.get("SQA_TIMEOUT_MS", "15000"))
# axe-core, the industry-standard accessibility engine, is downloaded into the worker image at build time.
AXE_PATH = Path(os.environ.get("SQA_AXE_PATH", "/opt/axe/axe.min.js"))
# Warn and fail limits for performance, contrast and how many pages each check visits.
THRESHOLDS = json.loads((Path(__file__).with_name("thresholds.json")).read_text(encoding="utf-8"))

# Every generic test runs at these three screen sizes.
SCREENS: dict[str, dict[str, object]] = {
    "phone": {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True, "device_scale_factor": 2},
    "tablet": {"viewport": {"width": 820, "height": 1180}, "is_mobile": True, "has_touch": True, "device_scale_factor": 2},
    "desktop": {"viewport": {"width": 1440, "height": 900}},
}
SCREEN_LABELS = {"phone": "phone 390x844", "tablet": "tablet 820x1180", "desktop": "desktop 1440x900"}


def same_origin(url: str) -> bool:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" == TARGET_ORIGIN

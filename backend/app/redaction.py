"""Remove values that could be secrets (cookies, tokens, passwords) from stored evidence.

Used before evidence leaves SentinelQA: in AI prompts (Phase 7) and in reports (Phase 8),
which are often shared with other people. Names are kept, so readers still see what
kind of value was there.
"""

import re
from typing import Any

_HEADER_SECRETS = re.compile(
    r"(?im)^(\s*(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-zap-api-key|x-csrf-token)\s*:\s*).+$"
)
_KEY_VALUE_SECRETS = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|access_token|refresh_token|api[_-]?key|session[_-]?id|sessionid|jwt|auth)"
    r"\b\"?\s*[:=]\s*\"?)[^\"\s,&;}]+"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")


def redact(text: str) -> str:
    """Remove values that could be secrets. Keeps the names, so readers still see what kind of value it was."""
    text = _HEADER_SECRETS.sub(r"\1[removed]", text)
    text = _KEY_VALUE_SECRETS.sub(r"\1[removed]", text)
    return _JWT.sub("[removed token]", text)


_SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|cookie|authorization|jwt|session[_-]?id)")


_COOKIE_VALUE = re.compile(r"^(\s*[^=;\s]+=)[^;]*")


def _secret_value(name: str, item: Any) -> Any:
    """A value stored under a secret-sounding name.

    Cookies keep their name and flags (useful evidence: "HttpOnly missing") but lose
    their value. Anything else (keys, passwords, tokens) is removed completely.
    """
    if isinstance(item, list):
        return [_secret_value(name, entry) for entry in item]
    if isinstance(item, dict):
        return redact_all(item)
    if isinstance(item, str) and "cookie" in name.lower():
        return _COOKIE_VALUE.sub(r"\1[removed]", item) if "=" in item else item  # a bare cookie name is kept
    if isinstance(item, str | int | float) and not isinstance(item, bool):
        return "[removed]"
    return item


def redact_all(value: Any) -> Any:
    """redact() applied to every string inside lists and dicts (before turning them into JSON).

    A value stored under a secret-sounding name (for example "zap_api_key") is removed
    entirely, even if the value itself does not look like a secret.
    """
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {
            key: _secret_value(key, item) if isinstance(key, str) and _SECRET_NAME.search(key) else redact_all(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_all(item) for item in value]
    return value

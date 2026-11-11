"""Secrets are removed from evidence before it leaves SentinelQA (AI prompts, reports)."""

from app.redaction import redact_all


def test_values_under_secret_names_are_removed() -> None:
    cleaned = redact_all({"zap_api_key": "abc", "password": "hunter2", "api-key": 12345, "active": True})
    assert cleaned == {"zap_api_key": "[removed]", "password": "[removed]", "api-key": "[removed]", "active": True}


def test_cookies_keep_their_name_and_flags_but_lose_the_value() -> None:
    cleaned = redact_all({
        "set_cookie": "session_id=abc123; Path=/; HttpOnly",
        "cookie": "language",  # a bare cookie name is useful evidence, not a secret
        "cookies": ["token=t1; Secure", "lang=en"],
    })
    assert cleaned["set_cookie"] == "session_id=[removed]; Path=/; HttpOnly"
    assert cleaned["cookie"] == "language"
    assert cleaned["cookies"] == ["token=[removed]; Secure", "lang=[removed]"]


def test_nested_text_is_redacted_and_normal_values_are_kept() -> None:
    cleaned = redact_all({"request": "GET / HTTP/1.1\nAuthorization: Bearer xyz\nAccept: */*", "missing": "HttpOnly", "has_token": True})
    assert "xyz" not in cleaned["request"]
    assert "Accept: */*" in cleaned["request"]
    assert cleaned["missing"] == "HttpOnly"
    assert cleaned["has_token"] is True

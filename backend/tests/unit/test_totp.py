"""Unit tests for one-time codes (TOTP) and recovery codes."""

from app.security import totp

# The shared secret of RFC 6238 appendix B ("12345678901234567890"), in base32.
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_matches_the_official_rfc_6238_test_values() -> None:
    for unix_time, expected in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")]:
        assert totp.code_at_step(RFC_SECRET, unix_time // 30, digits=8) == expected


def test_accepts_the_current_code_and_a_little_clock_drift() -> None:
    secret = totp.new_secret()
    now = 1_800_000_000.0
    step = totp.current_step(now)
    assert totp.verify_code(secret, totp.code_at_step(secret, step), None, now) == step
    assert totp.verify_code(secret, totp.code_at_step(secret, step - 1), None, now) == step - 1  # 30 s slow
    assert totp.verify_code(secret, totp.code_at_step(secret, step - 3), None, now) is None  # far too old
    assert totp.verify_code(secret, "12 34 5", None, now) is None and totp.verify_code(secret, "abcdef", None, now) is None


def test_a_code_cannot_be_used_twice() -> None:
    secret = totp.new_secret()
    now = 1_800_000_000.0
    code = totp.code_at_step(secret, totp.current_step(now))
    used = totp.verify_code(secret, code, None, now)
    assert used is not None
    assert totp.verify_code(secret, code, used, now) is None


def test_recovery_codes_are_stored_hashed_and_work_once() -> None:
    codes, hashes = totp.new_recovery_codes()
    assert len(codes) == len(set(codes)) == 10
    assert not set(codes) & set(hashes)  # never stored as plain text
    remaining = totp.use_recovery_code(codes[2].upper(), hashes)
    assert remaining is not None and len(remaining) == 9
    assert totp.use_recovery_code(codes[2], remaining) is None
    assert totp.use_recovery_code("wrong-code-here", hashes) is None


def test_qr_address_for_authenticator_apps() -> None:
    uri = totp.provisioning_uri("ABCDEF", "Kareem Bahri")
    assert uri.startswith("otpauth://totp/SentinelQA%3AKareem%20Bahri?")
    assert "secret=ABCDEF" in uri and "issuer=SentinelQA" in uri

"""Two-factor login with one-time codes from an authenticator app (TOTP, RFC 6238).

How it works: SentinelQA and the person's phone share a random secret once (shown as a
QR code). Every 30 seconds both sides compute a 6-digit code from that secret and the
current time. Knowing the password is no longer enough to log in: the code from the
phone is needed too.

Written with the Python standard library only (HMAC-SHA1, as the standard and every
authenticator app use), and tested against the official RFC test values.

Recovery codes are for a lost phone: ten single-use codes, shown once, stored only as
SHA-256 hashes (they are long random values, so a fast hash is enough).
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP_SECONDS = 30
DIGITS = 6
# Accept the code of the previous and the next 30-second window, for phones whose clock is slightly off.
ALLOWED_DRIFT_STEPS = 1
RECOVERY_CODE_COUNT = 10
ISSUER = "SentinelQA"


def new_secret() -> str:
    """160 random bits, written in base32 like authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded)


def code_at_step(secret: str, step: int, digits: int = DIGITS) -> str:
    # SHA-1 inside HMAC is what RFC 6238 and every authenticator app use; HMAC-SHA1 is still safe.
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def verify_code(secret: str, code: str, last_used_step: int | None, now: float | None = None) -> int | None:
    """The time step the code belongs to, or None if it is wrong.

    A code that was already used (same or an earlier step) is refused, so someone who
    sees a code over your shoulder cannot use it again.
    """
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - ALLOWED_DRIFT_STEPS, step + ALLOWED_DRIFT_STEPS + 1):
        if last_used_step is not None and candidate <= last_used_step:
            continue
        if hmac.compare_digest(code_at_step(secret, candidate), code):
            return candidate
    return None


def provisioning_uri(secret: str, account: str) -> str:
    """The otpauth:// address inside the QR code that authenticator apps scan."""
    label = quote(f"{ISSUER}:{account}")
    query = urlencode({"secret": secret, "issuer": ISSUER, "algorithm": "SHA1", "digits": DIGITS, "period": STEP_SECONDS})
    return f"otpauth://totp/{label}?{query}"


def _hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


def new_recovery_codes() -> tuple[list[str], list[str]]:
    """Ten codes like 'k7m2-q9xw-4bnf' (shown once) and their hashes (stored)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i: easy to read and type
    codes = ["-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)) for _ in range(RECOVERY_CODE_COUNT)]
    return codes, [_hash_recovery(code) for code in codes]


def use_recovery_code(code: str, stored_hashes: list[str]) -> list[str] | None:
    """The remaining hashes after using `code`, or None if it is not a valid unused code."""
    wanted = _hash_recovery(code)
    for index, stored in enumerate(stored_hashes):
        if hmac.compare_digest(stored, wanted):
            return stored_hashes[:index] + stored_hashes[index + 1 :]
    return None

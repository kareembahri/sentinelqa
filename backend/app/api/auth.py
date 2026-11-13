"""Login, logout, current user and CSRF token endpoints."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select

from app.audit import client_ip, record
from app.config import Settings, get_settings
from app.models import Role, User, ensure_utc
from app.schemas import (
    CsrfOut,
    LoginRequest,
    MessageOut,
    ProfileUpdate,
    RecoveryCodesOut,
    RegisterRequest,
    TotpCode,
    TotpDisable,
    TotpSetupOut,
    TwoFactorChallenge,
    TwoFactorLogin,
    UserOut,
)
from app.security import totp
from app.security.deps import CSRF_DOC, CurrentUser, DbSession
from app.security.passwords import DUMMY_HASH, hash_password, needs_rehash, verify_password
from app.security.rate_limit import LOGIN_LIMIT, limiter
from app.security.tokens import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    TokenError,
    create_challenge_token,
    create_session_token,
    decode_challenge_token,
    new_csrf_token,
)

router = APIRouter(prefix="/auth", tags=["auth"])

MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION = timedelta(minutes=15)
# One message for every failure, so an attacker cannot tell which emails exist,
# whether the password was wrong, or whether the account is locked.
GENERIC_LOGIN_ERROR = "Invalid email or password"
# Shown only after the right password, so it reveals nothing to someone guessing.
# Covers both a new request that was not approved yet and an account that was switched off.
WAITING_FOR_APPROVAL = "Your account is not active yet. An administrator has to approve (or reactivate) it."
# The same answer whether or not the email already has an account, so nobody can use
# the form to find out who has one.
REGISTRATION_RECEIVED = (
    "Thank you. An administrator will review your request; you can log in once it is approved."
)


def _login_failed() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)


def _set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.access_token_minutes * 60,
        httponly=True,  # JavaScript cannot read it
        secure=settings.cookie_secure,  # HTTPS only (enabled in production)
        samesite="strict",  # never sent on requests started by other websites
        path="/",
    )


@router.get("/csrf", response_model=CsrfOut)
def get_csrf_token(response: Response) -> CsrfOut:
    """Issue a CSRF token (cookie + response body). Call this before the first POST."""
    settings = get_settings()
    token = new_csrf_token(settings)
    response.set_cookie(
        CSRF_COOKIE,
        token,
        httponly=False,  # the dashboard must read it to copy it into the header
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return CsrfOut(csrf_token=token)


@router.post("/login", response_model=UserOut | TwoFactorChallenge, dependencies=[CSRF_DOC])
@limiter.limit(LOGIN_LIMIT)
def login(request: Request, response: Response, payload: LoginRequest, db: DbSession) -> UserOut | TwoFactorChallenge:
    settings = get_settings()
    ip = client_ip(request)
    email = str(payload.email).lower()
    now = datetime.now(UTC)

    user = db.scalar(select(User).where(User.email == email))

    if user is None:
        verify_password(DUMMY_HASH, payload.password)  # same delay as a real check
        record(db, "auth.login.failed", ip=ip, details={"email": email, "reason": "unknown_user"})
        db.commit()
        raise _login_failed()

    if user.locked_until is not None and ensure_utc(user.locked_until) > now:
        record(db, "auth.login.failed", user_id=user.id, ip=ip, details={"reason": "locked"})
        db.commit()
        raise _login_failed()

    password_ok = verify_password(user.password_hash, payload.password)

    if not password_ok:
        user.failed_logins += 1
        record(
            db,
            "auth.login.failed",
            user_id=user.id,
            ip=ip,
            details={"reason": "bad_password", "consecutive_failures": user.failed_logins},
        )
        if user.failed_logins >= MAX_FAILED_LOGINS:
            user.locked_until = now + LOCKOUT_DURATION
            user.failed_logins = 0
            record(
                db,
                "auth.account.locked",
                user_id=user.id,
                ip=ip,
                details={"minutes": int(LOCKOUT_DURATION.total_seconds() // 60)},
            )
        db.commit()
        raise _login_failed()

    if not user.is_active:
        record(db, "auth.login.failed", user_id=user.id, ip=ip, details={"reason": "inactive"})
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=WAITING_FOR_APPROVAL)

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    if user.totp_enabled:
        # Right password, but no session yet: the one-time code from the phone is needed too.
        record(db, "auth.login.password_ok", user_id=user.id, ip=ip, details={"next": "two_factor_code"})
        db.commit()
        return TwoFactorChallenge(challenge=create_challenge_token(user.id, user.token_version, settings))

    user.failed_logins = 0
    user.locked_until = None
    _set_session_cookie(response, create_session_token(user.id, user.token_version, settings), settings)
    record(db, "auth.login.success", user_id=user.id, ip=ip)
    db.commit()
    return UserOut.model_validate(user)


INVALID_CODE = "Invalid or expired code. Log in again if this keeps happening."


def _check_second_factor(user: User, code: str) -> str | None:
    """Which kind of code was accepted ('app' or 'recovery'), or None. Updates the user on success."""
    if user.totp_secret is None:
        return None
    step = totp.verify_code(user.totp_secret, code, user.totp_last_step)
    if step is not None:
        user.totp_last_step = step
        return "app"
    remaining = totp.use_recovery_code(code, list(user.recovery_codes or []))
    if remaining is not None:
        user.recovery_codes = remaining
        return "recovery"
    return None


@router.post("/login/2fa", response_model=UserOut, dependencies=[CSRF_DOC])
@limiter.limit(LOGIN_LIMIT)
def login_second_step(request: Request, response: Response, payload: TwoFactorLogin, db: DbSession) -> User:
    """Second login step: the 6-digit code from the authenticator app, or a recovery code."""
    settings = get_settings()
    ip = client_ip(request)
    try:
        claims = decode_challenge_token(payload.challenge, settings)
    except TokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CODE) from None
    user = db.get(User, claims.user_id)
    now = datetime.now(UTC)
    if (
        user is None or not user.is_active or not user.totp_enabled or user.token_version != claims.version
        or (user.locked_until is not None and ensure_utc(user.locked_until) > now)
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CODE)

    kind = _check_second_factor(user, payload.code)
    if kind is None:
        user.failed_logins += 1  # wrong codes count towards the same account lock as wrong passwords
        record(db, "auth.login.failed", user_id=user.id, ip=ip, details={"reason": "bad_two_factor_code"})
        if user.failed_logins >= MAX_FAILED_LOGINS:
            user.locked_until = now + LOCKOUT_DURATION
            user.failed_logins = 0
            record(db, "auth.account.locked", user_id=user.id, ip=ip,
                   details={"minutes": int(LOCKOUT_DURATION.total_seconds() // 60)})
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CODE)

    user.failed_logins = 0
    user.locked_until = None
    _set_session_cookie(response, create_session_token(user.id, user.token_version, settings), settings)
    record(db, "auth.login.success", user_id=user.id, ip=ip, details={"second_factor": kind})
    db.commit()
    return user


@router.post("/2fa/setup", response_model=TotpSetupOut, dependencies=[CSRF_DOC])
def start_two_factor(request: Request, user: CurrentUser, db: DbSession) -> TotpSetupOut:
    """Create a new secret to scan with an authenticator app. It only counts after /2fa/enable."""
    if user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Two-factor login is already on")
    secret = totp.new_secret()
    user.totp_secret = secret
    user.totp_last_step = None
    record(db, "auth.two_factor.setup_started", user_id=user.id, ip=client_ip(request))
    db.commit()
    return TotpSetupOut(secret=secret, otpauth_uri=totp.provisioning_uri(secret, user.display_name or user.email))


@router.post("/2fa/enable", response_model=RecoveryCodesOut, dependencies=[CSRF_DOC])
@limiter.limit(LOGIN_LIMIT)
def enable_two_factor(request: Request, response: Response, payload: TotpCode, user: CurrentUser, db: DbSession) -> RecoveryCodesOut:
    """Prove the app works by typing one code; then two-factor login is on. Recovery codes are shown once."""
    if user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Two-factor login is already on")
    if user.totp_secret is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Start the setup first")
    step = totp.verify_code(user.totp_secret, payload.code, None)
    if step is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="That code is not right. Check the time on your phone and try the newest code.")
    codes, hashes = totp.new_recovery_codes()
    user.totp_enabled = True
    user.totp_last_step = step
    user.recovery_codes = hashes
    user.token_version += 1  # every other session must log in again, now with the code
    _set_session_cookie(response, create_session_token(user.id, user.token_version, get_settings()), get_settings())
    record(db, "auth.two_factor.enabled", user_id=user.id, ip=client_ip(request))
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)


@router.post("/2fa/disable", status_code=status.HTTP_204_NO_CONTENT, dependencies=[CSRF_DOC])
@limiter.limit(LOGIN_LIMIT)
def disable_two_factor(request: Request, payload: TotpDisable, user: CurrentUser, db: DbSession) -> Response:
    """Turn two-factor login off. Needs both the password and a current code (or a recovery code)."""
    if not user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Two-factor login is not on")
    if not verify_password(user.password_hash, payload.password) or _check_second_factor(user, payload.code) is None:
        record(db, "auth.two_factor.disable_failed", user_id=user.id, ip=client_ip(request))
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The password or the code is not right")
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_last_step = None
    user.recovery_codes = None
    record(db, "auth.two_factor.disabled", user_id=user.id, ip=client_ip(request))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/register", response_model=MessageOut, status_code=status.HTTP_202_ACCEPTED, dependencies=[CSRF_DOC])
@limiter.limit("5/hour")
def register(request: Request, payload: RegisterRequest, db: DbSession) -> MessageOut:
    """Ask for an account. New accounts can only read results (viewer) and stay switched
    off until an admin turns them on in Settings, so a stranger who reaches the login page
    cannot start scans or read attack details."""
    email = str(payload.email).lower()
    password_hash = hash_password(payload.password)  # always hashed: same timing for new and known emails
    existing = db.scalar(select(User.id).where(User.email == email))
    if existing is None:
        user = User(
            email=email, password_hash=password_hash, role=Role.VIEWER, is_active=False,
            display_name=payload.display_name,
        )
        db.add(user)
        db.flush()
        record(
            db, "user.registration_requested", user_id=user.id, object_type="user", object_id=str(user.id),
            ip=client_ip(request), details={"email": email, "display_name": payload.display_name},
        )
    else:
        record(db, "user.registration_duplicate", ip=client_ip(request), details={"email": email})
    db.commit()
    return MessageOut(detail=REGISTRATION_RECEIVED)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[CSRF_DOC])
def logout(request: Request, user: CurrentUser, db: DbSession) -> Response:
    """End the session. Bumping token_version also invalidates copies of the cookie."""
    user.token_version += 1
    record(db, "auth.logout", user_id=user.id, ip=client_ip(request))
    db.commit()

    settings = get_settings()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict"
    )
    response.delete_cookie(CSRF_COOKIE, path="/", secure=settings.cookie_secure, samesite="strict")
    return response


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> User:
    return user


@router.patch("/me", response_model=UserOut, dependencies=[CSRF_DOC])
def update_profile(request: Request, payload: ProfileUpdate, user: CurrentUser, db: DbSession) -> User:
    """Change your own display name (shown on reports). Role and email cannot be changed here."""
    new_name = payload.display_name or None
    if new_name != user.display_name:
        record(
            db, "user.profile_updated", user_id=user.id, object_type="user", object_id=str(user.id),
            ip=client_ip(request), details={"display_name": {"from": user.display_name, "to": new_name}},
        )
        user.display_name = new_name
        db.commit()
    return user

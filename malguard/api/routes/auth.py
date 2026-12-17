"""Authentication and session management endpoints.

Everything that changes server state about *who is asking* lives here:
login, logout, "who am I", session listing/revocation, password change, the
first-run setup, and API tokens.

Every response to an unauthenticated or failed caller is deliberately vague.
"Invalid username or password", not "no such user" -- the API must not become
a probe for which accounts exist.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from config.settings import settings
from malguard.db.models.audit_event import AUDIT_ACTIONS, AuditEvent
from malguard.db.session import session_scope
from malguard.common.utils.logger import get_logger
from malguard.security.access_control import Principal
from malguard.security.api_tokens import (
    DEFAULT_TTL_DAYS,
    api_token_store,
    normalise_scopes,
)
from malguard.security.rate_limit import rate_limiter
from malguard.security.middleware import (
    SecurityMiddleware,
    build_csrf_cookie,
)
from malguard.security.session_store import session_store
from malguard.security.user_store import user_store

logger = get_logger("routes.auth")

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

#: Serialises first-run setup so two concurrent requests cannot both observe
#: "zero users exist" and each create an administrator.
_setup_lock = asyncio.Lock()


# ------------------------------------------------------------------ schemas


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    # repr=False keeps the password out of tracebacks and debug logs.
    password: str = Field(min_length=1, max_length=1024, repr=False)


class SetupRequest(LoginRequest):
    pass


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024, repr=False)
    new_password: str = Field(min_length=12, max_length=1024, repr=False)


class TokenRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    ttl_days: int | None = Field(default=DEFAULT_TTL_DAYS, ge=1, le=365)
    scopes: list[str] | None = None


# ------------------------------------------------------------------ helpers

_GENERIC_LOGIN_FAILURE = "Invalid username or password"


def _audit(
    action: str,
    *,
    username: str | None = None,
    subject_type: str | None = None,
    subject_id: str | None = None,
    detail: str | None = None,
) -> None:
    """Append a small structured security event; never block auth."""
    if action not in AUDIT_ACTIONS:
        return
    try:
        with session_scope() as db:
            db.add(
                AuditEvent(
                    action=action,
                    actor_username=username,
                    subject_type=subject_type,
                    subject_id=subject_id,
                    detail=detail,
                )
            )
    except Exception:  # noqa: BLE001 - auditing must not break login
        logger.warning("audit event %s could not be recorded", action, exc_info=True)


def _principal(request: Request) -> Principal:
    principal = getattr(request.state, "principal", None)
    if principal is None:  # pragma: no cover - the middleware rejects first
        raise HTTPException(status_code=401, detail="Authentication required.")
    return principal


def safe_next_redirect(value: str | None) -> str:
    """Constrain ``?next=`` to a same-site path.

    Without this the login form would happily redirect a freshly
    authenticated user to ``https://evil.example`` with their session cookie
    freshly minted -- an open redirect usable for phishing.
    """
    if not value:
        return "/dashboard"
    candidate = value.strip()
    if not candidate.startswith("/") or candidate.startswith("//"):
        return "/dashboard"
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return "/dashboard"
    return candidate


def _session_cookie_header(sid: str) -> str:
    return SecurityMiddleware.build_session_cookie(
        sid, settings.session_absolute_ttl_seconds
    )


# ------------------------------------------------------------------ handlers


@router.get("/csrf")
async def csrf_token(request: Request) -> dict[str, Any]:
    """Hand out a CSRF token.

    Public on purpose: this is the bootstrap a scripted client uses before it
    has any credential at all (``GET`` then ``POST /login``). The value is
    also set as a readable cookie by the security middleware.
    """
    token = getattr(request.state, "csrf_token", None)
    if not token:  # pragma: no cover - the middleware always sets one
        raise HTTPException(status_code=500, detail="CSRF token unavailable.")
    return {"csrf_token": token, "cookie_name": settings.csrf_cookie_name}


@router.post("/login")
async def login(payload: LoginRequest, request: Request) -> Response:
    """Authenticate with a password and start a server-side session.

    A fresh session id is minted on every success, so any id an attacker
    planted in the victim's browser beforehand is discarded rather than
    upgraded (session fixation).
    """
    # The middleware already applies a per-source-address login limit. This
    # second bucket adds a normalized-username budget per source address.
    # A username-only bucket would let anyone who knows a victim's username
    # exhaust that victim's shared budget and deny legitimate sign-in.
    source_ip = request.client.host if request.client else "unknown"
    account_identity = (
        payload.username.strip().casefold() + "\0" + source_ip
    ).encode("utf-8")
    account_key = "login-account-ip:" + hashlib.sha256(account_identity).hexdigest()
    account_limit = int(settings.login_account_rate_limit_per_15_minutes)
    account_budget = rate_limiter.check(account_key, account_limit, 900)
    if not account_budget.allowed:
        return JSONResponse(
            status_code=429,
            content={
                "detail": "Too many requests. Please retry later.",
                "error": "rate_limited",
            },
            headers={"Retry-After": str(account_budget.retry_after)},
        )

    # Argon2 verification is deliberately CPU-heavy: run it off the event loop
    # so a burst of login attempts cannot stall the API (the M4 lesson about
    # /health blocking, applied to the auth path).
    user = await asyncio.to_thread(
        user_store.authenticate, payload.username, payload.password
    )
    if user is None:
        logger.info("failed login for %r", payload.username[:64])
        _audit("auth.login_failed", username=payload.username[:64])
        return JSONResponse(
            status_code=401,
            content={"detail": _GENERIC_LOGIN_FAILURE, "error": "invalid_credentials"},
        )

    # Only reset the username/source-IP bucket that just authenticated.
    rate_limiter.reset(account_key)
    _audit("auth.login", username=str(user.get("username", "")))
    sid, csrf = await asyncio.to_thread(
        session_store.create,
        str(user["id"]),
        ip=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
    )
    result = JSONResponse(
        status_code=200,
        content={
            "user": user_store.public_view(user),
            "csrf_token": csrf,
            "session_expires_in": settings.session_ttl_seconds,
        },
    )
    result.headers.append("set-cookie", _session_cookie_header(sid))
    # Replace the pre-session CSRF cookie with the session-bound one, so the
    # cookie and the server-side record always agree.
    result.headers.append("set-cookie", build_csrf_cookie(csrf))
    result.headers.append("cache-control", "no-store")
    return result


@router.post("/logout")
async def logout(request: Request) -> Response:
    """End the current session immediately (server-side revocation)."""
    principal = getattr(request.state, "principal", None)
    revoked = 0
    if principal is not None and principal.session_id:
        revoked = 1 if await asyncio.to_thread(session_store.revoke, principal.session_id) else 0
    _audit("auth.logout", username=principal.username)
    result = JSONResponse(
        status_code=200,
        content={"status": "logged_out", "sessions_revoked": revoked},
    )
    result.headers.append("set-cookie", SecurityMiddleware.clear_session_cookie())
    result.headers.append("cache-control", "no-store")
    return result


@router.get("/me")
async def me(request: Request) -> dict[str, Any]:
    principal = _principal(request)
    payload: dict[str, Any] = {
        "authenticated": True,
        "user": {
            "id": principal.user_id,
            "username": principal.username,
            "role": principal.role,
        },
        "auth_method": principal.auth_method,
        "is_admin": principal.is_admin,
    }
    if principal.session_id:
        record = await asyncio.to_thread(session_store.get, principal.session_id)
        if record:
            payload["session"] = {
                "created_at": record.get("created_at"),
                "expires_at": record.get("expires_at"),
                "idle_timeout_seconds": settings.session_ttl_seconds,
                "absolute_timeout_seconds": settings.session_absolute_ttl_seconds,
            }
    return payload


@router.get("/sessions")
async def list_sessions(request: Request) -> dict[str, Any]:
    """Sessions belonging to the caller, newest first."""
    principal = _principal(request)
    records = [
        {
            # The id is truncated: a leaked listing must not yield a usable
            # credential, and the client never needs the full value.
            "id": sid[:8],
            "current": sid == principal.session_id,
            "created_at": record.get("created_at"),
            "last_seen": record.get("last_seen"),
            "expires_at": record.get("expires_at"),
            "ip": record.get("ip") or None,
            "user_agent": record.get("user_agent") or None,
        }
        for sid, record in await asyncio.to_thread(
            session_store.list_for_user, principal.user_id
        )
    ]
    return {"sessions": records}


@router.post("/password")
async def change_password(payload: PasswordChangeRequest, request: Request) -> Response:
    """Change the caller's password and revoke every session and API token.

    Annotated ``-> Response``, not ``-> dict[str, Any]``: the failure branches
    return a JSONResponse carrying an explicit 401, and a declared dict return
    type both contradicts that and would let a future branch drop the status
    code by returning a plain dict. FastAPI accepts either; the honest one here
    is the one that admits the handler is not always a 200.
    """
    principal = _principal(request)
    user = await asyncio.to_thread(user_store.get, principal.user_id)
    if user is None:  # pragma: no cover - the principal implies a live user
        raise HTTPException(status_code=401, detail="Authentication required.")
    ok = await asyncio.to_thread(
        user_store.authenticate, user["username"], payload.current_password
    )
    if ok is None:
        return JSONResponse(
            status_code=401,
            content={
                "detail": "Current password is incorrect.",
                "error": "invalid_credentials",
            },
        )
    # Validate before revoking anything so a weak replacement password cannot
    # sign the user out or invalidate bearer tokens without changing credentials.
    try:
        user_store.validate_password(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Attempt both revocations even when one store is unavailable. A failed
    # store must not prevent invalidating credentials held by the other store.
    revocation_errors: list[Exception] = []
    try:
        tokens_revoked = await asyncio.to_thread(
            api_token_store.revoke_for_user, principal.user_id
        )
    except Exception as exc:  # noqa: BLE001 - security boundary must fail closed
        tokens_revoked = 0
        revocation_errors.append(exc)

    try:
        revoked = await asyncio.to_thread(
            session_store.revoke_for_user, principal.user_id
        )
    except Exception as exc:  # noqa: BLE001 - security boundary must fail closed
        revoked = 0
        revocation_errors.append(exc)

    if revocation_errors:
        error_types = ",".join(sorted({type(exc).__name__ for exc in revocation_errors}))
        logger.error(
            "Password-change credential revocation failed (%s)",
            error_types,
        )
        raise HTTPException(
            status_code=503,
            detail=(
                "Credential revocation is temporarily unavailable; "
                "password was not changed."
            ),
        ) from revocation_errors[0]

    try:
        updated = await asyncio.to_thread(
            user_store.set_password, principal.user_id, payload.new_password
        )
    except Exception as exc:  # noqa: BLE001 - credentials are already revoked
        logger.error(
            "Password update failed after credential revocation (%s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail=(
                "Credentials were revoked but the password could not be updated. "
                "Sign in again and retry."
            ),
        ) from exc

    if not updated:
        raise HTTPException(status_code=404, detail="User no longer exists.")
    _audit("auth.password_changed", username=principal.username)
    result = JSONResponse(
        status_code=200,
        content={
            "status": "password_changed",
            "sessions_revoked": revoked,
            "api_tokens_revoked": tokens_revoked,
        },
    )
    result.headers.append("set-cookie", SecurityMiddleware.clear_session_cookie())
    return result


@router.post("/setup")
async def first_run_setup(payload: SetupRequest) -> Response:
    """Create the very first administrator.

    Only available while no user exists at all, and only when
    ``MALGUARD_ENABLE_FIRST_RUN_SETUP`` is true. Once closed it stays closed:
    there is no HTTP path back to "no users exist".
    """
    if not settings.enable_first_run_setup:
        raise HTTPException(
            status_code=403,
            detail=(
                "First-run setup is disabled. Create the administrator with "
                "'python -m malguard.security.create_admin'."
            ),
        )
    # Serialise: two concurrent first-run requests must not both see 0 users.
    async with _setup_lock:
        if await asyncio.to_thread(user_store.count) > 0:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Setup is already complete. Create additional users from the "
                    "command line."
                ),
            )
        try:
            user = await asyncio.to_thread(
                user_store.create, payload.username, payload.password, "admin"
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    logger.info(
        "first-run setup completed; administrator '%s' created", user["username"]
    )
    return JSONResponse(status_code=201, content={"user": user})


# ------------------------------------------------------------------- tokens


@router.get("/tokens")
async def list_tokens(request: Request) -> dict[str, Any]:
    principal = _principal(request)
    tokens = await asyncio.to_thread(api_token_store.list_for_user, principal.user_id)
    return {"tokens": tokens}


@router.post("/tokens", status_code=201)
async def create_token(payload: TokenRequest, request: Request) -> dict[str, Any]:
    """Mint an API token. The raw value is returned exactly once."""
    principal = _principal(request)
    if not principal.is_admin:
        raise HTTPException(
            status_code=403, detail="This operation requires the administrator role."
        )
    scopes = normalise_scopes(["read", "write"] if payload.scopes is None else payload.scopes)
    if not scopes:
        raise HTTPException(status_code=400, detail="at least one valid scope is required")
    raw, record = await asyncio.to_thread(
        api_token_store.issue,
        principal.user_id,
        payload.name,
        ttl_days=payload.ttl_days,
        scopes=list(scopes),
    )
    _audit(
        "token.created",
        username=principal.username,
        subject_type="api_token",
        subject_id=record["id"],
        detail=json.dumps({"scopes": list(scopes)}),
    )
    return {
        "token": raw,
        "id": record["id"],
        "name": record["name"],
        "scopes": list(scopes),
        "expires_at": record["expires_at"],
        "warning": (
            "Store this value now: only a hash is kept, so it cannot be shown again."
        ),
    }


@router.delete("/tokens/{token_id}")
async def revoke_token(token_id: str, request: Request) -> dict[str, Any]:
    principal = _principal(request)
    if not principal.is_admin:
        raise HTTPException(
            status_code=403, detail="This operation requires the administrator role."
        )
    ok = await asyncio.to_thread(api_token_store.revoke, token_id)
    if ok:
        _audit(
            "token.revoked",
            username=principal.username,
            subject_type="api_token",
            subject_id=token_id,
        )
    if not ok:
        raise HTTPException(status_code=404, detail="Token not found")
    return {"status": "revoked", "id": token_id}

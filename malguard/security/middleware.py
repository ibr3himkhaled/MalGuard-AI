"""The centralized security middleware.

One ASGI layer sits between the browser and every route and is responsible
for, in order:

1. **Deny by default** -- a path with no policy rule is not served at all.
2. **Authentication** -- ``Authorization: Bearer`` first, then the signed
   session cookie. A valid principal is attached to ``scope["state"]``.
3. **Rate limiting** -- a sliding window keyed by principal, or by source
   address for anonymous traffic.
4. **Access control** -- public / authenticated / admin, from the policy table.
5. **CSRF** -- required on state-changing cookie-auth requests.

Keeping this in one place is what makes "the frontend nav is not a control"
true: the check runs on the request, not on the page that rendered a link.
"""

from __future__ import annotations

from collections.abc import MutableMapping
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import quote

from starlette.datastructures import Headers
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Send

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.security import csrf as csrf_module
from malguard.security.access_control import (
    Principal,
    bearer_scope_allowed,
    bucket_limit,
    match_rule,
)
from malguard.security.api_tokens import api_token_store, normalise_scopes
from malguard.security.csrf import CSRF_HEADER
from malguard.security.rate_limit import rate_limiter
from malguard.security.session_store import session_store, sign_sid, unsign_sid
from malguard.security.user_store import user_store

logger = get_logger("security.middleware")

Scope = MutableMapping[str, Any]


def build_csrf_cookie(token: str) -> str:
    """Serialise the CSRF cookie.

    Deliberately **not** ``HttpOnly``: the dashboard has to read this value so
    it can echo it in the ``X-CSRF-Token`` header. Confidentiality is not what
    protects it -- the token is bound to the session server-side, so leaking
    it to a same-origin page is harmless, while the session cookie itself is
    ``HttpOnly``.
    """
    parts = [
        f"{settings.csrf_cookie_name}={token}",
        "Path=/",
        "SameSite=" + settings.cookie_same_site.capitalize(),
    ]
    if settings.cookie_secure:
        parts.append("Secure")
    return "; ".join(parts)


class SecurityMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    # ---------------------------------------------------------------- ASGI

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method: str = scope.get("method", "GET").upper()
        path: str = scope.get("path", "/")
        headers = Headers(scope=scope)

        rule = match_rule(method, path)
        if rule is None:
            # Fail closed: an unlisted path is never served, so a new route
            # cannot become public by omission. The route-inventory test in
            # tests/integration/security/test_authorization.py is the belt to
            # this braces.
            await self._send(scope, receive, send, Response(status_code=404, content=b"Not Found"))
            return

        client_ip = self._client_ip(scope)
        cookies = self._cookies(headers)
        principal = self._authenticate(scope, cookies, client_ip)

        # ---- 3. rate limiting (before the handler, so a blocked request is cheap)
        result = None
        limit = bucket_limit(rule.bucket)
        if limit > 0:
            identity = principal.user_id if principal else f"ip:{client_ip}"
            result = rate_limiter.check(f"{rule.bucket}:{identity}", limit, self._window())
            if not result.allowed:
                await self._send(
                    scope,
                    receive,
                    send,
                    self._error(
                        429,
                        "rate_limited",
                        "Too many requests. Please retry later.",
                        headers=self._rate_headers(result),
                    ),
                )
                return

        # ---- 4. access control
        if rule.access != "public" and principal is None:
            await self._send(
                scope,
                receive,
                send,
                self._unauthenticated(scope, path),
            )
            return

        if rule.access == "admin" and (principal is None or not principal.is_admin):
            if principal is None:
                await self._send(scope, receive, send, self._unauthenticated(scope, path))
            else:
                await self._send(
                    scope,
                    receive,
                    send,
                    self._error(
                        403,
                        "forbidden",
                        "This operation requires the administrator role.",
                    ),
                )
            return

        # Token scopes restrict bearer credentials only. Role checks above still
        # decide what the identity may do; scopes cannot promote a role.
        if principal is not None and not bearer_scope_allowed(principal, rule):
            await self._send(
                scope,
                receive,
                send,
                self._error(
                    403,
                    "insufficient_scope",
                    "This API token does not have the required scope.",
                ),
            )
            return

        # ---- 5. CSRF for state-changing cookie-auth requests
        is_bearer = principal is not None and principal.is_bearer
        ambient = principal is not None and not is_bearer
        needs_csrf = csrf_module.requires_csrf(method, ambient_credentials=ambient)
        if rule.csrf_required and method not in csrf_module.SAFE_METHODS and not is_bearer:
            # Login and first-run setup create credentials but have no session
            # yet. They are still CSRF-able -- login CSRF would otherwise let a
            # page log a victim into an attacker's account -- so they require
            # the server-signed double-submit token even with no principal.
            # A bearer request is excluded: it carries no ambient authority for
            # a cross-site page to abuse, and requiring a cookie token from a
            # client that has no cookie jar rejects every token-authenticated
            # write -- the opposite of what the token is for.
            needs_csrf = True
        if needs_csrf:
            if not self._csrf_ok(principal, cookies, headers):
                await self._send(
                    scope,
                    receive,
                    send,
                    self._error(
                        403,
                        "csrf_failed",
                        "CSRF validation failed. Reload the page and try again.",
                    ),
                )
                return

        if principal is not None:
            scope.setdefault("state", {})["principal"] = principal
        else:
            scope.setdefault("state", {})["principal"] = None

        # The CSRF cookie is owned by this layer so there is exactly one
        # authority for the token: routes read it from ``scope["state"]``
        # instead of minting a second, conflicting value.
        csrf_cookie, csrf_token = self._resolve_csrf(cookies, principal)
        scope.setdefault("state", {})["csrf_token"] = csrf_token
        rate_headers = self._rate_headers(result)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": self._augment_headers(
                        message.get("headers", []), csrf_cookie, rate_headers
                    ),
                }
            await send(message)

        await self.app(scope, receive, send_wrapper)

    def _augment_headers(
        self,
        headers: list[tuple[bytes, bytes]],
        csrf_cookie: bytes | None,
        rate_headers: dict[str, str] | None,
    ) -> list[tuple[bytes, bytes]]:
        """Add the CSRF cookie and rate-limit headers to a response.

        Only the *CSRF* cookie is managed here. Cookies the route sets itself
        -- most importantly ``malguard_session`` on login -- are left alone: a
        blanket rewrite would silently discard the session cookie.
        """
        cookie_prefix = f"{settings.csrf_cookie_name}=".encode("latin-1")
        raw: list[tuple[bytes, bytes]] = []
        already_set = False
        for name, value in headers:
            if name == b"set-cookie" and value.startswith(cookie_prefix):
                already_set = True
            raw.append((name, value))
        if csrf_cookie is not None and not already_set:
            raw.append((b"set-cookie", csrf_cookie))
            raw.append((b"vary", b"cookie"))
        for header_name, header_value in (rate_headers or {}).items():
            # ASGI headers are bytes; the rate limiter works in ``str``.
            raw.append((header_name.encode("latin-1"), header_value.encode("latin-1")))
        return raw

    # ------------------------------------------------------- authentication

    def _authenticate(
        self, scope: Scope, cookies: dict[str, str], client_ip: str
    ) -> Principal | None:
        # A request that *attempts* bearer authentication is authenticated
        # that way or not at all. Falling back to the session cookie when the
        # header is malformed would let a broken or stripped Authorization
        # header silently downgrade to cookie auth instead of failing closed.
        raw_header = self._authorization_header(scope)
        if raw_header is not None:
            token = self._bearer_value(raw_header)
            if token is None:
                return None
            record = api_token_store.verify(token)
            if record is None:
                return None
            user = user_store.get(record.get("user_id", ""))
            if user is None or user.get("disabled"):
                return None
            return Principal(
                user_id=str(user["id"]),
                username=str(user.get("username", "")),
                role=str(user.get("role", "analyst")),
                auth_method="bearer",
                token_id=str(record.get("id", "")),
                scopes=normalise_scopes(record.get("scopes")),
                ip=client_ip,
            )

        cookie_value = cookies.get(settings.session_cookie_name)
        sid = unsign_sid(cookie_value) if cookie_value else None
        if not sid:
            return None
        record = session_store.get(sid)
        if record is None:
            return None
        user = user_store.get(str(record.get("user_id", "")))
        if user is None or user.get("disabled"):
            session_store.revoke(sid)
            return None
        session_store.touch(
            sid,
            ip=client_ip,
            user_agent=self._user_agent(scope),
        )
        return Principal(
            user_id=str(user["id"]),
            username=str(user.get("username", "")),
            role=str(user.get("role", "analyst")),
            auth_method="session",
            session_id=sid,
            ip=client_ip,
        )

    @staticmethod
    def _authorization_header(scope: Scope) -> str | None:
        for name, value in scope.get("headers", []):
            if name == b"authorization":
                return value.decode("latin-1")
        return None

    @staticmethod
    def _bearer_value(header: str) -> str | None:
        """The token from ``Authorization: Bearer <token>``, else ``None``."""
        scheme, separator, token = header.partition(" ")
        if not separator or scheme.lower() != "bearer":
            return None
        return token.strip() or None

    @staticmethod
    def _user_agent(scope: Scope) -> str:
        for name, value in scope.get("headers", []):
            if name == b"user-agent":
                return value.decode("latin-1", "replace")
        return ""

    # ------------------------------------------------------------------ CSRF

    def _csrf_ok(
        self, principal: Principal | None, cookies: dict[str, str], headers: Headers
    ) -> bool:
        # The header is mandatory. Accepting the cookie as a substitute would
        # defeat the whole mechanism: a cross-site form POST sends cookies
        # automatically, so it would pass a cookie-only check.
        provided = headers.get(CSRF_HEADER)
        if not provided:
            return False
        if principal is not None and principal.session_id:
            # Session-bound token: the cookie alone is not enough, the value
            # must also match what the server stored for this session.
            expected = session_store.read_csrf(principal.session_id)
            return csrf_module.tokens_match(expected, provided)
        # No session yet (login / first-run setup): require a server-signed
        # token echoed in the header, matching the readable cookie.
        cookie_token = cookies.get(settings.csrf_cookie_name, "")
        return csrf_module.verify_signed_token(provided) and csrf_module.tokens_match(
            cookie_token, provided
        )

    def _resolve_csrf(
        self, cookies: dict[str, str], principal: Principal | None
    ) -> tuple[bytes | None, str | None]:
        """Return ``(set_cookie_header, token)`` for the CSRF cookie.

        The token is session-bound once a session exists, so a token stolen
        from one session cannot be replayed against another. Before login it
        is a server-signed value (see :mod:`malguard.security.csrf`).

        A cookie that is already present is only reused when it is the *right
        kind* of token for the state the request is in. Reusing it
        unconditionally looks harmless -- a signed pre-session token is
        stateless and any of them will do -- and it strands a real user.

        The sequence is: sign in, which replaces the cookie with a token bound
        to the new session; the session then expires or is cleared; the user
        comes back to ``/login`` with that session-bound cookie still in place.
        The login POST is a pre-session request, so it is validated against a
        signed token, and a session-bound token is not one. Every subsequent
        sign-in attempt in that browser fails with "CSRF validation failed",
        and reloading does not help, because the stale cookie is exactly what
        the reuse path keeps handing back.
        """
        existing = cookies.get(settings.csrf_cookie_name)
        if principal is not None and principal.is_bearer:
            # A bearer request has no ambient cookie authority, so there is
            # nothing for a CSRF token to protect -- and it must not touch the
            # cookie either. A browser can hold a live session and also send a
            # bearer request (a page fetch to a token endpoint, say); rotating
            # the cookie to a pre-session token would clobber the session's
            # token in that same jar, and the next state-changing session
            # request would then fail validation with "Reload the page and try
            # again" even though nothing was wrong.
            return None, None
        if principal is not None and principal.session_id:
            expected = session_store.read_csrf(principal.session_id)
            if not expected:  # pragma: no cover - a live session always has one
                return None, None
            if existing and csrf_module.tokens_match(expected, existing):
                return None, existing
            return self._build_cookie(expected), expected
        # No session, so a pre-session (server-signed) token is what this
        # request needs. Anything else in the cookie is a leftover from an
        # earlier session and is replaced rather than echoed.
        if existing and csrf_module.verify_signed_token(existing):
            return None, existing
        token = csrf_module.issue_signed_token()
        return self._build_cookie(token), token

    def _build_cookie(self, token: str) -> bytes:
        return build_csrf_cookie(token).encode("latin-1")

    @staticmethod
    def build_session_cookie(sid: str, max_age: int) -> str:
        parts = [
            f"{settings.session_cookie_name}={sign_sid(sid)}",
            "Path=/",
            "HttpOnly",
            "SameSite=" + settings.cookie_same_site.capitalize(),
            f"Max-Age={max_age}",
        ]
        if settings.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    @staticmethod
    def clear_session_cookie() -> str:
        parts = [
            f"{settings.session_cookie_name}=",
            "Path=/",
            "HttpOnly",
            "SameSite=" + settings.cookie_same_site.capitalize(),
            "Max-Age=0",
        ]
        if settings.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    # ------------------------------------------------------------ addressing

    def _client_ip(self, scope: Scope) -> str:
        """Best-effort source address, trusting forwarded headers only from
        explicitly configured proxies.

        Without this check any client could set ``X-Forwarded-For`` and get a
        fresh per-IP rate-limit bucket on every request.
        """
        peer = ""
        client = scope.get("client")
        if client:
            peer = str(client[0])
        trusted = settings.trusted_proxy_set
        if not trusted or not peer:
            return peer or "unknown"
        try:
            if peer.lower() not in trusted:
                return peer
        except (AttributeError, TypeError):  # pragma: no cover - defensive
            return peer
        headers = Headers(scope=scope)
        forwarded = headers.get("x-forwarded-for", "")
        if forwarded:
            # The right-most entry is the one added by the closest trusted
            # proxy, which is the address we can actually attribute.
            for candidate in reversed([c.strip() for c in forwarded.split(",")]):
                if candidate and candidate.lower() not in trusted:
                    return candidate
        real_ip = headers.get("x-real-ip", "").strip()
        return real_ip or peer

    @staticmethod
    def _cookies(headers: Headers) -> dict[str, str]:
        raw = headers.get("cookie")
        if not raw:
            return {}
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:  # noqa: BLE001 - a malformed cookie jar is not fatal
            return {}
        return {name: morsel.value for name, morsel in jar.items()}

    def _window(self) -> int:
        return max(1, int(settings.rate_limit_window_seconds))

    @staticmethod
    def _rate_headers(result) -> dict[str, str] | None:
        if result is None:
            return None
        headers = {
            "x-ratelimit-limit": str(result.limit),
            "x-ratelimit-remaining": str(result.remaining),
            "x-ratelimit-reset": str(result.reset_at),
        }
        if not result.allowed:
            # A 429 without a retry hint just makes clients guess.
            headers["retry-after"] = str(max(1, int(result.retry_after)))
        return headers

    # -------------------------------------------------------------- responses

    @staticmethod
    def _error(
        status_code: int, code: str, detail: str, headers: dict[str, str] | None = None
    ) -> Response:
        return JSONResponse(
            status_code=status_code,
            content={"detail": detail, "error": code},
            headers=headers,
        )

    def _unauthenticated(self, scope: Scope, path: str) -> Response:
        """401 for API clients; a redirect for browser navigations.

        A page load that bounced to a JSON blob would look like a broken app,
        so an HTML navigation is sent to the login form with the original
        target preserved.
        """
        headers = dict(self._request_headers(scope))
        accept = headers.get("accept", "")
        if "text/html" in accept:
            return RedirectResponse(
                url=f"/login?next={quote(path, safe='')}",
                status_code=303,
                headers={"cache-control": "no-store"},
            )
        return self._error(
            401,
            "unauthorized",
            "Authentication required.",
            headers={"www-authenticate": 'Session realm="malguard"'},
        )

    @staticmethod
    def _request_headers(scope: Scope) -> dict[str, str]:
        return {
            name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in scope.get("headers", [])
        }

    async def _send(self, scope: Scope, receive: Receive, send: Send, response: Response) -> None:
        if response.background is not None:  # pragma: no cover - unused today
            # ``BackgroundTask.__call__`` is a coroutine function, so calling it
            # without awaiting would create a coroutine that is never run: the
            # task would silently never execute and the event loop would warn.
            await response.background()
        await response(scope, receive, send)

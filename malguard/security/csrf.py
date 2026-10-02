"""CSRF defence for cookie-authenticated state changes.

CORS is not CSRF protection: a cross-origin *simple* request (a form POST, or
a ``fetch`` with default headers) is sent by the browser without a
preflight, and the browser attaches the session cookie regardless of what the
page's JavaScript is allowed to read. So every state-changing cookie-auth
request must also prove it was initiated by MalGuard's own pages.

The proof is the standard synchroniser token:

* the server stores a random token inside the session record;
* it is mirrored into a JavaScript-readable ``malguard_csrf`` cookie;
* the browser must echo it in the ``X-CSRF-Token`` request header.

The header is required (not the cookie) because a cross-site page can cause a
cookie to be *sent* but cannot set a custom header without triggering a CORS
preflight, which :mod:`malguard.security.access_control` refuses for
unlisted origins. Requests carrying ``Authorization: Bearer`` are exempt --
they hold no ambient credential, so a cross-site page cannot forge them.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from config.settings import settings

CSRF_HEADER = "X-CSRF-Token"
CSRF_FORM_FIELD = "csrf_token"

#: Methods that cannot change state and therefore need no token.
SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

_TOKEN_BYTES = 32
_NONCE_BYTES = 16
_SEPARATOR = "."


def new_token() -> str:
    return secrets.token_urlsafe(_TOKEN_BYTES)


def tokens_match(expected: str | None, provided: str | None) -> bool:
    """Constant-time comparison that also fails closed on a missing token."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def requires_csrf(method: str, *, ambient_credentials: bool) -> bool:
    """Should this request carry a CSRF token?

    ``ambient_credentials`` is true when the request is authenticated by the
    session cookie (i.e. a browser could be made to send it automatically).
    Bearer-authenticated requests are never subject to the check.
    """
    if method.upper() in SAFE_METHODS:
        return False
    return ambient_credentials


# --------------------------------------------------- pre-session (stateless)
# The login POST happens *before* a session exists, so there is no session
# record to bind a token to. Those tokens are instead signed with the server
# secret, which makes them unforgeable by a cross-site page: a page on another
# origin can cause a cookie to be sent, but it cannot mint one the server
# accepts.

def _mac(nonce: str) -> str:
    digest = hmac.new(
        settings.secret_key.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return digest[:32]


def issue_signed_token() -> str:
    """Mint a stateless CSRF token for a request that has no session yet."""
    nonce = secrets.token_urlsafe(_NONCE_BYTES)
    return f"{nonce}{_SEPARATOR}{_mac(nonce)}"


def verify_signed_token(token: str | None) -> bool:
    if not token or _SEPARATOR not in token:
        return False
    nonce, _, signature = token.partition(_SEPARATOR)
    if not nonce or not signature:
        return False
    return hmac.compare_digest(signature, _mac(nonce))

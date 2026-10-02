"""Response security headers.

The G5 gate requires ``X-Content-Type-Options`` and a Content Security Policy.
This middleware adds both, plus the small set of related headers that cost
nothing, on **every** response -- including errors, redirects and preflight
responses produced by other layers.

Inline ``<script>`` blocks in the dashboard templates are authorised with a
per-request **nonce** rather than with ``'unsafe-inline'``. That keeps the
directive that actually governs XSS strict: an injected ``<script>`` without the
nonce is refused. See ``docs/security/SECURITY_HEADERS.md`` for the full policy
and the known third-party exceptions.
"""

from __future__ import annotations

import secrets
from typing import Any, MutableMapping

from starlette.types import ASGIApp, Message, Receive, Send

from config.settings import settings
from malguard.common.utils.logger import get_logger

logger = get_logger("security.headers")

Scope_ = MutableMapping[str, Any]

#: Third-party script/style origins the dashboard loads. **Empty as of M10.1.**
#:
#: The three entries this used to hold -- jsDelivr (Chart.js 4.4.1), the
#: Tailwind Play CDN, and Google Fonts -- are all vendored under
#: ``malguard/dashboard/static/`` now (roadmap FE-14). Chart.js is a pinned
#: local file, Tailwind is compiled to ``static/css/app.css`` by
#: ``tailwind.config.js``, and Inter is self-hosted via ``@font-face``. That is
#: what lets ``script-src`` fall to ``'self'`` and ``font-src`` to ``'self'``,
#: and it is why the dashboard renders with external network access blocked.
#:
#: Keep this empty. Adding an origin here re-opens a supply-chain path: these
#: are third-party scripts executing with the user's session, and no Subresource
#: Integrity was possible for the Play CDN or the Google Fonts stylesheet, both
#: of which serve mutable content. Prefer vendoring a pinned, hashed copy.
SCRIPT_ORIGINS: tuple[str, ...] = ()
STYLE_ORIGINS: tuple[str, ...] = ()
FONT_ORIGINS: tuple[str, ...] = ()

#: Whether ``style-src`` still needs ``'unsafe-inline'``. **False since M10.1.**
#:
#: The flag used to be ``True`` for the Tailwind Play CDN, and then stayed
#: ``True`` for the three ``style="width: N%"`` attributes in
#: ``analysis_detail.html`` whose values are computed per finding. FE-14 removed
#: the CDN; the width attributes outlived it -- and that combination was
#: silently broken. A nonce is present in ``style-src``, and per CSP a nonce
#: causes ``'unsafe-inline'`` to be *ignored*, so those three attributes were
#: refused while the page still rendered. Nothing looked broken: the bars fell
#: back to their default width (0 or 100%) and the additivity and importance
#: charts showed a value with no bar behind it. Static tests could not see it --
#: the markup was valid, the header was stricter than anyone reading the policy
#: would have guessed, and only measuring a real bar width in a real browser
#: showed the page was lying.
#:
#: The widths are per-row values, so neither a Tailwind arbitrary-value class
#: nor a safelist can express them: the build-time scanner strips the Jinja
#: expression and a safelist cannot enumerate every finding. They now ride in a
#: per-request ``<style nonce="...">`` block, which is exactly the mechanism the
#: nonce exists for. So the answer is ``False`` for the same reason
#: ``script-src`` does not need it.
#:
#: **If you add an inline style attribute to a template, this policy will refuse
#: it and the element will render unstyled.** That is the intended outcome, not a
#: regression: use a nonce'd ``<style>`` block, or add the class to
#: ``malguard/dashboard/static/css/malguard.src.css`` and rebuild ``app.css``.
STYLE_REQUIRES_UNSAFE_INLINE = False


def build_csp(nonce: str) -> str:
    """Assemble the Content-Security-Policy for one response."""
    script_src = " ".join(["'self'", f"'nonce-{nonce}'", *SCRIPT_ORIGINS])
    style_parts = ["'self'", f"'nonce-{nonce}'"]
    if STYLE_REQUIRES_UNSAFE_INLINE:
        style_parts.append("'unsafe-inline'")
    style_src = " ".join([*style_parts, *STYLE_ORIGINS])
    font_src = " ".join(["'self'", *FONT_ORIGINS])
    return "; ".join(
        [
            "default-src 'self'",
            f"script-src {script_src}",
            f"style-src {style_src}",
            f"font-src {font_src}",
            "img-src 'self' data:",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
        ]
    )


def build_headers(nonce: str) -> list[tuple[bytes, bytes]]:
    """The full header set applied to a response."""
    headers = [
        # Never let a browser second-guess a declared Content-Type; this is what
        # stops an uploaded artifact served from the API being sniffed as HTML.
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"content-security-policy", build_csp(nonce).encode("latin-1")),
        # Do not leak internal paths to third parties via the Referer.
        (b"referrer-policy", b"same-origin"),
        # MalGuard needs no camera, microphone, geolocation or payment access.
        (
            b"permissions-policy",
            b"camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
        # A cross-origin resource should never be embeddable or readable by a
        # page on another origin.
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"cross-origin-resource-policy", b"same-origin"),
    ]
    if settings.cookie_secure:
        # Only meaningful once the deployment is actually on HTTPS; sending it
        # over plain HTTP would be ignored anyway.
        headers.append(
            (
                b"strict-transport-security",
                b"max-age=31536000; includeSubDomains",
            )
        )
    return headers


def csp_nonce(request: Any) -> str:
    """Jinja helper: the current response's CSP nonce.

    Registered as a template global so inline ``<script>``/``<style>`` blocks can
    carry the same nonce the header advertises. Returns an empty string outside
    an HTTP request (a direct render in a test, say), which renders as
    ``nonce=""`` -- inert, and correctly refused by the browser.
    """
    return getattr(getattr(request, "state", None), "csp_nonce", "")


class SecurityHeadersMiddleware:
    """Adds the security headers and publishes the CSP nonce to templates."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope_, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        nonce = secrets.token_urlsafe(16)
        # Templates read this so their inline <script>/<style> blocks can carry
        # the same nonce the header advertises.
        state = scope.setdefault("state", {})
        state["csp_nonce"] = nonce
        headers = build_headers(nonce)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", []))
                present = {name.lower() for name, _ in existing}
                merged = existing + [
                    (name, value) for name, value in headers if name.lower() not in present
                ]
                message = {**message, "headers": merged}
            await send(message)

        await self.app(scope, receive, send_wrapper)

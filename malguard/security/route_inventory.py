"""Walk the real route table of the application.

FastAPI 0.140 keeps included routers as lazy ``_IncludedRouter`` wrappers
instead of flattening their routes into ``app.routes``, so a naive
``for r in app.routes`` walk silently sees nothing. This module recurses
through the wrappers and reapplies each include prefix, which is what the
policy-coverage test needs in order to prove that no endpoint is unprotected
by accident.
"""

from __future__ import annotations

from typing import Any, Iterator

from malguard.api.server import app


def _iter_routes(routes, prefix: str = "") -> Iterator[Any]:
    for route in routes:
        if type(route).__name__ == "_IncludedRouter":  # fastapi>=0.140 lazy include
            context = route.include_context
            child_prefix = prefix + (getattr(context, "prefix", "") or "")
            yield from _iter_routes(route.original_router.routes, child_prefix)
            continue
        yield route, prefix


def iter_endpoints() -> Iterator[tuple[str, str, str]]:
    """Yield ``(method, path, kind)`` for every routable endpoint.

    ``kind`` is ``"api"``, ``"dashboard"``, ``"docs"``, ``"asset"`` or
    ``"other"``; mounts (``/static``) are reported once as ``"asset"``.

    A route mounted at a bare prefix -- ``@router.get("")`` under
    ``include_router(prefix="/api/v1/analyze")`` -- carries an empty ``path``
    and its real URL is the include prefix alone. An earlier version of this
    function skipped any route whose ``path`` was falsy, on the assumption that
    only ``Mount`` objects lacked one, and so it reported neither the endpoint
    nor a missing policy rule for it: the coverage test went green against an
    endpoint that the middleware would 404. The empty path is resolved to the
    prefix here instead, and ``test_every_endpoint_is_covered`` in
    tests/integration/security/test_authorization.py is what would have caught
    it.
    """
    for route, prefix in _iter_routes(app.routes):
        path = getattr(route, "path", None)
        if path is None:
            continue
        full = prefix + path
        methods = sorted(getattr(route, "methods", None) or set())
        if not methods:
            yield ("MOUNT", full, "asset")
            continue
        for method in methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            yield (method, full, classify(full))


def classify(path: str) -> str:
    if path.startswith("/api/"):
        return "api"
    if path.startswith("/dashboard"):
        return "dashboard"
    if path.startswith(("/docs", "/redoc", "/openapi.json")):
        return "docs"
    if path.startswith(("/static", "/favicon.ico")):
        return "asset"
    return "other"


def all_endpoints() -> set[tuple[str, str]]:
    return {(method, path) for method, path, _kind in iter_endpoints() if method != "MOUNT"}

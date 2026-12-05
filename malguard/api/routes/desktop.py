"""Loopback-only control surface for the desktop host.

Mounted by ``malguard.api.server`` and reachable only from 127.0.0.1. The
desktop host generates a fresh token per launch and passes it in
``MALGUARD_DESKTOP_TOKEN``; without that variable every route here is a 404, so
an ordinary server deployment gains no new endpoint.

This is a lifecycle channel, not an authentication bypass: it cannot read or
modify analyses and it is not reachable off-host.
"""

from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, HTTPException, Request

router = APIRouter(tags=["desktop"])

_TOKEN = os.environ.get("MALGUARD_DESKTOP_TOKEN", "")
_TOKEN_HEADER = "x-malguard-desktop-token"


@router.post("/__desktop/shutdown", include_in_schema=False)
async def desktop_shutdown(request: Request) -> dict[str, str]:
    if not _TOKEN:
        raise HTTPException(status_code=404, detail="Not Found")
    supplied = request.headers.get(_TOKEN_HEADER, "")
    if not hmac.compare_digest(supplied, _TOKEN):
        raise HTTPException(status_code=403, detail="Forbidden")

    server = getattr(request.app.state, "uvicorn_server", None)
    if server is None:
        raise HTTPException(status_code=503, detail="Server handle unavailable")
    # Uvicorn leaves its serve loop, which runs the application lifespan's
    # drain (in-flight analyses, worker pool, database) before exiting.
    server.should_exit = True
    return {"status": "shutting_down"}

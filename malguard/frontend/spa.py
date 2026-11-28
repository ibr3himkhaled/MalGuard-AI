"""Serve the built React console from the existing FastAPI application.

The Jinja routes remain registered as a rollback path. Set
``MALGUARD_FRONTEND_LEGACY=1`` to skip these routes and serve the old templates
again; nothing in the analysis backend changes either way.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
_PAGE_PATHS = (
    "/login",
    "/signup",
    "/dashboard",
    "/dashboard/upload",
    "/dashboard/models",
    "/dashboard/reports",
    "/dashboard/history",
    "/dashboard/about",
    "/dashboard/analysis/{analysis_id}",
    "/dashboard/yara",
    "/dashboard/watchlist",
    "/dashboard/alerts",
    "/dashboard/feedback/evaluation",
)


def register_spa(app: FastAPI) -> bool:
    """Register same-origin SPA routes when a production build exists."""
    if os.getenv("MALGUARD_FRONTEND_LEGACY") == "1":
        return False
    index = _DIST / "index.html"
    if not index.is_file():
        return False
    document = index.read_text(encoding="utf-8")

    assets = _DIST / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="react-assets")

    async def console_page(analysis_id: str | None = None) -> HTMLResponse:
        # The client router resolves the path; the server only serves the shell.
        return HTMLResponse(content=document)

    for path in _PAGE_PATHS:
        app.add_api_route(
            path, console_page, methods=["GET"], response_class=HTMLResponse,
            include_in_schema=False,
        )
    return True

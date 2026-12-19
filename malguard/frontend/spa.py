"""Serve the built React console from the existing FastAPI application.

The Jinja routes remain registered as a rollback path. Set
``MALGUARD_FRONTEND_LEGACY=1`` to skip these routes and serve the old templates
again; nothing in the analysis backend changes either way.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles


def _dist_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)) / "frontend" / "dist"
    return Path(__file__).resolve().parents[2] / "frontend" / "dist"
_PAGE_PATHS = (
    "/login",
    "/signup",
    "/dashboard",
    "/dashboard/upload",
    "/dashboard/models",
    "/dashboard/reports",
    "/dashboard/history",
    "/dashboard/analyses",
    "/dashboard/about",
    "/dashboard/threat-intel",
    "/dashboard/attack-coverage",
    "/dashboard/attribution",
    "/dashboard/analysis/{analysis_id}",
    "/dashboard/analysis/{analysis_id}/model-explanation",
    "/dashboard/yara",
    "/dashboard/watchlist",
    "/dashboard/alerts",
    "/dashboard/feedback/evaluation",
)


def register_spa(app: FastAPI) -> bool:
    """Register same-origin SPA routes when a production build exists."""
    if os.getenv("MALGUARD_FRONTEND_LEGACY") == "1":
        return False
    dist = _dist_dir()
    index = dist / "index.html"
    if not index.is_file():
        return False
    document = index.read_text(encoding="utf-8")

    assets = dist / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="react-assets")

    async def console_page(analysis_id: str | None = None) -> HTMLResponse:
        # The client router resolves the path; the server only serves the shell.
        return HTMLResponse(content=document)

    async def finding_page(analysis_id: str, finding_id: str) -> HTMLResponse:
        # Direct refresh of a finding-evidence URL: the client router owns the
        # view, the server only serves the shell.
        return HTMLResponse(content=document)

    for path in _PAGE_PATHS:
        app.add_api_route(
            path, console_page, methods=["GET"], response_class=HTMLResponse,
            include_in_schema=False,
        )
    app.add_api_route(
        "/dashboard/analysis/{analysis_id}/findings/{finding_id}",
        finding_page,
        methods=["GET"],
        response_class=HTMLResponse,
        include_in_schema=False,
    )
    return True

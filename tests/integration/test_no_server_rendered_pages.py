"""The console is the only HTML surface, and this file keeps it that way.

Removing the Jinja layer was a one-way change: the React bundle serves every
page, and the server answers JSON. These tests fail if a server-rendered page,
a template environment or the legacy switch creeps back in, so the removal
cannot be half-undone by a later change that adds "just one" template.
"""

from __future__ import annotations

from pathlib import Path

import malguard
from fastapi.testclient import TestClient
from malguard.api.server import app
from malguard.frontend.spa import _PAGE_PATHS

PACKAGE = Path(malguard.__file__).resolve().parent
REPO = PACKAGE.parent
SHELL_ENDPOINTS = {"console_page", "finding_page"}
EXTRA_SHELL_PATH = "/dashboard/analysis/{analysis_id}/findings/{finding_id}"


def _python_sources(root: Path) -> list[Path]:
    return [p for p in root.rglob("*.py") if ".venv" not in p.parts and "node_modules" not in p.parts]


def test_no_template_directory_remains() -> None:
    assert not (PACKAGE / "dashboard" / "templates").exists()


def test_nothing_renders_a_template() -> None:
    offenders = [
        str(p.relative_to(REPO))
        for p in _python_sources(PACKAGE)
        if "Jinja2Templates" in p.read_text(encoding="utf-8", errors="ignore")
        or "TemplateResponse" in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert offenders == [], f"server-rendered templates are back in: {offenders}"


def test_the_legacy_frontend_switch_is_gone() -> None:
    offenders = [
        str(p.relative_to(REPO))
        for p in _python_sources(REPO)
        if p.name != Path(__file__).name
        and "MALGUARD_FRONTEND_LEGACY" in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert offenders == [], f"the legacy switch is referenced in: {offenders}"


def test_every_html_route_is_the_console_shell() -> None:
    html_routes = [
        route
        for route in app.routes
        if getattr(getattr(route, "endpoint", None), "__name__", "") in SHELL_ENDPOINTS
    ]
    assert html_routes, "the console shell routes are not registered"

    served = {route.path for route in html_routes}
    assert served <= set(_PAGE_PATHS) | {EXTRA_SHELL_PATH}

    # Any other /dashboard route would be a server-rendered page again.
    strays = [
        path
        for path in (getattr(route, "path", "") for route in app.routes)
        if path.startswith("/dashboard") and path not in served
    ]
    assert strays == [], f"server-rendered dashboard routes are back: {strays}"


def test_the_removed_pages_are_not_routes() -> None:
    removed = [
        "/dashboard/cases",
        "/dashboard/cases/new",
        "/dashboard/yara",
        "/dashboard/watchlist",
        "/dashboard/alerts",
        "/dashboard/feedback/evaluation",
    ]
    for path in removed:
        assert path not in _PAGE_PATHS
        assert not [route for route in app.routes if getattr(route, "path", "") == path]

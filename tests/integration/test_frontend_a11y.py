"""Accessibility contracts for the shared dashboard layout."""

from __future__ import annotations

import re
from html import escape
from html.parser import HTMLParser
from pathlib import Path

from malguard.dashboard.routes import footer_stats, templates

TEMPLATES = Path(__file__).resolve().parents[2] / "malguard" / "dashboard" / "templates"

# Task 4 owns only the shared layout markup. The full-template sweep is a
# cross-task contract fulfilled when Tasks 6 (models.html) and 7 (index.html)
# rewrite their tables; extend this test to cover all templates then.


class _InteractiveControlParser(HTMLParser):
    """Collect anchors and buttons with their visible text and attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.controls: list[dict[str, object]] = []
        self._open_controls: list[dict[str, object]] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag not in {"a", "button"}:
            return
        control: dict[str, object] = {
            "tag": tag,
            "attrs": dict(attrs),
            "text": [],
        }
        self.controls.append(control)
        self._open_controls.append(control)

    def handle_data(self, data: str) -> None:
        for control in self._open_controls:
            control["text"].append(data)  # type: ignore[union-attr]

    def handle_endtag(self, tag: str) -> None:
        if self._open_controls and self._open_controls[-1]["tag"] == tag:
            self._open_controls.pop()


def _interactive_controls(html: str) -> list[dict[str, object]]:
    parser = _InteractiveControlParser()
    parser.feed(html)
    return parser.controls


def test_base_has_a_skip_link_to_the_main_content(client) -> None:
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert '<a href="#main-content" class="mg-skip-link">' in response.text
    assert 'id="main-content"' in response.text


def test_base_nav_is_a_named_landmark(client) -> None:
    response = client.get("/dashboard")

    assert response.status_code == 200
    nav = re.search(r'<nav\b[^>]*aria-label="([^"]+)"', response.text, re.IGNORECASE)
    assert nav is not None, "the primary navigation needs an accessible name"
    assert nav.group(1) == "Primary"


def test_footer_states_facts_without_a_single_global_model(client) -> None:
    response = client.get("/dashboard")
    stats = footer_stats()

    assert response.status_code == 200
    assert f'{stats["route_count"]} format routes' in response.text
    assert f'{stats["format_count"]} format groups' in response.text
    assert not re.search(r"\bModel\s+\S+\s+v\d", response.text)
    assert not re.search(r"\b\d+(?:\.\d+)?%\s+accuracy\b", response.text, re.IGNORECASE)


def test_every_interactive_control_has_an_accessible_name(client) -> None:
    for path in (
        "/dashboard",
        "/dashboard/upload",
        "/dashboard/models",
        "/dashboard/reports",
        "/dashboard/about",
    ):
        response = client.get(path)
        assert response.status_code == 200

        for control in _interactive_controls(response.text):
            text = "".join(control["text"])  # type: ignore[arg-type]
            aria_label = control["attrs"].get("aria-label") or ""
            assert text.strip() or aria_label.strip(), (
                f"{path}: <{control['tag']}> has no accessible name"
            )


def test_table_headers_have_scope() -> None:
    for path in (TEMPLATES / "base.html", TEMPLATES / "_macros.html"):
        source = path.read_text(encoding="utf-8")
        for header in re.findall(r"<th\b[^>]*>", source, re.IGNORECASE):
            assert re.search(
                r'\bscope\s*=\s*["\'](?:col|row)["\']', header, re.IGNORECASE
            ), f"{path.name}: table header lacks scope: {header}"


def test_shared_macros_render_escaped_components() -> None:
    macro_template = TEMPLATES / "_macros.html"
    assert macro_template.exists(), "the shared macro template is missing"

    rendered = templates.env.from_string(
        """
        {% from "_macros.html" import alert, empty_state, evidence_badge,
            metric_cell, page_header, severity_chip, status_pill %}
        {{ status_pill("selected") }}
        {{ status_pill("selected", label="<em>unsafe</em>") }}
        {{ severity_chip("high", "High risk") }}
        {{ evidence_badge("A") }}
        {{ evidence_badge(none) }}
        {{ metric_cell(0.12345, "A") }}
        {{ metric_cell(7, "B") }}
        {{ metric_cell(none, "C") }}
        {{ empty_state("No records", "<unsafe>", "/dashboard", "Add record") }}
        {{ page_header("Overview", "Dashboard", "<unsafe>") }}
        {{ alert("error", "Failed", "<unsafe>") }}
        """
    ).render()

    assert '<span class="mg-pill mg-pill-selected">Selected</span>' in rendered
    assert (
        f'<span class="mg-pill mg-pill-selected">{escape("<em>unsafe</em>")}</span>'
        in rendered
    )
    assert '<span class="mg-severity mg-severity-high">High risk</span>' in rendered
    assert '<span class="mg-pill mg-pill-candidate">A</span>' in rendered
    assert '<span class="mg-pill mg-pill-candidate">unrecorded</span>' in rendered
    assert "0.1235" in rendered
    assert ">7<" in rendered
    assert "—" in rendered
    assert '<div class="mg-empty">' in rendered
    assert escape("<unsafe>") in rendered
    assert "<unsafe>" not in rendered
    assert '<header class="mg-page-header">' in rendered
    assert '<div class="mg-alert mg-alert-error" role="alert">' in rendered


class _AuthFieldParser(HTMLParser):
    """Collect rendered <input> ids and <label for> targets from auth pages."""

    def __init__(self) -> None:
        super().__init__()
        self.input_ids: list[str] = []
        self.label_for: set[str] = set()

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        attributes = dict(attrs)
        if tag == "input":
            input_id = attributes.get("id")
            if input_id:
                self.input_ids.append(input_id)
        elif tag == "label":
            target = attributes.get("for")
            if target:
                self.label_for.add(target)


def _open_first_run_signup(monkeypatch) -> None:
    """Render the open signup form instead of the closed state.

    Mirrors the empty-store approach used by
    tests/integration/test_signup_browser_confirmation.py.
    """
    from config.settings import settings
    from malguard.security.user_store import user_store

    monkeypatch.setattr(settings, "enable_first_run_setup", True)
    monkeypatch.setattr(user_store, "count", lambda: 0)


def test_auth_pages_have_labelled_fields(anonymous_client, monkeypatch) -> None:
    """Every <input> on /login and /signup has a matching <label for=...>."""
    _open_first_run_signup(monkeypatch)
    for path in ("/login", "/signup"):
        response = anonymous_client.get(path)
        assert response.status_code == 200, path
        parser = _AuthFieldParser()
        parser.feed(response.text)
        for input_id in parser.input_ids:
            assert input_id in parser.label_for, (
                f"{path}: <input id={input_id!r}> has no matching <label for>"
            )


def test_auth_banner_is_announced(anonymous_client, monkeypatch) -> None:
    """The banner container carries role="alert" so it is announced."""
    _open_first_run_signup(monkeypatch)
    for path in ("/login", "/signup"):
        response = anonymous_client.get(path)
        assert response.status_code == 200, path
        assert 'id="banner"' in response.text, f"{path}: banner container is missing"
        assert 'role="alert"' in response.text, (
            f"{path}: banner is not marked as an alert"
        )


def test_auth_pages_have_no_duplicate_script_logic(anonymous_client) -> None:
    """Rendered pages call the shared module instead of inlining auth fetches."""
    for path in ("/login", "/signup"):
        response = anonymous_client.get(path)
        assert response.status_code == 200, path
        body = response.text
        assert "fetch('/api/v1/auth/me')" not in body, f"{path}: inline /me fetch"
        assert "fetch('/api/v1/auth/login')" not in body, f"{path}: inline /login fetch"
        assert '<script src="/static/js/auth.js"' in body, (
            f"{path}: shared auth module is not loaded"
        )


def test_signup_closed_state_is_clear(anonymous_client, monkeypatch) -> None:
    """When an account exists and HTTP bootstrap is enabled, /signup is closed."""
    from config.settings import settings

    # Distinguish "an account already exists" from the independent operator
    # choice to disable first-run setup (which has its own coverage below).
    monkeypatch.setattr(settings, "enable_first_run_setup", True)
    response = anonymous_client.get("/signup")
    assert response.status_code == 200
    assert "Setup is already complete" in response.text
    assert "An administrator account exists" in response.text
    assert 'id="signup-form"' not in response.text
    assert 'type="password"' not in response.text
    assert 'href="/login"' in response.text

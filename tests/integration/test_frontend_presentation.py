"""Frontend route contracts for truthful, capability-aware presentation."""

from __future__ import annotations

import copy
import re
from html import unescape
from pathlib import Path

import pytest

from malguard.dashboard import presentation, routes
from malguard.dashboard.presentation import build_capabilities
from malguard.dashboard.routes import UPLOAD_TYPE_GROUPS, footer_stats

CAPABILITY_KEYS = {
    "formats",
    "routes",
    "algorithms",
    "other_algorithms",
    # Selection-matrix view. The React console's types.ts declares all five
    # and Models.tsx renders them, so the server contract includes them.
    "matrix",
    "matrix_algorithms",
    "legacy_baselines",
    "policy_version",
    "selection_quality",
    "app",
    "security_intelligence",
}


@pytest.fixture
def pinned_capabilities(monkeypatch):
    """Render a pinned route matrix instead of the machine's selection file.

    The three presentation contracts below cover branches a provisioned
    deployment may never exercise (an unavailable route, a selected non-family
    algorithm). Pinning the capability view keeps them deterministic without
    changing model selection and without depending on gitignored state that an
    earlier test may have rewritten.
    """

    def install(mutate):
        capabilities = copy.deepcopy(build_capabilities())
        mutate(capabilities)
        monkeypatch.setattr(routes, "build_capabilities", lambda: capabilities)
        return capabilities

    return install


def _pinned_route(template: dict, route: str, **overrides) -> dict:
    entry = copy.deepcopy(template)
    entry.update(
        {
            "route": route,
            "display": {
                **entry["display"],
                "canonical": route,
                "name": f"Pinned {route}",
            },
        }
    )
    entry.update(overrides)
    return entry


def test_footer_stats_returns_exactly_the_required_keys() -> None:
    stats = footer_stats()

    assert set(stats) == {
        "route_count",
        "format_count",
        "extension_count",
        "algorithm_family_count",
        "app_version",
    }
    for removed_key in {
        "model_name",
        "model_version",
        "test_accuracy",
        "test_accuracy_scope",
        "test_accuracy_evidence",
        "test_accuracy_withheld_reason",
    }:
        assert removed_key not in stats

    assert stats["route_count"] == 18
    assert stats["format_count"] == 10
    assert stats["extension_count"] == 37
    assert stats["algorithm_family_count"] == 3
    assert stats["app_version"] == routes.SERVICE_VERSION


def test_upload_page_context_includes_capabilities(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    assert set(response.context["capabilities"]) == CAPABILITY_KEYS
    assert "supported_types" in response.context


def test_models_page_context_consumes_build_capabilities(client) -> None:
    capabilities = build_capabilities()
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    assert response.context["route_matrix"] == capabilities["routes"]
    assert response.context["family_stats"] == capabilities["algorithms"]
    assert set(response.context["capabilities"]) == CAPABILITY_KEYS
    assert "models" in response.context
    assert "compatibility" in response.context


def test_about_page_context_includes_capabilities(client) -> None:
    response = client.get("/dashboard/about")

    assert response.status_code == 200
    assert set(response.context["capabilities"]) == CAPABILITY_KEYS
    assert "runtime" in response.context
    assert "active_model" in response.context
    assert "accuracy" in response.context


def test_upload_type_groups_re_export_still_works() -> None:
    from malguard.dashboard.routes import UPLOAD_TYPE_GROUPS as re_exported_groups

    assert re_exported_groups is presentation.UPLOAD_TYPE_GROUPS
    assert routes.UPLOAD_TYPE_GROUPS is presentation.UPLOAD_TYPE_GROUPS
    assert UPLOAD_TYPE_GROUPS


def _normalise_html(fragment: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def _capability_table_rows(html: str) -> list[list[str]]:
    tables = re.findall(r"<table\b.*?</table>", html, re.IGNORECASE | re.DOTALL)
    table = next(
        (item for item in tables if "Static analysis" in item and "ML scoring" in item),
        None,
    )
    assert table is not None, "the upload page has no capability table"

    rows: list[list[str]] = []
    for raw_row in re.findall(r"<tr\b.*?</tr>", table, re.IGNORECASE | re.DOTALL):
        cells = [
            _normalise_html(cell)
            for cell in re.findall(
                r"<(?:th|td)\b[^>]*>(.*?)</(?:th|td)>",
                raw_row,
                re.IGNORECASE | re.DOTALL,
            )
        ]
        if cells:
            rows.append(cells)
    return rows


def _format_row(rows: list[list[str]], format_entry: dict[str, object]) -> list[str]:
    label_parts = str(format_entry["label"]).split()
    matches: list[list[str]] = []
    for row in rows:
        if len(row) != 5 or row[1] not in {"Available", "Not available"}:
            continue
        first_cell_parts = row[0].split()
        if first_cell_parts[: len(label_parts)] != label_parts:
            continue
        extensions = first_cell_parts[len(label_parts) :]
        if extensions and not all(extension.startswith(".") for extension in extensions):
            continue
        matches.append(row)

    assert len(matches) == 1, f"expected one row for {format_entry['label']!r}"
    return matches[0]


def test_upload_page_lists_static_and_ml_capability_separately(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    formats = response.context["capabilities"]["formats"]
    rows = _capability_table_rows(response.text)
    assert rows[0] == ["Format", "Static analysis", "ML scoring", "Model in use", "Note"]
    assert len(rows) == len(formats) + 1, "the table must have one row per format"

    for format_entry in formats:
        row = _format_row(rows, format_entry)
        expected_static = (
            "Available" if format_entry["static_analysis"] else "Not available"
        )
        assert row[1] == expected_static
        expected_ml_label = str(format_entry["ml_state"]).replace("_", " ").title()
        assert expected_ml_label in row[2]


def test_upload_page_never_claims_ml_for_a_format_without_it(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    formats = response.context["capabilities"]["formats"]
    rows = _capability_table_rows(response.text)
    selected_model_names = {
        format_entry["ml_candidate"]
        for format_entry in formats
        if format_entry["ml_state"] == "selected" and format_entry["ml_candidate"]
    }

    for format_entry in formats:
        if format_entry["ml_state"] == "selected":
            continue
        row_text = " ".join(_format_row(rows, format_entry))
        assert not any(name in row_text for name in selected_model_names)
        assert not re.search(r"\b\d+(?:\.\d+)?\s*%", row_text)
        assert "accuracy" not in row_text.lower()


def test_upload_page_omits_retired_formats(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    for retired_name in ("RTF", "ODF", ".rtf", ".odf"):
        assert retired_name not in response.text


def test_upload_page_states_the_real_size_limit(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    max_upload_mb = response.context["max_upload_mb"]
    assert str(max_upload_mb) in response.text
    assert (
        f"var MAX_UPLOAD_BYTES = {max_upload_mb} * 1024 * 1024;" in response.text
    )


def test_upload_dropzone_is_keyboard_operable(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    drop_zone = re.search(
        r'<div\b[^>]*\bid="dropZone"[^>]*>', response.text, re.IGNORECASE
    )
    assert drop_zone is not None
    drop_zone_tag = drop_zone.group(0)
    assert 'role="button"' in drop_zone_tag
    assert 'tabindex="0"' in drop_zone_tag
    assert 'aria-describedby="dropzone-help"' in drop_zone_tag
    assert re.search(r'\baria-label="[^"]+"', drop_zone_tag)

    labels = re.findall(
        r'<label\b[^>]*\bfor="fileInput"[^>]*>', response.text, re.IGNORECASE
    )
    assert any("sr-only" not in label for label in labels), "the file label is hidden"

    assert not re.search(r"\son(?:click|keydown)\s*=", response.text, re.IGNORECASE)


def test_upload_page_has_no_dead_mode_branches(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    assert "modeOptions" not in response.text
    assert "modeHelpText" not in response.text


def test_upload_error_region_is_announced(client) -> None:
    response = client.get("/dashboard/upload")

    assert response.status_code == 200
    assert re.search(r'<[a-z][^>]*\brole="alert"[^>]*>', response.text, re.IGNORECASE)
    progress = re.search(
        r'<div\b[^>]*\bid="progressSection"[^>]*>', response.text, re.IGNORECASE
    )
    assert progress is not None
    assert 'role="status"' in progress.group(0)
    assert 'aria-live="polite"' in progress.group(0)


def _element_with_attribute(
    html: str, tag: str, attribute: str, value: str
) -> str | None:
    pattern = re.compile(
        rf"<{tag}\b[^>]*\b{re.escape(attribute)}=[\"']{re.escape(value)}[\"'][^>]*>"
        rf".*?</{tag}>",
        re.IGNORECASE | re.DOTALL,
    )
    match = pattern.search(html)
    return match.group(0) if match else None


def _heading_texts(html: str, level: str) -> list[str]:
    return [
        _normalise_html(heading)
        for heading in re.findall(
            rf"<{level}\b[^>]*>(.*?)</{level}>", html, re.IGNORECASE | re.DOTALL
        )
    ]


def test_models_page_shows_exactly_three_family_cards(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    assert _heading_texts(response.text, "h3") == [
        "Random Forest",
        "XGBoost",
        "LightGBM",
    ]
    assert "Logistic Regression" not in _heading_texts(response.text, "h3")


def test_models_page_marks_the_recorded_selection(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    for entry in response.context["route_matrix"]:
        row = _element_with_attribute(response.text, "tr", "data-route", entry["route"])
        assert row is not None
        if entry["selected_candidate"]:
            assert entry["selected_candidate"] in row
            # The route pill carries the recorded status: "active" for a
            # quality-pass selection, "degraded" when the FPR gate demoted it.
            assert f'mg-pill-{entry["selection_status"]}' in row
            assert "Selection policy:" in row
            assert "Selected at:" in row
            if entry["selection_policy_version"]:
                assert entry["selection_policy_version"] in row
            if entry["selected_at"]:
                assert entry["selected_at"] in row
        else:
            assert "mg-pill-unavailable" in row
            assert "Selection provenance: no selection recorded." in row


def test_models_page_marks_no_other_candidate_as_selected(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    candidate_rows = re.findall(
        r"<tr\b[^>]*\bdata-candidate-id=[\"'][^\"']+[\"'][^>]*>.*?</tr>",
        response.text,
        re.IGNORECASE | re.DOTALL,
    )
    selected_rows = [row for row in candidate_rows if "mg-pill-selected" in row]
    selected_routes = [
        entry
        for entry in response.context["route_matrix"]
        if entry["selected_candidate_id"]
    ]

    assert len(selected_rows) == len(selected_routes)
    assert all(row.count("mg-pill-selected") == 1 for row in selected_rows)
    for entry in response.context["route_matrix"]:
        route_candidates = [
            candidate
            for candidate in entry["candidates"]
            if candidate["candidate_id"] != entry["selected_candidate_id"]
        ]
        for candidate in route_candidates:
            row = _element_with_attribute(
                response.text, "tr", "data-candidate-id", candidate["candidate_id"]
            )
            assert row is not None
            assert "mg-pill-selected" not in row


def test_models_page_uses_native_details_for_comparison(client) -> None:
    response = client.get("/dashboard/models")
    template_source = (
        Path(__file__).resolve().parents[2]
        / "malguard"
        / "dashboard"
        / "templates"
        / "models.html"
    ).read_text(encoding="utf-8")

    assert response.status_code == 200
    assert "<details" in response.text
    assert "<summary" in response.text
    assert "onclick=" not in response.text
    assert "<script" not in template_source


def test_models_page_shows_unavailable_routes_explicitly(
    client, pinned_capabilities
) -> None:
    def add_unavailable(capabilities: dict) -> None:
        template = next(
            entry for entry in capabilities["routes"] if entry["route"] == "rar"
        )
        entry = _pinned_route(
            template,
            "pinned_unavailable",
            selected_candidate=None,
            selected_candidate_id="",
            version=None,
            algorithm=None,
            evidence_class=None,
            selection_status="unavailable",
            selection_tier=None,
            enforcement_mode=None,
            selection_reason=(
                "pinned: no candidate has trustworthy evaluation evidence"
            ),
            quality_gate_failures=[],
            comparison_status=None,
            eligible_count=0,
            selected_at=None,
            selection_policy_version=None,
            candidates=[
                {
                    **candidate,
                    "display_status": "insufficient_evidence",
                    "ineligible_reason": "pinned: held-out evidence below the floor",
                }
                for candidate in template["candidates"]
            ],
        )
        capabilities["routes"] = [*capabilities["routes"], entry]

    pinned_capabilities(add_unavailable)
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    unavailable = [
        entry
        for entry in response.context["route_matrix"]
        if entry["selection_status"] == "unavailable"
    ]
    pinned = [e for e in unavailable if e["route"] == "pinned_unavailable"]
    assert len(pinned) == 1
    entry = pinned[0]
    row = _element_with_attribute(response.text, "tr", "data-route", entry["route"])
    assert row is not None
    assert "mg-pill-unavailable" in row
    assert entry["selection_reason"] in row
    assert row.strip()
    for candidate in entry["candidates"]:
        assert candidate["ineligible_reason"] in row


def test_models_page_has_no_pooled_metrics(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    family_section = _element_with_attribute(
        response.text, "section", "data-section", "families"
    )
    assert family_section is not None
    assert not re.search(r"\baccuracy\b", family_section, re.IGNORECASE)
    assert not re.search(r"\b\d+\.\d{3,}\b", family_section)
    assert "pooled" not in family_section.lower()

    candidate_rows = re.findall(
        r"<tr\b[^>]*\bdata-candidate-id=[\"'][^\"']+[\"'][^>]*>.*?</tr>",
        response.text,
        re.IGNORECASE | re.DOTALL,
    )
    if not candidate_rows:
        # Clean checkout with no serving candidates: no pooled metrics must appear.
        assert "mg-metric" not in family_section
        return
    for row in candidate_rows:
        metric_cells = re.findall(
            r"<td\b[^>]*>(.*?)</td>", row, re.IGNORECASE | re.DOTALL
        )
        assert len(metric_cells) == 8
        assert all("mg-metric" in cell for cell in metric_cells[2:6])

    route_rows = re.findall(
        r"<tr\b[^>]*\bdata-route=[\"'][^\"']+[\"'][^>]*>.*?</tr>",
        response.text,
        re.IGNORECASE | re.DOTALL,
    )
    assert route_rows
    assert all("mg-metric" not in row for row in route_rows)

    for route in response.context["route_matrix"]:
        comparison = _element_with_attribute(
            response.text,
            "details",
            "data-kind",
            f"comparison-{route['route']}",
        )
        assert comparison is not None
        for candidate in route["candidates"]:
            metrics = candidate["validation_metrics"]
            for key in ("accuracy", "f1", "mcc", "roc_auc"):
                if metrics.get(key) is not None:
                    rendered = f"{float(metrics[key]):.4f}"
                    assert rendered in comparison
                    assert rendered not in family_section

    outside_candidate_rows = re.sub(
        r"<tr\b[^>]*\bdata-candidate-id=[\"'][^\"']+[\"'][^>]*>.*?</tr>",
        "",
        response.text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    route_reasons = " ".join(
        route["selection_reason"] for route in response.context["route_matrix"]
    )
    for route in response.context["route_matrix"]:
        for candidate in route["candidates"]:
            metrics = candidate["validation_metrics"]
            for key in ("accuracy", "f1", "mcc", "roc_auc"):
                if metrics.get(key) is not None:
                    rendered = f"{float(metrics[key]):.4f}"
                    if rendered in route_reasons:
                        continue
                    assert rendered not in outside_candidate_rows


def test_models_page_separates_version_history(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    for entry in response.context["route_matrix"]:
        comparison = _element_with_attribute(
            response.text,
            "details",
            "data-kind",
            f"comparison-{entry['route']}",
        )
        history = _element_with_attribute(
            response.text,
            "details",
            "data-kind",
            f"history-{entry['route']}",
        )
        assert comparison is not None
        assert history is not None
        assert comparison != history
        assert "Version history" in history
        for candidate in entry["candidates"]:
            if candidate["candidate_id"] == entry["selected_candidate_id"]:
                assert candidate["candidate_id"] not in history


def test_retired_candidates_have_no_activate_action(client) -> None:
    response = client.get("/dashboard/models")

    assert response.status_code == 200
    assert "Activate" not in response.text
    assert "<form" not in response.text


def test_models_page_shows_other_algorithms_transparently(
    client, pinned_capabilities
) -> None:
    def add_non_family_selection(capabilities: dict) -> None:
        template = next(
            entry for entry in capabilities["routes"] if entry["route"] == "rar"
        )
        pinned = _pinned_route(
            template,
            "pinned_report_only",
            enforcement_mode="report_only",
            selection_status="selected",
        )
        capabilities["routes"] = [*capabilities["routes"], pinned]
        capabilities["other_algorithms"] = {
            "Logistic_Regression": {
                "selected": 1,
                "candidate_count": 8,
                "routes": ["pinned_report_only"],
            }
        }

    pinned_capabilities(add_non_family_selection)
    response = client.get("/dashboard/models")
    other_algorithms = response.context["capabilities"]["other_algorithms"]

    assert response.status_code == 200
    assert other_algorithms
    for algorithm, values in other_algorithms.items():
        block = _element_with_attribute(
            response.text, "article", "data-other-algorithm", algorithm
        )
        assert block is not None
        assert algorithm.replace("_", " ") in block
        assert str(values["candidate_count"]) in block
        for route in values["routes"]:
            assert route in block
        normalized = _normalise_html(block)
        assert "not one of the three advertised families" in normalized
        assert "report-only" in normalized
        assert "not enforced" in normalized


def test_models_page_does_not_select_by_name_or_position(client) -> None:
    response = client.get("/dashboard/models")
    rar = next(
        entry
        for entry in response.context["route_matrix"]
        if entry["route"] == "rar"
    )

    assert response.status_code == 200
    if not rar["selected_candidate_id"]:
        pytest.skip("RAR route unavailable in this checkout; selection order is N/A")
    assert rar["selected_candidate_id"]
    selected = next(
        candidate
        for candidate in rar["candidates"]
        if candidate["candidate_id"] == rar["selected_candidate_id"]
    )
    # The automatic winner comes from ranking, not from the legacy name or
    # list position: the legacy Logistic Regression baseline is visible but
    # never marked selected.
    assert selected["algorithm"] in {"Random Forest", "XGBoost", "LightGBM"}
    legacy = [
        candidate
        for candidate in rar["candidates"]
        if candidate["algorithm"] == "Logistic_Regression"
    ]
    assert legacy
    assert all(candidate["display_status"] != "selected" for candidate in legacy)
    assert all(
        candidate["candidate_id"] != rar["selected_candidate_id"]
        for candidate in legacy
    )

    for candidate in rar["candidates"]:
        row = _element_with_attribute(
            response.text, "tr", "data-candidate-id", candidate["candidate_id"]
        )
        assert row is not None
        if candidate["candidate_id"] == rar["selected_candidate_id"]:
            assert "mg-pill-selected" in row
        else:
            assert "mg-pill-selected" not in row

    route_row = _element_with_attribute(response.text, "tr", "data-route", "rar")
    assert route_row is not None
    assert rar["version"] in route_row
    assert rar["algorithm"] in route_row
    for candidate in legacy:
        assert candidate["version"] not in route_row


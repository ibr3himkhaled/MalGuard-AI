"""Contract tests for the dashboard's single capability view."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json

import pytest

from malguard.common.constants import ALL_EXTENSIONS
from malguard.dashboard.presentation import _format_note, build_capabilities, display_candidate_name
from malguard.ml.model_selection import ModelSelectionManager

PRIMARY_FAMILIES = {"Random Forest", "XGBoost", "LightGBM"}
ML_STATES = {
    "selected",
    "eligible",
    "candidate",
    "historical",
    "retired",
    "dedicated",
    "partial",
    "insufficient_evidence",
    "incompatible",
    "unavailable",
}


@pytest.fixture(scope="module")
def capabilities() -> dict:
    return build_capabilities()


def test_every_accepted_extension_appears_in_exactly_one_format_group(
    capabilities: dict,
) -> None:
    extensions = [
        extension
        for entry in capabilities["formats"]
        for extension in entry["extensions"]
    ]
    assert len(extensions) == len(set(extensions))
    assert set(extensions) == ALL_EXTENSIONS


def test_format_entries_expose_static_analysis_and_ml_state_separately(
    capabilities: dict,
) -> None:
    for entry in capabilities["formats"]:
        assert set(entry) == {
            "id",
            "label",
            "category",
            "extensions",
            "static_analysis",
            "ml_route",
            "ml_route_summaries",
            "ml_state",
            "ml_candidate",
            "ml_algorithm",
            "ml_version",
            "evidence_class",
            "enforcement_mode",
            "effective_enforcement_mode",
            "enforcement_eligible",
            "enforcement_reason",
            "experimental",
            "note",
        }
        assert isinstance(entry["static_analysis"], bool)
        assert entry["ml_state"] in ML_STATES


def test_routes_match_the_selection_manager(capabilities: dict) -> None:
    manager = ModelSelectionManager()
    # The inventory is discovered dynamically: the hardcoded production routes
    # are the floor, and sidecars add any further registry routes.
    assert [entry["route"] for entry in capabilities["routes"]] == list(
        manager.discover_routes()
    )

    for entry in capabilities["routes"]:
        assert set(entry) == {
            "route",
            "file_type",
            "selected_candidate",
            "selected_candidate_id",
            "version",
            "algorithm",
            "evidence_class",
            "selection_status",
            "selection_tier",
            "quality_gate_failures",
            "comparison_status",
            "enforcement_mode",
            "effective_enforcement_mode",
            "enforcement_eligible",
            "enforcement_reason",
            "candidate_count",
            "eligible_count",
            "selection_reason",
            "selection_policy_version",
            "selected_at",
            "candidates",
            "display",
        }
        for candidate in entry["candidates"]:
            assert set(candidate) == {
                "candidate_id",
                "label",
                "name",
                "version",
                "algorithm",
                "evidence_class",
                "eligible",
                "is_active",
                "validation_metrics",
                "ineligible_reason",
                "report_only",
                "status",
                "experimental",
                "display_status",
            }

        route_selection = manager.evaluate_candidates(entry["route"])
        selection = route_selection.selection
        expected_selected = (
            display_candidate_name(selection.selected_candidate)
            if selection
            else None
        )
        assert entry["selected_candidate"] == expected_selected
        assert entry["version"] == (selection.version if selection else None)
        assert entry["algorithm"] == (selection.algorithm if selection else None)
        assert entry["evidence_class"] == (
            selection.evidence_class if selection else None
        )
        assert entry["enforcement_mode"] == (
            selection.enforcement_mode if selection else None
        )


def test_no_route_is_selected_by_list_position(capabilities: dict) -> None:
    for entry in capabilities["routes"]:
        selected = [
            candidate
            for candidate in entry["candidates"]
            if candidate["display_status"] == "selected"
        ]
        if entry["selected_candidate"] is None:
            assert selected == []
            continue

        assert len(selected) == 1
        assert selected[0]["candidate_id"] == entry["selected_candidate_id"]
        assert all(
            candidate["candidate_id"] != entry["selected_candidate_id"]
            for candidate in entry["candidates"]
            if candidate is not selected[0]
        )

    rar = next(entry for entry in capabilities["routes"] if entry["route"] == "rar")
    # A legacy baseline may be present for comparison, but it is not required
    # in the slim runtime bundle and must never become the selected candidate.
    legacy = [
        candidate for candidate in rar["candidates"]
        if candidate["algorithm"] == "Logistic_Regression"
    ]
    assert all(c["display_status"] != "selected" for c in legacy)
    selected = next(
        candidate for candidate in rar["candidates"]
        if candidate["candidate_id"] == rar["selected_candidate_id"]
    )
    assert selected["algorithm"] in PRIMARY_FAMILIES
    assert selected["display_status"] == "selected"


def test_candidate_ids_are_unique_within_a_route(capabilities: dict) -> None:
    for entry in capabilities["routes"]:
        candidate_ids = [candidate["candidate_id"] for candidate in entry["candidates"]]
        assert len(candidate_ids) == len(set(candidate_ids))


def test_selected_candidate_id_matches_the_manager_record(capabilities: dict) -> None:
    manager = ModelSelectionManager()
    for entry in capabilities["routes"]:
        selection = manager.evaluate_candidates(entry["route"]).selection
        expected = (
            f"{selection.selected_candidate}@{selection.version}"
            if selection
            else ""
        )
        assert entry["selected_candidate_id"] == expected


def test_algorithms_has_exactly_three_families(capabilities: dict) -> None:
    assert set(capabilities["algorithms"]) == PRIMARY_FAMILIES
    for values in capabilities["algorithms"].values():
        assert set(values) == {"selected", "compatible", "validated", "candidate_count"}
        assert all(isinstance(value, int) for value in values.values())


def test_family_counts_are_the_matrix_counts_not_a_second_recount(
    capabilities: dict,
) -> None:
    matrix = capabilities["matrix_algorithms"]
    for family, values in capabilities["algorithms"].items():
        row = matrix[family]
        assert values == {
            "selected": row["selected_routes"],
            "compatible": row["compatible_routes"],
            "validated": row["validated_routes"],
            "candidate_count": row["candidate_records"],
        }


def test_non_family_algorithms_are_surfaced_not_hidden(capabilities: dict) -> None:
    candidate_algorithms = {
        candidate["algorithm"]
        for entry in capabilities["routes"]
        for candidate in entry["candidates"]
    }
    assert candidate_algorithms <= PRIMARY_FAMILIES | set(
        capabilities["other_algorithms"]
    )
    assert not (PRIMARY_FAMILIES & set(capabilities["other_algorithms"]))


def test_other_algorithms_records_the_selected_routes(capabilities: dict) -> None:
    for algorithm, values in capabilities["other_algorithms"].items():
        assert set(values) == {"selected", "candidate_count", "routes"}
        selected_routes = [
            entry["route"]
            for entry in capabilities["routes"]
            if entry["algorithm"] == algorithm
        ]
        assert values["selected"] == len(selected_routes)
        assert values["routes"] == selected_routes
        assert values["candidate_count"] == sum(
            candidate["algorithm"] == algorithm
            for entry in capabilities["routes"]
            for candidate in entry["candidates"]
        )


def test_format_ml_state_reflects_the_route_selection(capabilities: dict) -> None:
    routes = {entry["route"]: entry for entry in capabilities["routes"]}
    for entry in capabilities["formats"]:
        summaries = entry["ml_route_summaries"]
        if len(summaries) > 1:
            selected = [
                summary for summary in summaries if summary["selected_candidate"]
            ]
            assert entry["ml_route"] is None
            if len(selected) == len(summaries):
                assert entry["ml_state"] == "selected"
            elif selected:
                assert entry["ml_state"] != "selected"
            continue

        route = routes.get(entry["ml_route"])
        if route and route["selected_candidate"] is not None:
            assert entry["ml_state"] == "selected"
            assert entry["ml_candidate"] == route["selected_candidate"]
        elif route and route["eligible_count"] == 0:
            assert entry["ml_state"] != "selected"


def test_format_summaries_include_every_route_for_their_file_type(
    capabilities: dict,
) -> None:
    for entry in capabilities["formats"]:
        summaries = entry["ml_route_summaries"]
        if not summaries:
            continue
        file_type = summaries[0]["file_type"]
        expected = {
            route["route"]
            for route in capabilities["routes"]
            if route["file_type"] == file_type
        }
        assert {summary["route"] for summary in summaries} == expected
        assert all(summary["file_type"] == file_type for summary in summaries)


def test_capabilities_are_json_serialisable(capabilities: dict) -> None:
    assert set(capabilities) == {
        "formats",
        "routes",
        "algorithms",
        "other_algorithms",
        "matrix",
        "matrix_algorithms",
        "legacy_baselines",
        "policy_version",
        "app",
        "security_intelligence",
        "selection_quality",
    }
    json.dumps(capabilities)


def test_selection_quality_is_derived_and_covers_every_route(capabilities: dict) -> None:
    quality = capabilities["selection_quality"]
    assert set(quality) == {
        "quality_approved",
        "provisional",
        "insufficient_evidence",
        "with_problems",
        "total",
    }
    assert quality["total"] == len(capabilities["routes"]) == 20
    assert all(isinstance(value, int) and value >= 0 for value in quality.values())


def test_every_route_has_presentation_metadata_without_renaming(
    capabilities: dict,
) -> None:
    for route in capabilities["routes"]:
        assert route["display"]["canonical"] == route["route"]
        assert route["display"]["name"]
        assert route["display"]["file_types"]
        assert route["display"]["family"]
    assert len({r["route"] for r in capabilities["routes"]}) == 20


def test_candidate_note_only_claims_report_only_when_applicable() -> None:
    assert "report-only" in _format_note(
        "candidate", None, None, report_only=True
    )
    assert "report-only" not in _format_note(
        "candidate", None, None, report_only=False
    )

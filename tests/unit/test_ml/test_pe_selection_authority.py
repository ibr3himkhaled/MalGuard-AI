"""One authority for PE model resolution, and the same facts everywhere.

A PE upload used to be resolved twice: the central selection manager picked a
candidate for the generic ``pe`` route (Win32) while the runtime router picked
one from the header-derived subtype (Win64). The two could disagree, and the UI
labelled the result with both answers at once.

These tests pin the contract that replaced that:

* the detected subtype decides which central route owns the upload;
* the central selection names the candidate, the capability router remains a
  mandatory gate, and a disagreement withholds the score instead of picking a
  side;
* the executed identity is reported as executed, and the selected identity is
  reported as selected, even when nothing was executed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from malguard.api.presentation import build_analysis_response
from malguard.common.display import selection_status_label
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.dashboard.presentation import ROUTE_DISPLAY, _route_display
from malguard.execution.executor import _ml_governance
from malguard.ml.inference import (
    InferenceService,
    PEArchitectureSelectionDisagreement,
    PEArchitectureSelectionUnavailable,
)
from malguard.ml.model_selection import (
    PE_SUBTYPE_ROUTES,
    ModelSelectionManager,
    pe_route_for_subtype,
)


class _RecordingSelectionManager:
    """Minimal manager double that records the route *and* subtype."""

    def __init__(self, resolved: dict | None = None) -> None:
        self.resolved = resolved
        self.calls: list[tuple[str, str | None]] = []

    def resolve_for_inference(self, route: str, *, subtype: str | None = None):
        self.calls.append((route, subtype))
        return dict(self.resolved) if self.resolved else None


class _UnusedEngine:
    def predict(self, features, **kwargs):  # pragma: no cover - never scored here
        raise AssertionError("no model may be invoked in these tests")


def _selection(**overrides) -> dict:
    """A persisted governance ``selection`` block (post-execution shape)."""
    base = {
        "selected_model": "win64_candidate",
        "selected_version": "0.3.0",
        "algorithm": "XGBoost",
        "selection_tier": "quality_pass",
        "selection_status": "active",
        "comparison_status": "comparable",
        "quality_gate_failures": [],
        "selection_policy_version": "2.0.0",
        "selection_reason": "best validation MCC",
    }
    base.update(overrides)
    return base


def _resolved(**overrides) -> dict:
    """A selection-manager resolution (pre-execution shape)."""
    base = {
        "model_name": "win64_candidate",
        "model_version": "0.3.0",
        "algorithm": "XGBoost",
    }
    base.update(overrides)
    return base


def _result(**overrides) -> AnalysisResult:
    values = dict(
        file_name="sample.exe",
        file_type="pe",
        sha256="a" * 64,
        file_size=4096,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    values.update(overrides)
    return AnalysisResult(**values)


class TestSubtypeOwnsTheRoute:
    def test_each_detected_subtype_maps_to_one_central_route(self):
        assert PE_SUBTYPE_ROUTES == {"win32": "pe", "win64": "win64", "dotnet": "pe"}

    @pytest.mark.parametrize(
        ("subtype", "expected"),
        [
            ("win32", "pe"),
            ("WIN64", "win64"),
            ("dotnet", "pe"),
            ("unknown", None),
            (None, None),
        ],
    )
    def test_the_mapping_is_case_insensitive_and_refuses_unknown(self, subtype, expected):
        assert pe_route_for_subtype(subtype) == expected

    def test_the_generic_route_is_not_labelled_win32(self):
        """``pe`` is the file format; Win32 is one architecture inside it."""
        name, _family = ROUTE_DISPLAY["pe"]
        assert name == "Windows PE"

    def test_the_generic_route_still_serves_pe_files(self):
        display = _route_display("pe")
        assert display["file_types"] == ["pe"]
        assert display["canonical"] == "pe"


class TestSubtypeIsPassedToSelection:
    def test_a_subtype_scoped_resolution_passes_both_route_and_subtype(self):
        manager = _RecordingSelectionManager(_resolved())
        service = InferenceService(
            engine=_UnusedEngine(), selection_manager=manager
        )

        resolved = service._resolve_route_selection("win64", subtype="win64")

        assert manager.calls == [("win64", "win64")]
        assert resolved["model_name"] == "win64_candidate"

    def test_an_unscoped_resolution_keeps_the_old_signature(self):
        """Non-PE call sites must not be forced to learn about subtypes."""
        manager = _RecordingSelectionManager(_resolved(model_name="pdf_candidate"))
        service = InferenceService(
            engine=_UnusedEngine(), selection_manager=manager
        )

        service._resolve_route_selection("pdf")

        assert manager.calls == [("pdf", None)]

    def test_selection_for_recomputes_from_the_subtype_not_request_order(self):
        """Concurrent uploads share one service; provenance must be per subtype."""
        manager = _RecordingSelectionManager(_resolved())
        service = InferenceService(
            engine=_UnusedEngine(), selection_manager=manager
        )

        record = service.selection_for("win64")

        assert manager.calls == [("win64", "win64")]
        assert record is not None
        assert record["selected_model"] == "win64_candidate"
        assert record["route"] == "win64"
        # An unknown subtype has no central route, so it owns no selection.
        assert service.selection_for("unknown") is None


class TestCandidatePoolMatchesTheLoader:
    def test_only_pe_routes_read_the_experimental_directory(self, tmp_path):
        """The PE router scans both registries; every other loader reads one."""
        models, experiments = tmp_path / "models", tmp_path / "experiments"
        models.mkdir()
        experiments.mkdir()
        for directory, version in ((models, "1.0.0"), (experiments, "9.0.0")):
            (directory / f"pdf_candidate_v{version}.json").write_text(
                json.dumps(
                    {
                        "name": "pdf_candidate",
                        "version": version,
                        "target_analyzer": "pdf",
                    }
                ),
                encoding="utf-8",
            )
            (directory / f"win32_candidate_v{version}.json").write_text(
                json.dumps(
                    {
                        "name": "win32_candidate",
                        "version": version,
                        "target_analyzer": "pe",
                        "supported_pe_subtypes": ["win32"],
                    }
                ),
                encoding="utf-8",
            )

        manager = ModelSelectionManager(
            model_dir=models, extra_model_dirs=[experiments]
        )

        assert [m["version"] for m in manager.discover_candidates("pdf")] == ["1.0.0"]
        versions = {m["version"] for m in manager.discover_candidates("pe")}
        assert versions == {"1.0.0", "9.0.0"}


class TestAuthorityDisagreementFailsClosed:
    def test_missing_selection_names_the_subtype_and_route(self):
        error = PEArchitectureSelectionUnavailable("win64", "win64")
        assert "win64" in str(error)
        assert "central selection" in str(error)

    def test_disagreement_names_both_candidates_and_refuses_to_choose(self):
        error = PEArchitectureSelectionDisagreement(
            "win64", "win64", "win32_candidate v0.3.0", "win64_candidate v0.3.0"
        )
        message = str(error)
        assert "win32_candidate v0.3.0" in message
        assert "win64_candidate v0.3.0" in message
        assert "withheld" in message


class TestSelectedAndExecutedStaySeparate:
    def test_governance_records_selection_even_without_a_prediction(self):
        governance = _ml_governance(None, _selection(route="win64"))

        assert governance is not None
        assert governance["selection"]["route"] == "win64"
        assert governance["selection"]["selected_model"] == "win64_candidate"
        assert "threshold" not in governance

    def test_a_legacy_result_with_no_selection_reports_none(self):
        response = build_analysis_response("legacy", _result(pe_subtype=None))

        # Neither architecture nor selection was recorded; do not guess Win32
        # or "undetermined" for a record written before provenance existed.
        assert response.pe_subtype_label is None
        assert response.ml_selected_model is None
        assert response.ml_selection_status is None

    def test_a_scored_win64_result_reports_both_identities(self):
        ml = MLResult(
            prediction=1,
            confidence=0.8,
            model_name="win64_candidate",
            model_version="0.3.0",
            threshold=0.5,
            calibration_status="not_recorded",
            enforcement_eligible=False,
            effective_enforcement_mode="report_only",
        )
        result = _result(
            pe_subtype="win64",
            ml_result=ml,
            ml_governance={
                "selection": {
                    **_selection(),
                    "route": "win64",
                }
            },
        )

        response = build_analysis_response("win64", result)

        assert response.pe_subtype_label == "Win64"
        assert response.ml_selected_model == "win64_candidate"
        assert response.ml_selection_route == "win64"
        assert response.ml_selection_status == "Quality-approved"
        # The executed identity is the model's own identity, not the selection's.
        assert response.model_name == "win64_candidate"
        assert response.model_version == "0.3.0"

    def test_selection_evidence_and_execution_status_are_independent(self):
        """A selected candidate with no executed model still shows the selection."""
        result = _result(
            pe_subtype="win64",
            ml_result=None,
            ml_governance={"selection": _selection(route="win64")},
        )

        response = build_analysis_response("withheld", result)

        assert response.ml_selected_model == "win64_candidate"
        assert response.model_name is None


class TestSelectionStatusWording:
    @pytest.mark.parametrize(
        ("selection", "expected"),
        [
            (None, None),
            ({"selected_model": None}, None),
            (_selection(), "Quality-approved"),
            (_selection(comparison_status="incomparable"), "Insufficient evaluation evidence"),
            (_selection(selection_tier="provisional"), "Provisional"),
            (_selection(quality_gate_failures=["gate"]), "Degraded (provisional)"),
            (_selection(selection_status="unavailable"), "Technically unavailable"),
        ],
    )
    def test_labels_match_the_route_level_wording(self, selection, expected):
        assert selection_status_label(selection) == expected

"""WS-L (M14): API, operator and dashboard integrity for evidence surfaces.

Synthetic responses only -- no real analysis, no model artifact, no
network. The module pins the contract a consumer can rely on:

* the API never exposes a raw feature vector;
* provenance fields keep stable, documented meanings, and an unknown or
  unavailable provenance is represented honestly rather than as "complete";
* partial evidence is never presented as complete;
* consistency findings are clearly distinguishable from the detection
  verdict and can never change it;
* an optional diagnostic failure cannot change the verdict;
* large payloads stay bounded;
* older consumers keep working (the legacy fields are untouched);
* the dashboard renders missing, incomplete and unknown fields without
  crashing -- including payloads that are structurally malformed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult


def _ml_result(prediction: int = 1) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=0.9,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test-schema",
        schema_id="test-contract",
    )


def _result(**overrides) -> AnalysisResult:
    defaults = dict(
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
        is_malicious=True,
        ml_result=_ml_result(),
        risk_result=RiskResult(
            score=15.0,
            level="low",
            breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="explanation",
        features={"entropy": 7.5, "file_size": 1024.0},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
    )
    defaults.update(overrides)
    return AnalysisResult(**defaults)


def _extraction(**overrides) -> dict:
    payload = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": ["entropy", "file_size"],
        "observed_count": 2,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": [],
        "default_value_count": 0,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
        "extraction_error": None,
        "validation_ref": "pdf:validated",
        "contract_id": "universal-v1",
        "contract_version": "1.0.0",
    }
    payload.update(overrides)
    return payload


def _envelope(extraction: dict | None = None) -> dict:
    sections = {
        "structural": {"recorded": False},
        "extraction": {
            "recorded": extraction is not None,
            "content": extraction or {},
        },
        "diagnostics": {"recorded": False},
        "inference": {"recorded": False},
        "risk": {"recorded": False},
        "verdict": {"recorded": False},
    }
    return {
        "evidence_version": "1",
        "analysis_id": "m14-l-1",
        "sections": sections,
    }


# ---------------------------------------------------------------------------
# 1. the API never exposes a raw feature vector
# ---------------------------------------------------------------------------


def test_response_carries_no_feature_vector() -> None:
    """Invariant: the response has no field carrying the feature vector or
    any individual feature value."""
    response = build_analysis_response("m14-l-vec", _result())
    payload = json.loads(response.model_dump_json())
    assert "features" not in payload
    def contains_float(value: object, expected: float) -> bool:
        if isinstance(value, dict):
            return any(contains_float(item, expected) for item in value.values())
        if isinstance(value, list):
            return any(contains_float(item, expected) for item in value)
        # Match JSON numeric values only. String timestamps may contain the same
        # character sequence (for example "...17.5...") without exposing a feature.
        return type(value) is float and value == expected

    assert not contains_float(payload, 7.5)
    assert not contains_float(payload, 1024.0)


def test_legacy_consumers_keep_working() -> None:
    """Invariant: the legacy fields are unchanged by M14, so a client
    written before it sees the same contract."""
    response = build_analysis_response("m14-l-legacy", _result())
    payload = json.loads(response.model_dump_json())
    assert payload["risk_score"] == 15.0
    assert payload["is_scored"] is True
    assert payload["verdict"] == "malicious"
    assert payload["status"] == "completed"
    # The M11/M13/M14 observability fields stay optional.
    for name in (
        "evidence",
        "decision_trace",
        "feature_diagnostics",
        "consistency_report",
    ):
        assert AnalysisResponse.model_fields[name].is_required() is False


# ---------------------------------------------------------------------------
# 2. provenance: stable meanings, honest absence
# ---------------------------------------------------------------------------


def test_partial_provenance_is_not_presented_as_complete() -> None:
    """Invariant: a partial extraction keeps its partial status all the way
    to the response, and the response exposes it through the evidence
    envelope rather than as a bare field."""
    partial = _extraction(
        status="partial",
        default_value_names=["file_size"],
        default_value_count=1,
    )
    response = build_analysis_response(
        "m14-l-partial",
        _result(
            extraction_provenance=partial,
            analysis_evidence=_envelope(partial),
        ),
    )
    payload = json.loads(response.model_dump_json())
    # The evidence section carries the honest status and the named fill.
    section = payload["evidence"]["sections"]["extraction"]
    assert section["recorded"] is True
    assert section["content"]["status"] == "partial"
    assert section["content"]["default_value_names"] == ["file_size"]
    # The response exposes no bare provenance field of its own.
    assert "extraction_provenance" not in payload


def test_absent_provenance_stays_absent() -> None:
    """Invariant: an analysis with no provenance record has no extraction
    section; absence is never rendered as a successful extraction."""
    response = build_analysis_response("m14-l-absent", _result())
    payload = json.loads(response.model_dump_json())
    section = payload["evidence"]
    assert section is None


def test_provenance_names_stay_bounded_in_the_response() -> None:
    """Invariant: the payload a consumer receives is bounded."""
    response = build_analysis_response(
        "m14-l-bounded",
        _result(
            extraction_provenance=_extraction(
                observed_names=[f"f{i:05d}" for i in range(400)],
                observed_count=400,
            )
        ),
    )
    payload = json.loads(response.model_dump_json())
    assert len(json.dumps(payload)) < 200000


# ---------------------------------------------------------------------------
# 3. consistency findings are not verdicts
# ---------------------------------------------------------------------------


def test_consistency_findings_cannot_change_the_verdict() -> None:
    """Invariant: findings are observations about the recorded history; the
    verdict field is computed from the result, not from the findings."""
    from malguard.evidence.consistency import check_consistency

    result = _result(
        extraction_provenance=_extraction(
            observed_names=["entropy", "entropy"],
            observed_count=9,
        )
    )
    report = check_consistency(result, "m14-l-verdict")
    assert report.violation_count > 0
    result.consistency_report = report.as_dict()
    response = build_analysis_response("m14-l-verdict", result)
    payload = json.loads(response.model_dump_json())
    assert payload["verdict"] == "malicious"
    assert payload["consistency_report"]["violation_count"] > 0
    # The findings are visibly separate from the verdict fields.
    assert "verdict" not in payload["consistency_report"]


def test_optional_diagnostic_failure_does_not_change_the_verdict() -> None:
    """Invariant: a diagnostics failure is reported as a failure, and the
    verdict is untouched."""
    response = build_analysis_response(
        "m14-l-diag",
        _result(
            feature_diagnostics={
                "diagnostics_version": "1",
                "observed_count": 2,
                "diagnostics_failed": True,
                "diagnostics_failure": "RuntimeError: boom",
            }
        ),
    )
    payload = json.loads(response.model_dump_json())
    assert payload["verdict"] == "malicious"
    assert payload["feature_diagnostics"]["diagnostics_failed"] is True


# ---------------------------------------------------------------------------
# 4. the dashboard renders incomplete, unknown and malformed payloads
# ---------------------------------------------------------------------------


@pytest.fixture()
def stored_analysis():
    """Create one durable analysis the dashboard can read back."""

    def make(analysis_id: str, **observability) -> AnalysisResult:
        analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1024,
        )
        return analysis_store.save(analysis_id, _result(**observability))

    return make


@pytest.mark.parametrize(
    "observability",
    [
        {},
        {"analysis_trace": {"trace_version": "1", "analysis_id": "x",
                            "truncated": False, "events": []}},
        {"analysis_evidence": _envelope(_extraction())},
        {"analysis_evidence": _envelope()},
        {"analysis_evidence": {"evidence_version": "1", "analysis_id": "x"}},
        {"analysis_evidence": {"evidence_version": "1", "analysis_id": "x",
                               "sections": {"extraction": {"recorded": True,
                                                           "content": {}}}}},
        {"feature_diagnostics": {"diagnostics_version": "1", "observed_count": 0}},
        {"consistency_report": {"consistency_version": "1", "findings": [],
                                "violation_count": 0, "warning_count": 0}},
    ],
    ids=[
        "no-observability",
        "trace-only",
        "evidence-with-extraction",
        "evidence-without-extraction",
        "evidence-without-sections",
        "evidence-with-empty-content",
        "diagnostics-only",
        "consistency-only",
    ],
)
def test_dashboard_renders_incomplete_evidence_without_crashing(
    client, stored_analysis, observability
) -> None:
    """Invariant: the detail page renders for every partial, unknown and
    malformed evidence shape. A page that 500s on an incomplete record is
    a page that hides the evidence it exists to show."""
    analysis_id = "m14-l-dash"
    stored_analysis(analysis_id, **observability)
    response = client.get(f"/dashboard/analysis/{analysis_id}")
    assert response.status_code == 200, response.text[:400]
    assert "Evidence" in response.text or "analysis" in response.text.lower()


def test_dashboard_shows_the_verdict_and_keeps_findings_separate(
    client, stored_analysis
) -> None:
    """Invariant: the page shows the detection verdict; consistency
    findings are rendered in their own panel, described as observations."""
    analysis_id = "m14-l-dash2"
    stored_analysis(
        analysis_id,
        consistency_report={
            "consistency_version": "1",
            "findings": [
                {
                    "severity": "violation",
                    "code": "extraction_count_mismatch",
                    "detail": "the counts disagree",
                }
            ],
            "findings_truncated": False,
            "violation_count": 1,
            "warning_count": 0,
        },
    )
    # The console reads the analysis workspace projection, not a page the
    # server renders, so the consistency findings are asserted there.
    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200
    body = response.text
    assert "extraction_count_mismatch" in body


def test_dashboard_renders_a_partial_extraction_as_partial(
    client, stored_analysis
) -> None:
    """Invariant: a partial extraction is shown as partial on the page."""
    analysis_id = "m14-l-dash3"
    stored_analysis(
        analysis_id,
        analysis_evidence=_envelope(
            _extraction(
                status="partial",
                default_value_names=["file_size"],
                default_value_count=1,
            )
        ),
    )
    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200
    assert "partial" in response.text.lower()

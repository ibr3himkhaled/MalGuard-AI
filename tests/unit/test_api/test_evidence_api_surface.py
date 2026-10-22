"""M11 WS-H: API/UI consumer integration for evidence, trace, diagnostics.

Pinned behaviour:

* ``AnalysisResponse`` carries the three M11 payloads as purely optional
  fields — a client written before M11 sees an unchanged contract;
* ``build_analysis_response`` passes through what the pipeline produced and
  synthesizes nothing: absent observability stays ``None``;
* the store's in-memory overlay re-attaches the payloads across a save/read
  round-trip, without resurrecting stale entries;
* the payloads are plain JSON-serializable, bounded dicts, name-and-count
  only — no feature vectors, no file contents, no internal paths.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult


def _completed(analysis_id: str = "m11-api-1", **observability) -> AnalysisResult:
    return AnalysisResult(
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
        is_malicious=True,
        ml_result=None,
        risk_result=RiskResult(
            score=15.0,
            level="low",
            breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="explanation text",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        **observability,
    )


class TestResponseShape:
    def test_new_fields_default_to_none(self) -> None:
        response = build_analysis_response("m11-shape", _completed())
        assert response.evidence is None
        assert response.decision_trace is None
        assert response.feature_diagnostics is None
        # Legacy fields unchanged.
        assert response.risk_score == 15.0
        assert response.verdict == "inconclusive"
        assert response.ml_error is None

    def test_payloads_pass_through_untouched(self) -> None:
        trace = {"trace_version": "1", "analysis_id": "x", "truncated": False,
                 "events": []}
        evidence = {"evidence_version": "1", "analysis_id": "x", "sections": {}}
        diagnostics = {"diagnostics_version": "1", "observed_count": 3}
        response = build_analysis_response(
            "m11-shape2",
            _completed(
                "m11-shape2",
                analysis_trace=trace,
                analysis_evidence=evidence,
                feature_diagnostics=diagnostics,
            ),
        )
        assert response.decision_trace == trace
        assert response.evidence == evidence
        assert response.feature_diagnostics == diagnostics

    def test_serialization_round_trips_and_stays_json_plain(self) -> None:
        trace = {"trace_version": "1", "analysis_id": "x", "truncated": False,
                 "events": [{"stage": "verdict", "kind": "completed"}]}
        response = build_analysis_response(
            "m11-shape3", _completed("m11-shape3", analysis_trace=trace)
        )
        payload = json.loads(response.model_dump_json())
        assert payload["decision_trace"]["trace_version"] == "1"
        # legacy consumers' keys untouched
        assert payload["risk_score"] == 15.0
        assert payload["is_malicious"] is True

    def test_schema_signature_explicitly_optional(self) -> None:
        fields = AnalysisResponse.model_fields
        for name in ("evidence", "decision_trace", "feature_diagnostics"):
            assert fields[name].is_required() is False


class TestStoreRoundTrip:
    def test_observability_survives_save_and_get(self, store=analysis_store) -> None:
        store.create(
            "m11-rt-1", file_name="r.pdf", file_type="pdf", sha256="a" * 64, file_size=8
        )
        trace = {"trace_version": "1", "analysis_id": "m11-rt-1",
                 "truncated": False, "events": []}
        diagnostics = {"diagnostics_version": "1", "observed_count": 1}
        saved = store.save(
            "m11-rt-1",
            _completed("m11-rt-1", analysis_trace=trace, feature_diagnostics=diagnostics),
        )
        assert saved.analysis_trace == trace
        read_back = store.get("m11-rt-1")
        assert read_back is not None
        assert read_back.analysis_trace == trace
        assert read_back.feature_diagnostics == diagnostics
        assert read_back.analysis_evidence is None

    def test_absent_observability_is_not_resurrected(self, store=analysis_store) -> None:
        store.create(
            "m11-rt-2", file_name="r2.pdf", file_type="pdf", sha256="b" * 64, file_size=8
        )
        store.save("m11-rt-2", _completed("m11-rt-2"))
        read_back = store.get("m11-rt-2")
        assert read_back is not None
        assert read_back.analysis_trace is None
        assert read_back.analysis_evidence is None
        assert read_back.feature_diagnostics is None


class TestNoSensitiveContent:
    def test_producers_bounded_trace_details_never_widen_on_serialization(
        self,
    ) -> None:
        """Presentation passes payloads through unchanged; the bound therefore
        lives at the producer. This pins that presentation neither widens a
        payload nor re-fetches anything the pipeline did not produce."""
        trace = {
            "trace_version": "1",
            "analysis_id": "m11-sec",
            "truncated": False,
            "events": [
                {"stage": "verdict", "kind": "completed",
                 "at": "2026-01-01T00:00:00+00:00"}
            ],
        }
        response = build_analysis_response(
            "m11-sec", _completed("m11-sec", analysis_trace=trace)
        )
        payload = json.loads(response.model_dump_json())
        # Pass-through is exact: no new keys, no widening.
        assert payload["decision_trace"] == trace
        assert payload["evidence"] is None

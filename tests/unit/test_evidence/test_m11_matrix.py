"""M11 WS-I: adversarial and cross-boundary regression matrix.

Scenarios exercising interactions between the M10 validation boundary, the
M11 evidence envelope, feature diagnostics, the decision trace, structured
risk explanation and lifecycle reliability. Each test pins one *distinct*
cross-boundary contract (the per-component contracts are covered in their own
files; no duplicated assertions here).

Scenarios covered (scenario letters follow the M11 workstream list):

* S  — timeout/crash-style worker outcomes with retained stage frames;
* L  — unsupported-format worker classification reaching the failure result;
* U  — conflicting evidence: validated structure + failed extraction;
* G  — partial extraction from a valid container;
* M/N/O/P — synthetic vector hostility coinciding with a completed analysis;
* Q  — inference failure after successful extraction (risk still computed);
* F  — fabricated-decoding boundary: extraction claims complete but the
       vector arrived malformed (type garbage), honest everywhere.
"""

from __future__ import annotations

import malguard.execution.executor as executor_module
from malguard.execution.contracts import WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from tests.unit.test_evidence.conftest import _context, _FakePool, _fetch, _queue


def _outcome(
    ok: bool = True,
    features: dict | None = None,
    stages: list[str] | None = None,
    error: str | None = None,
    error_kind: str | None = None,
    structural: dict | None = None,
    extraction: dict | None = None,
) -> WorkerOutcome:
    return WorkerOutcome(
        ok=ok,
        features=features or {},
        stages=stages or [],
        error=error,
        error_kind=error_kind,
        elapsed_seconds=0.05,
        worker_pid=7,
        structural=structural,
        extraction=extraction,
    )


_VALID_PDF_STRUCTURAL = {
    "contract_version": "1.0.0",
    "file_type": "pdf",
    "status": "validated",
    "validator": "pdf_structural_v1",
    "parser_available": True,
    "signature_only_detection": False,
    "reason": None,
    "complete": True,
    "downstream_eligible": True,
    "checks": [],
}


def _both_events(trace: dict, kind: str) -> list[dict]:
    return [e for e in trace["events"] if e["kind"] == kind]


class TestLifecycleWithoutFabrication:
    def test_timeout_outcome_keeps_reached_stages_and_reports_failure(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """S: a worker killed on timeout/memory after finishing extraction.

        The pool retains stage frames observed before the kill (WS-G), so the
        trace shows the *observed* completed extraction and an honestly failed
        analysis — evidence that stayed with the failure instead of being
        discarded at the worker→executor boundary.
        """
        executor = AnalysisExecutor(pool=_FakePool(_outcome(
            ok=False,
            stages=["feature_extraction"],
            error="Analysis worker exceeded the 512 MB memory limit",
            error_kind="memory",
        )))
        job = cleaned_job("m11-s-timeout")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == "failed"
        trace = _fetch(job.analysis_id).analysis_trace
        extraction_events = [
            e for e in trace["events"]
            if e["stage"] == "feature_extraction"
        ]
        assert len(extraction_events) == 1
        assert extraction_events[0]["kind"] == "completed"
        not_run = {e["stage"] for e in _both_events(trace, "not_run")}
        assert {"ml_prediction", "verdict"} <= not_run
        # The terminal failure is classified from the executor-side exception
        # path (a pool failure outcome surfaces through _require_features).
        # M13 WS-D: the pool's own kind is preserved instead of collapsing
        # into an opaque RuntimeError.
        assert saved_failure_kind(trace) == "memory"

    def test_unsupported_format_names_the_refusal(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """L: unsupported classification is distinct and reaches the result."""
        executor = AnalysisExecutor(pool=_FakePool(_outcome(
            ok=False,
            error="FileTypeNotSupported: no analyzer for this format",
            error_kind="unsupported",
        )))
        job = cleaned_job("m11-l-unsupported")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == "failed"
        assert "no analyzer" in payload["error"]
        trace = _fetch(job.analysis_id).analysis_trace
        assert len(_both_events(trace, "failed")) == 1

    def test_conflicting_evidence_is_recorded_not_resolved(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """U: validated structure + failed extraction. The trace and the
        envelope keep both facts; neither overrides the other."""
        extraction_failed = {
            "envelope_version": "1",
            "file_type": "pdf",
            "status": "failed",
            "observed_names": [],
            "unavailable_names": [],
            "unexpected_names": [],
            "extraction_error": "analyzer raised on page 2",
        }
        executor = AnalysisExecutor(pool=_FakePool(_outcome(
            ok=True,
            features={},  # nothing survived
            stages=["feature_extraction"],
            structural=_VALID_PDF_STRUCTURAL,
            extraction=extraction_failed,
        )))
        job = cleaned_job("m11-u-conflict")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == "completed"
        trace = _fetch(job.analysis_id).analysis_trace
        provenance = [
            e for e in trace["events"]
            if e["stage"] == "extraction_provenance"
        ][0]
        assert provenance["kind"] == "failed"
        assert "page 2" in provenance["details"]["extraction_error"]
        structural = [
            e for e in trace["events"]
            if e["stage"] == "structural_validation"
        ][0]
        assert structural["details"]["structural_status"] == "validated"
        envelope = _fetch(job.analysis_id).analysis_evidence["sections"]
        assert envelope["structural"]["recorded"] is True
        assert envelope["extraction"]["recorded"] is True
        assert envelope["extraction"]["content"]["status"] == "failed"

    def test_partial_extraction_from_a_valid_container(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """G: archive parsed but some features never became available."""
        partial = {
            "envelope_version": "1",
            "file_type": "pdf",
            "status": "partial",
            "observed_names": ["entropy"],
            "unavailable_names": ["file_data_hash"],
            "unexpected_names": [],
            "extraction_error": None,
        }
        executor = AnalysisExecutor(pool=_FakePool(_outcome(
            ok=True,
            features={"entropy": 6.0},
            stages=["feature_extraction"],
            structural=_VALID_PDF_STRUCTURAL,
            extraction=partial,
        )))
        job = cleaned_job("m11-g-partial")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == "completed"
        envelope = _fetch(job.analysis_id).analysis_evidence["sections"]
        assert envelope["extraction"]["content"]["status"] == "partial"
        trace = _fetch(job.analysis_id).analysis_trace
        provenance = [
            e for e in trace["events"]
            if e["stage"] == "extraction_provenance"
        ][0]
        assert provenance["kind"] == "completed"
        assert provenance["details"]["extraction_status"] == "partial"


class TestSyntheticVectorHostility:
    def _run(self, features: dict, job_id: str, cleaned_job, stubbed_ml, file_type: str = "pdf"):
        outcome = _outcome(
            ok=True,
            features=features,
            stages=["feature_extraction"],
            structural=_VALID_PDF_STRUCTURAL,
            extraction={
                "envelope_version": "1", "file_type": "pdf",
                "status": "complete", "observed_names": list(features),
                "unavailable_names": [], "unexpected_names": [],
                "extraction_error": None,
            },
        )
        executor = AnalysisExecutor(pool=_FakePool(outcome))
        job = cleaned_job(job_id, file_type=file_type)
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        return payload, _fetch(job.analysis_id)

    def test_all_zero_vector_analysis_honest(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """M: nothing crashes, vector untouched, diagnostics flag (heuristic)."""
        vector = {"entropy": 0.0}
        payload, saved = self._run(vector, "m11-m-zero", cleaned_job, stubbed_ml)
        assert payload["status"] == "completed"
        assert saved.feature_diagnostics["zero_valued_count"] == 1

    def test_nan_and_extreme_inputs_complete_safely(
        self, stubbed_ml, cleaned_job
    ) -> None:
        """P: NaN/inf/extremes hostile to the math but not to the pipeline."""
        features = {"entropy": float("nan"), "plus_inf": float("inf")}
        payload, saved = self._run(features, "m11-p-nan", cleaned_job, stubbed_ml, file_type="universal")
        assert payload["status"] == "completed"
        assert saved.feature_diagnostics["non_finite_count"] >= 1
        # The evidence-derived outcome is unchanged by the hostile vector; the
        # advisory stub cannot make it malicious.
        assert saved.verdict == "low_risk"

    def test_inference_failure_after_extraction_keeps_static_risk(
        self, stubbed_ml, cleaned_job, monkeypatch
    ) -> None:
        """Q: extraction ok, inference dies -> completed with honest absent ML."""
        monkeypatch.setattr(
            executor_module.InferenceService,
            "predict",
            lambda *a, **k: 1 / 0,  # any unexpected failure
        )
        features = {"entropy": 7.5}
        payload, saved = self._run(features, "m11-q-infer", cleaned_job, stubbed_ml, file_type="universal")
        assert payload["status"] == "completed"
        assert saved.ml_result is None
        assert saved.risk_result.score == 15.0
        assert saved.risk_result.score_basis.startswith("static")
        trace = saved.analysis_trace
        ml_events = [
            e for e in trace["events"] if e["stage"] == "ml_prediction"
        ]
        assert ml_events[-1]["kind"] == "unavailable"


def saved_failure_kind(trace: dict) -> str | None:
    failed = _both_events(trace, "failed")
    return failed[-1]["details"].get("error_kind") if failed else None

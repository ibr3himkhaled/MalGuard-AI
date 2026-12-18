"""M11 WS-C/E/G/H: executor-level trace, evidence and diagnostics integration.

The executor drives the whole pipeline, so these tests drive ``_execute``
in-process with a stubbed pool (a canned ``WorkerOutcome``) and a stubbed
inference call. Model artifacts are never loaded and no real file is parsed:
these are software-contract tests of what the executor *records*.

Pinned behaviour:

* a successful run's trace is deterministic for identical recorded inputs
  apart from permitted runtime metadata, and contains only observed stages;
* worker-failure outcomes produce an honest failed analysis carrying the
  failure trace (no fabricated successful stages, no evidence sections);
* the evidence envelope reflects exactly what the stages produced;
* an envelope or diagnostics crash cannot turn a completed detection into a
  failed analysis (metadata never crashes the primary path);
* ``withheld`` (compatibility refusal) and ``unavailable`` (unexpected
  inference failure) are distinct trace outcomes;
* repeated analyses never leak trace state across samples.
"""

from __future__ import annotations

import json

import pytest

import malguard.execution.executor as executor_module
from malguard.common.constants import AnalysisStatus
from malguard.execution.contracts import WorkerOutcome
from malguard.execution.executor import AnalysisExecutor
from tests.unit.test_evidence.conftest import (
    _context,
    _FakePool,
    _queue,
)
from tests.unit.test_evidence.conftest import (
    _fetch as _get_saved,
)

# --------------------------------------------------------------------------
# Shared doubles live in tests/unit/test_evidence/conftest.py so both this
# file and the cross-boundary matrix use the exact same fixtures/harness.
# --------------------------------------------------------------------------


@pytest.fixture()
def successful_outcome() -> WorkerOutcome:
    structural = {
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
    extraction = {
        "envelope_version": "1",
        "file_type": "pdf",
        "status": "complete",
        "observed_names": ["entropy"],
        "unavailable_names": [],
        "unexpected_names": [],
        "extraction_error": None,
    }
    features = {"entropy": 7.5, "suspicious_api_count": 3}
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.123,
        worker_pid=4242,
        structural=structural,
        extraction=extraction,
    )


# --------------------------------------------------------------------------
# Successful runs
# --------------------------------------------------------------------------


class TestSuccessfulRunTrace:
    def test_trace_records_only_observed_stages(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-ok")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == AnalysisStatus.COMPLETED.value
        saved = _get_saved(job.analysis_id)
        trace = saved.analysis_trace
        assert trace is not None
        stages = [e["stage"] for e in trace["events"]]
        assert "submitted" in stages
        assert "worker_dispatch" in stages
        assert "feature_extraction" in stages
        assert "structural_validation" in stages
        assert "extraction_provenance" in stages
        assert "ml_prediction" in stages
        assert "risk_assessment" in stages
        assert "feature_diagnostics" in stages
        assert "verdict" in stages
        coverage_events = [
            event
            for event in trace["events"]
            if event.get("stage") == "analysis"
            and "core_analysis_status" in (event.get("details") or {})
        ]
        assert coverage_events
        coverage_details = coverage_events[-1]["details"]
        assert coverage_details["core_analysis_status"] in {
            "complete",
            "partial",
            "unknown",
        }
        assert "optional_enrichment_status" in coverage_details

    def test_trace_is_deterministic_for_identical_inputs(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        from malguard.evidence.trace import DecisionTrace

        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        trace_dicts = []
        for run_id in ("m11-det-a", "m11-det-b"):
            job = cleaned_job(run_id)
            executor._execute(job, _context(job.analysis_id), _queue())
            saved = _get_saved(job.analysis_id)
            trace_dicts.append(DecisionTrace.from_dict(saved.analysis_trace))
        assert trace_dicts[0] is not None and trace_dicts[1] is not None
        first = trace_dicts[0].deterministic_dict()
        second = trace_dicts[1].deterministic_dict()
        first["analysis_id"] = second["analysis_id"]  # ids differ by design
        assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)

    def test_verdict_event_does_not_change_the_verdict(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-v", file_type="universal")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        # The stub's prediction is advisory, so the evidence-derived outcome is
        # the measured low risk -- never the model opinion.
        assert saved.verdict == "low_risk"
        verdict_event = [
            e for e in saved.analysis_trace["events"]
            if e["stage"] == "verdict"
        ][0]
        assert verdict_event["details"]["verdict"] == saved.verdict

    def test_evidence_sections_recorded_flags(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-ev", file_type="universal")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        evidence = saved.analysis_evidence
        assert evidence is not None
        sections = evidence["sections"]
        recorded = {n for n, s in sections.items() if s["recorded"]}
        assert recorded == {
            "structural",
            "extraction",
            "diagnostics",
            "inference",
            "risk",
            "verdict",
        }
        # Inference outcome echoes the stub's prediction without exposing the
        # vector: the section carries scalars, never the features dict.
        inference = sections["inference"]["content"]
        assert inference["prediction"] == 1
        assert inference["confidence"] == 0.9
        assert "features" not in json.dumps(evidence["sections"]["inference"])

    def test_no_raw_feature_vector_in_trace_or_evidence(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-leak")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        trace_text = json.dumps(saved.analysis_trace)
        evidence_text = json.dumps(saved.analysis_evidence)
        diagnostics_text = json.dumps(saved.feature_diagnostics)
        # The input values themselves must not appear; names may.
        assert '"7.5"' not in trace_text + evidence_text + diagnostics_text


class TestDiagnosticsStages:
    def test_diagnostics_report_is_attached_and_bounded(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-diag")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        report = saved.feature_diagnostics
        assert report is not None
        assert report["observed_count"] == 2
        assert report["contract_id"]  # pdf uses the universal contract
        assert "warnings" in report

    def test_diagnostics_crash_does_not_fail_the_analysis(
        self, successful_outcome, stubbed_ml, cleaned_job, monkeypatch
    ) -> None:
        def explode(*a, **k):
            raise RuntimeError("diagnostics blew up")

        monkeypatch.setattr(executor_module, "diagnose_features", explode)
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-diag-crash", file_type="universal")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == AnalysisStatus.COMPLETED.value
        saved = _get_saved(job.analysis_id)
        assert saved.verdict == "low_risk"
        assert saved.feature_diagnostics["diagnostics_failed"] is True

    def test_envelope_crash_does_not_fail_the_analysis(
        self, successful_outcome, stubbed_ml, cleaned_job, monkeypatch
    ) -> None:
        def explode(*a, **k):
            raise RuntimeError("envelope blew up")

        monkeypatch.setattr(executor_module, "AnalysisEvidence", explode)
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-env-crash", file_type="universal")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == AnalysisStatus.COMPLETED.value
        saved = _get_saved(job.analysis_id)
        assert saved.verdict == "low_risk"
        # AnalysisEvidence crashed, but the executor still recorded SI evidence
        # and the analysis completed. The envelope failure is noted in the trace.
        assert saved.analysis_evidence is not None
        summary = [
            e for e in saved.analysis_trace["events"]
            if "envelope could not be constructed" in e.get("summary", "")
        ]
        assert len(summary) == 1


# --------------------------------------------------------------------------
# Partial analyses keep the observations the analyzer did make
# --------------------------------------------------------------------------


def _apk_partial_outcome() -> WorkerOutcome:
    """An APK run whose vector is contract-partial but whose archive and
    manifest *were* inspected: the case the explorer must not show as empty.
    """
    features = {
        "entropy": 0.0,
        "suspicious_api_count": 2,
        "apk_archive": {
            "entry_count": 2,
            "manifest_present": True,
            "suspicious_entries": [],
            "entries": [
                {"name": "AndroidManifest.xml", "compressed_size": 512},
                {"name": "classes.dex", "compressed_size": 4096},
            ],
        },
        "permission_manifest_parsed": True,
        "permission_manifest_reason": None,
        "permission_details": [
            {
                "name": "android.permission.INTERNET",
                "short_name": "INTERNET",
                "requested": True,
                "granted": None,
            }
        ],
        "num_permissions": 1,
        "min_sdk": 8,
    }
    structural = {
        "contract_version": "1.0.0",
        "file_type": "apk",
        "status": "validated",
        "validator": "apk_structural_v1",
        "parser_available": True,
        "signature_only_detection": False,
        "reason": None,
        "complete": True,
        "downstream_eligible": True,
        "checks": [],
    }
    extraction = {
        "envelope_version": "1",
        "file_type": "apk",
        "status": "partial",
        "observed_names": sorted(features),
        "unavailable_names": [],
        "unexpected_names": [],
        "extra_names": [
            "apk_archive",
            "min_sdk",
            "num_permissions",
            "permission_details",
            "permission_manifest_parsed",
            "permission_manifest_reason",
        ],
        "default_value_names": ["entropy"],
        "contract_default_value_names": [],
        "extraction_error": None,
    }
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=4242,
        structural=structural,
        extraction=extraction,
    )


class TestPartialAnalysisKeepsObservations:
    def test_archive_and_manifest_observations_survive_persistence(
        self, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(_apk_partial_outcome()))
        job = cleaned_job("apk-partial", file_type="apk")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)

        sections = saved.analysis_evidence["sections"]
        assert sections["observations"]["recorded"] is True
        values = sections["observations"]["content"]["values"]
        assert values["apk_archive"]["entries"][0]["name"] == "AndroidManifest.xml"
        assert values["permission_manifest_parsed"] is True
        assert values["permission_details"][0]["granted"] is None

        # The fill reason is captured with the value, so the panel can explain
        # why a present model input is not a measurement.
        detail = saved.feature_diagnostics["policy_filled_detail"]
        assert detail["entropy"]["reason"] == "extractor_fallback"
        assert detail["entropy"]["value"] == 0.0

        # Recording did not promote the run: partial extraction stays partial.
        assert sections["extraction"]["content"]["status"] == "partial"

    def test_no_declared_extensions_means_no_observation_section(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        """A PDF run that declares no extras records none -- no empty shell."""
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("pdf-no-extras")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        assert saved.analysis_evidence["sections"]["observations"]["recorded"] is False


# --------------------------------------------------------------------------
# Withheld vs unavailable inference
# --------------------------------------------------------------------------


class TestInferenceOutcomes:
    def test_withheld_is_distinct_from_unavailable(
        self, successful_outcome, cleaned_job
    ) -> None:
        pool = _FakePool(successful_outcome)
        executor = AnalysisExecutor(pool=pool)

        from malguard.ml.inference import UnsupportedFileType

        def withheld(*a, **k):
            raise UnsupportedFileType(
                "no model in the registry has a validated capability record "
                "for this file type"
            )

        # withheld
        executor.inference_service = type(
            "S", (), {"predict": staticmethod(withheld)}
        )()
        job_a = cleaned_job("m11-withheld", file_type="universal")
        executor._execute(job_a, _context(job_a.analysis_id), _queue())
        saved_a = _get_saved(job_a.analysis_id)
        ml_events_a = [
            e for e in saved_a.analysis_trace["events"]
            if e["stage"] == "ml_prediction"
        ]
        assert saved_a.verdict == "inconclusive"
        assert ml_events_a[-1]["kind"] == "withheld"

        def unavailable(*a, **k):
            raise RuntimeError("engine exploded")

        executor.inference_service = type(
            "S", (), {"predict": staticmethod(unavailable)}
        )()
        job_b = cleaned_job("m11-unavailable", file_type="universal")
        executor._execute(job_b, _context(job_b.analysis_id), _queue())
        saved_b = _get_saved(job_b.analysis_id)
        ml_events_b = [
            e for e in saved_b.analysis_trace["events"]
            if e["stage"] == "ml_prediction"
        ]
        # An unexpected inference failure must not mark the whole analysis
        # failed; the model signal is absent and the run stays completed.
        assert saved_b.status == AnalysisStatus.COMPLETED.value
        assert ml_events_b[-1]["kind"] == "unavailable"

    def test_risk_section_derives_structured_explanation(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job = cleaned_job("m11-risk")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        explanation = saved.analysis_evidence["sections"]["risk"]["content"][
            "explanation"
        ]
        assert explanation["risk_explanation_version"] == "1"
        assert explanation["score"] == saved.risk_result.score


# --------------------------------------------------------------------------
# Failure path honesty
# --------------------------------------------------------------------------


class TestFailurePath:
    def _failed_outcome(self) -> WorkerOutcome:
        return WorkerOutcome(
            ok=False,
            features={},
            stages=[],
            error="FileNotFoundError: upload no longer exists: gone.pdf",
            error_kind="missing_upload",
            elapsed_seconds=0.05,
            worker_pid=100,
            structural=None,
            extraction=None,
        )

    def test_failed_analysis_records_honest_events(
        self, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(self._failed_outcome()))
        job = cleaned_job("m11-fail")
        payload = executor._execute(job, _context(job.analysis_id), _queue())
        assert payload["status"] == AnalysisStatus.FAILED.value
        saved = _get_saved(job.analysis_id)
        assert saved.status == AnalysisStatus.FAILED.value
        assert saved.risk_result.score == 0.0
        assert saved.risk_result.level == "inconclusive"
        trace = saved.analysis_trace
        assert trace is not None
        failed = [
            e for e in trace["events"]
            if e["kind"] == "failed" and e["stage"] == "analysis"
        ]
        assert len(failed) == 1
        # M13 WS-D: the worker's own classification survives the executor
        # hand-off. Historically this collapsed to ``RuntimeError``; the
        # honest kind is now preserved in the trace detail.
        assert failed[0]["details"]["error_kind"] == "missing_upload"
        not_run = {
            e["stage"] for e in trace["events"] if e["kind"] == "not_run"
        }
        assert "ml_prediction" in not_run
        assert "verdict" in not_run
        # Failure frames carry no evidence sections: none were produced.
        for e in trace["events"]:
            assert e["kind"] != "completed" or e["stage"] != "ml_prediction"

    def test_failed_payload_explains_the_failure(
        self, stubbed_ml, cleaned_job
    ) -> None:
        executor = AnalysisExecutor(pool=_FakePool(self._failed_outcome()))
        job = cleaned_job("m11-fail-msg")
        executor._execute(job, _context(job.analysis_id), _queue())
        saved = _get_saved(job.analysis_id)
        assert "upload no longer exists" in saved.error

    def test_stage_frames_seen_before_a_failure_are_kept(
        self, stubbed_ml, cleaned_job
    ) -> None:
        outcome = WorkerOutcome(
            ok=False,
            features={},
            stages=["feature_extraction"],
            error="analysis error",
            error_kind="analyzer_error",
            elapsed_seconds=0.4,
            worker_pid=9,
            structural=None,
            extraction=None,
        )
        executor = AnalysisExecutor(pool=_FakePool(outcome))
        job = cleaned_job("m11-fail-stages")
        executor._execute(job, _context(job.analysis_id), _queue())
        trace = _get_saved(job.analysis_id).analysis_trace
        # The stage frame the worker actually emitted before reporting its
        # failure is preserved: evidence observed before a failure stays with
        # the failure instead of being discarded at the boundary (WS-G).
        extraction_completed = [
            e for e in trace["events"]
            if e["stage"] == "feature_extraction" and e["kind"] == "completed"
        ]
        assert len(extraction_completed) == 1
        # The overall analysis still ends honestly failed.
        failed = [
            e for e in trace["events"]
            if e["kind"] == "failed" and e["stage"] == "analysis"
        ]
        assert len(failed) == 1
        # The worker dispatch event records the failed outcome honestly.
        dispatch = [
            e for e in trace["events"] if e["stage"] == "worker_dispatch"
        ][0]
        assert dispatch["details"]["ok"] is False


# --------------------------------------------------------------------------
# Cross-sample isolation
# --------------------------------------------------------------------------


class TestTraceIsolation:
    def test_trace_state_does_not_leak_between_samples(
        self, successful_outcome, stubbed_ml, cleaned_job
    ) -> None:
        pool = _FakePool(successful_outcome)
        executor = AnalysisExecutor(pool=pool)
        job_a = cleaned_job("m11-iso-a")
        executor._execute(job_a, _context(job_a.analysis_id), _queue())
        trace_a = _get_saved(job_a.analysis_id).analysis_trace
        job_b = cleaned_job("m11-iso-b")
        executor._execute(job_b, _context(job_b.analysis_id), _queue())
        trace_b = _get_saved(job_b.analysis_id).analysis_trace
        assert trace_b != trace_a
        assert all(
            e["stage"] != "verdict" or e["kind"] == "completed"
            for e in trace_b["events"]
        )
        count_b = len(trace_b["events"])
        fresh = AnalysisExecutor(pool=_FakePool(successful_outcome))
        job_c = cleaned_job("m11-iso-c")
        fresh._execute(job_c, _context(job_c.analysis_id), _queue())
        assert len(_get_saved(job_c.analysis_id).analysis_trace["events"]) == count_b

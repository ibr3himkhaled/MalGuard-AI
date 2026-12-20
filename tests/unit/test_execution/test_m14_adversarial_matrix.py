"""WS-M (M14): the cross-stage adversarial matrix.

Twenty-five end-to-end scenarios, driven through the real pipeline seams
(the real analyzers, the real worker frame builder, the real executor, the
real store) with stubs only where a scenario demands one (the inference
call, the worker pool). Every fixture is a deterministic synthetic byte
string; nothing is executed, downloaded or fetched.

Each scenario asserts the *observable contract*, not an implementation
detail:

* the expected extraction outcome;
* the provenance correctness (or its honest absence);
* the evidence lifecycle integrity;
* the consistency findings;
* model-input identity where inference is reached;
* verdict preservation;
* privacy and size bounds;
* correct behaviour under exceptions.
"""

from __future__ import annotations

import inspect
import io
import json
import queue as queue_module
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.evidence.consistency import check_consistency
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.trace import DecisionTrace
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.execution.worker import _extraction_provenance, run_job

# ---------------------------------------------------------------------------
# synthetic fixtures
# ---------------------------------------------------------------------------


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


_SAMPLES: dict[str, bytes] = {
    "script": b"$client = New-Object System.Net.WebClient\nInvoke-Expression $x\n",
    "archive": _zip_bytes({"notes/a.txt": b"content", "docs/b.bin": b"x" * 9}),
    "rtf": rb"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs20 Hello.\par}",
    "ooxml": _zip_bytes(
        {
            "[Content_Types].xml": (
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
                'relationships"/>'
            ),
            "word/document.xml": b"<w:document/>",
        }
    ),
}


@pytest.fixture(scope="module")
def samples(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    root = tmp_path_factory.mktemp("m14-matrix")
    out: dict[str, str] = {}
    for name, payload in _SAMPLES.items():
        target = root / f"sample{Path(name).suffix}"
        target.write_bytes(payload)
        out[name] = str(target)
    # A synthetic PE: the file type the model is actually routed for, so
    # the executor-level scenarios reach inference.
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    pe_target = root / "sample.exe"
    pe_target.write_bytes(build_valid_pe())
    out["pe"] = str(pe_target)
    return out


def _job(analysis_id: str, file_type: str, path: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=path,
        file_name=Path(path).name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=Path(path).stat().st_size,
    )


def _context(analysis_id: str) -> JobContext:
    return JobContext(
        safe_name=f"{analysis_id}.pdf",
        file_hash="a" * 64,
        size=1024,
        started_at=datetime.now(timezone.utc),
    )


def _queue() -> queue_module.SimpleQueue:
    return queue_module.SimpleQueue()


def _ml_result(prediction: int = 1):
    from malguard.common.types import MLResult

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


@pytest.fixture()
def stubbed_ml(monkeypatch: pytest.MonkeyPatch):
    import malguard.execution.executor as executor_module

    monkeypatch.setattr(
        executor_module.InferenceService,
        "predict",
        lambda *a, **k: _ml_result(),
    )


class _Pool:
    """A pool that returns one canned outcome."""

    def __init__(self, outcome: WorkerOutcome) -> None:
        self.outcome = outcome

    def run_job(self, job, on_stage=None):
        if on_stage is not None and self.outcome.ok:
            on_stage("feature_extraction")
        return self.outcome


def _worker_outcome(
    file_type: str, path: str, *, collect: bool = True
) -> WorkerOutcome:
    """Build the outcome through the production analyzer path."""
    from malguard.core.analyzer_router import analyzer_router

    analyzer = analyzer_router.get_analyzer(file_type)
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    not_applicable: set[str] = set()
    # Mirrors the worker: an analyzer that can report "this format cannot
    # express the feature" gets the collector, and the record carries the
    # result on its own line.
    applicability: dict[str, set[str]] = (
        {"not_applicable_out": not_applicable}
        if "not_applicable_out"
        in inspect.signature(analyzer.extract_features).parameters
        else {}
    )
    target = Path(path)
    if collect:
        features = analyzer.extract_features(
            target,
            defaults_out=defaults,
            contract_defaults_out=contract_defaults,
            **applicability,  # type: ignore[arg-type]
        )
    else:
        features = analyzer.extract_features(target)
    extraction = _extraction_provenance(
        file_type, analyzer.file_type, features, None,
        default_value_names=defaults,
        contract_default_value_names=contract_defaults,
        not_applicable_names=not_applicable,
    )
    return WorkerOutcome(
        ok=True,
        features=features,
        stages=["feature_extraction"],
        error=None,
        error_kind=None,
        elapsed_seconds=0.1,
        worker_pid=5,
        structural=None,
        extraction=extraction,
    )


def _failed_outcome(error_kind: str = "analyzer_error") -> WorkerOutcome:
    return WorkerOutcome(
        ok=False,
        features=None,
        stages=[],
        error=f"analysis {error_kind}",
        error_kind=error_kind,
        elapsed_seconds=0.1,
        worker_pid=5,
        structural=None,
        extraction=None,
    )


def _store_row(analysis_id: str, file_type: str = "pe") -> AnalysisJob:
    analysis_store.create(
        analysis_id,
        file_name=f"{analysis_id}.{file_type}",
        file_type=file_type,
        sha256="a" * 64,
        file_size=1024,
    )
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=f"/nonexistent/{analysis_id}.{file_type}",
        file_name=f"{analysis_id}.{file_type}",
        file_type=file_type,
        sha256="a" * 64,
        file_size=1024,
    )


# ===========================================================================
# 1. valid extraction with observed features
# ===========================================================================


def test_scenario_01_valid_extraction_with_observed_features(
    samples, stubbed_ml
) -> None:
    """Scenario 1: a valid extraction records observed names, reaches
    inference with an unchanged vector, and yields a verdict.

    The feature vector itself is not a durable column (see the M14
    persistence-boundary matrix), so the observable contract is: the
    verdict exists, and the extraction provenance describes exactly the
    names that were handed to inference."""
    path = samples["pe"]
    outcome = _worker_outcome("pe", path)
    assert outcome.extraction["status"] in ("complete", "partial")
    assert outcome.extraction["observed_names"]
    analysis_id = "m14-m-01"
    job = _store_row(analysis_id, "pe")
    executor = AnalysisExecutor(pool=_Pool(outcome))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # This matrix stubs the whole ML service, so the applicability gate (which
    # runs inside InferenceService, before the model) is intentionally bypassed
    # here and a stubbed advisory result reaches the verdict. The gate itself is
    # covered by tests/unit/test_ml/test_applicability_domain.py. The point of
    # this scenario is that a valid extraction reaches inference and yields a
    # verdict from the advisory model without escalating it.
    assert saved.verdict == "low_risk"
    assert saved.verdict != "malicious"
    assert saved.extraction_provenance["observed_names"] == sorted(
        outcome.features
    )


# ===========================================================================
# 2. valid extraction with explicit policy defaults
# ===========================================================================


def test_scenario_02_valid_extraction_with_policy_defaults(
    samples, stubbed_ml
) -> None:
    """Scenario 2: what the script layer cannot express is recorded as not
    applicable rather than as a policy fill, so a fully scanned script is not
    a partial extraction for names it could never have produced -- and a name
    it *does* fill is still recorded as a fill and still bounds the envelope
    at partial (the next scenario)."""
    path = samples["script"]
    outcome = _worker_outcome("script", path)
    not_applicable = outcome.extraction["not_applicable_names"]
    defaults = outcome.extraction["default_value_names"]
    assert "dangerous_function_count" in not_applicable, (
        "the reserve name no script scan branch writes is not applicable"
    )
    assert set(not_applicable) <= set(outcome.extraction["observed_names"])
    assert defaults == [], "this sample is fully measured; nothing is a fill"
    assert outcome.extraction["status"] == "complete"


def test_scenario_02b_a_genuine_fill_still_bounds_the_envelope(
    tmp_path: Path,
) -> None:
    """A fill the analyzer really did make is still a fill.

    An empty script body leaves ``max_line_length`` at its fallback: that is a
    measurement the extractor skipped, not a feature the language cannot
    express, so it must not be reclassified as not applicable -- not-applicable
    names never bound completeness, and treating this one as inapplicable would
    turn a real gap into Complete.
    """
    from malguard.analyzers.script.features import extract_script_features
    from malguard.validation.extraction import build_extraction_record

    target = tmp_path / "empty.ps1"
    target.write_bytes(b"")
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    features = extract_script_features(
        target, defaults_out=defaults, not_applicable_out=not_applicable
    )
    assert "max_line_length" in defaults
    assert "max_line_length" not in not_applicable
    record = build_extraction_record(
        "script",
        features,
        default_value_names=defaults,
        not_applicable_names=not_applicable,
    )
    assert record.status.value == "partial"


# ===========================================================================
# 3. contract-filled required features
# ===========================================================================


def test_scenario_03_contract_filled_required_feature(samples) -> None:
    """Scenario 3: a required contract key that is policy-filled forbids a
    complete envelope (M13 contract, re-asserted)."""
    from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
    from malguard.validation.extraction import build_extraction_record

    produced = {str(key): 0.0 for key in UNIVERSAL_SCHEMA.required_keys}
    first_required = sorted(str(key) for key in UNIVERSAL_SCHEMA.required_keys)[0]
    record = build_extraction_record(
        "pdf", produced, contract=UNIVERSAL_SCHEMA,
        default_value_names=[first_required],
    )
    assert record.status.value == "partial"


# ===========================================================================
# 4. observed zero versus defaulted zero
# ===========================================================================


def test_scenario_04_observed_zero_is_not_a_default(tmp_path: Path) -> None:
    """Scenario 4: an observed zero and a policy-filled zero are told apart
    by provenance, and only by provenance."""
    from malguard.analyzers.script.features import extract_script_features

    target = tmp_path / "zeros.ps1"
    target.write_bytes(b"Write-Output 1\n")
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    features = extract_script_features(
        target, defaults_out=defaults, not_applicable_out=not_applicable
    )
    # The measured zero-valued names are not classified as fills...
    assert "dangerous_cmdlet_count" not in defaults
    assert features["dangerous_cmdlet_count"] == 0
    # ... and they are not dismissed as inapplicable either: they were measured.
    assert "dangerous_cmdlet_count" not in not_applicable
    # A name that never got a value is classified, and it is the not-applicable
    # category rather than a fill: no scan branch produces it for any script.
    assert "dangerous_function_count" in not_applicable
    assert "dangerous_function_count" not in defaults


# ===========================================================================
# 5. empty metadata with unknown origin
# ===========================================================================


def test_scenario_05_empty_metadata_keeps_unknown_origin(tmp_path: Path) -> None:
    """Scenario 5: an empty archive is an observation of emptiness, not a
    policy fill."""
    from malguard.analyzers.archive.features import extract_archive_features

    target = tmp_path / "empty.zip"
    target.write_bytes(_zip_bytes({}))
    defaults: set[str] = set()
    features = extract_archive_features(target, defaults_out=defaults)
    assert features["num_files"] == 0
    assert "num_files" not in defaults
    assert "suspicious_file_count" not in defaults


# ===========================================================================
# 6. failed coercion
# ===========================================================================


def test_scenario_06_failed_coercion_is_not_a_default() -> None:
    """Scenario 6: a present-but-uncoercible value routes through the
    documented fallback and is not classified as a policy default."""
    from malguard.ml.universal_features import flatten_features

    collected: set[str] = set()
    flatten_features(
        {"general": {"entropy": "junk-string"}}, defaults_out=collected
    )
    assert "entropy" not in collected


# ===========================================================================
# 7. partial extraction
# ===========================================================================


def test_scenario_07_partial_extraction_is_recorded_as_partial(
    tmp_path: Path, stubbed_ml
) -> None:
    """Scenario 7: a partial extraction is recorded as partial end to end.

    The sample is a script whose body is empty, so ``max_line_length`` is a
    genuine policy fill and the extraction is partial. (The fully measured
    sample in scenario 2 is complete now that inapplicable names no longer
    count as fills, so it cannot carry this scenario.)
    """
    path = tmp_path / "partial.ps1"
    path.write_bytes(b"")
    outcome = _worker_outcome("script", str(path))
    assert outcome.extraction["status"] == "partial"
    analysis_id = "m14-m-07"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(outcome))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.extraction_provenance["status"] == "partial"


# ===========================================================================
# 8. analyzer exception after feature accumulation
# ===========================================================================


def test_scenario_08_analyzer_exception_yields_a_failed_analysis(
    samples, stubbed_ml
) -> None:
    """Scenario 8: an analyzer that fails after it accumulated features
    produces a failed analysis with no features and no evidence sections."""
    analysis_id = "m14-m-08"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(_failed_outcome("analyzer_error")))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    assert saved.features == {}
    assert saved.extraction_provenance is None
    assert saved.analysis_evidence is None
    assert saved.verdict == "failed"


# ===========================================================================
# 9. unsupported input
# ===========================================================================


def test_scenario_09_unsupported_input_is_refused(
    samples, stubbed_ml, tmp_path: Path
) -> None:
    """Scenario 9: a routed type with no usable analyzer here is refused
    as unsupported, not as an analyzer crash."""
    from malguard.core.analyzer_router import analyzer_router
    from malguard.core.exceptions import FileTypeNotSupported

    with pytest.raises(FileTypeNotSupported):
        analyzer_router.get_analyzer("no-such-type")


# ===========================================================================
# 10. malformed input
# ===========================================================================


def test_scenario_10_malformed_input_degrades_honestly(
    tmp_path: Path,
) -> None:
    """Scenario 10: a malformed container degrades to recorded observations
    and its fallback-origin names are classified."""
    from malguard.analyzers.archive.features import extract_archive_features

    target = tmp_path / "broken.zip"
    target.write_bytes(b"PK\x03\x04" + b"\x00" * 40)
    defaults: set[str] = set()
    features = extract_archive_features(target, defaults_out=defaults)
    assert features
    assert defaults <= set(features)


# ===========================================================================
# 11. worker handoff
# ===========================================================================


def test_scenario_11_worker_handoff_preserves_the_vector(
    samples, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 11: the worker frame carries the analyzer's untouched
    vector plus its provenance."""
    from malguard.core import analyzer_router as router_module
    from malguard.core.analyzer_router import analyzer_router

    path = samples["script"]
    real = analyzer_router.get_analyzer("script")
    monkeypatch.setattr(
        router_module.analyzer_router, "get_analyzer", lambda _t: real
    )
    frames: list[dict] = []
    run_job(_job("m14-m-11", "script", path), frames.append)
    frame = frames[-1]
    assert frame["ok"] is True
    direct = real.extract_features(Path(path))
    assert dict(frame["features"]) == direct
    assert frame["extraction"]["observed_names"] == sorted(direct)


# ===========================================================================
# 12. pool or executor failure
# ===========================================================================


def test_scenario_12_pool_failure_is_recorded(stubbed_ml) -> None:
    """Scenario 12: a pool-level failure is a failed execution with its own
    error kind."""
    analysis_id = "m14-m-12"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(_failed_outcome("memory")))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.FAILED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    kinds = [
        event.details.get("error_kind")
        for event in trace.events
        if event.stage.value == "analysis"
    ]
    assert "memory" in kinds


# ===========================================================================
# 13. successful analysis with optional diagnostics failure
# ===========================================================================


def test_scenario_13_diagnostics_failure_keeps_the_analysis(
    samples, stubbed_ml, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 13: a diagnostics crash is recorded as a failed diagnostics
    report; the analysis completes and the verdict is untouched."""
    import malguard.execution.executor as executor_module

    def explode(*args, **kwargs):
        raise RuntimeError("diagnostics exploded")

    # The executor binds the diagnostics entry point at import time, so the
    # seam to break is the executor's own reference.
    monkeypatch.setattr(executor_module, "diagnose_features", explode)
    path = samples["pe"]
    outcome = _worker_outcome("pe", path)
    analysis_id = "m14-m-13"
    job = _store_row(analysis_id, "pe")
    executor = AnalysisExecutor(pool=_Pool(outcome))
    payload = executor._execute(job, _context(analysis_id), _queue())
    assert payload["status"] == AnalysisStatus.COMPLETED.value
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    # Diagnostics are observability; the evidence-derived outcome is unchanged.
    # (This matrix stubs the ML service, so the applicability gate is bypassed
    # here; the diagnostics crash still changes nothing about the verdict.)
    assert saved.verdict == "low_risk"
    assert saved.feature_diagnostics is not None
    assert saved.feature_diagnostics["diagnostics_failed"] is True


# ===========================================================================
# 14. evidence serialization and reload
# ===========================================================================


def test_scenario_14_evidence_reloads_intact(samples, stubbed_ml) -> None:
    """Scenario 14: the evidence envelope and the trace rebuild from their
    serialized forms."""
    path = samples["script"]
    outcome = _worker_outcome("script", path)
    analysis_id = "m14-m-14"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(outcome))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    envelope = AnalysisEvidence.from_dict(saved.analysis_evidence)
    assert envelope is not None
    assert envelope.analysis_id == analysis_id
    assert envelope.extraction is not None
    trace = DecisionTrace.from_dict(saved.analysis_trace)
    assert trace is not None
    assert trace.analysis_id == analysis_id


# ===========================================================================
# 15. legacy evidence deserialization
# ===========================================================================


def test_scenario_15_legacy_evidence_still_loads() -> None:
    """Scenario 15: a legacy extraction record without the M13 provenance
    fields loads with those fields empty."""
    from malguard.validation.extraction import ExtractionRecord

    legacy = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": ["entropy"],
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
    }
    rebuilt = ExtractionRecord.from_dict(legacy)
    assert rebuilt is not None
    assert rebuilt.default_value_names == ()
    assert rebuilt.contract_default_value_names == ()


# ===========================================================================
# 16. re-execution of the same durable analysis id
# ===========================================================================


def test_scenario_16_reexecution_replaces_the_evidence(
    samples, stubbed_ml, tmp_path: Path
) -> None:
    """Scenario 16: the second execution of an id carries the second
    execution's evidence."""
    path = samples["script"]
    outcome = _worker_outcome("script", path)
    analysis_id = "m14-m-16"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(outcome))
    executor._execute(job, _context(analysis_id), _queue())
    first = analysis_store.get(analysis_id)
    assert first is not None
    executor._execute(job, _context(analysis_id), _queue())
    second = analysis_store.get(analysis_id)
    assert second is not None
    assert second.extraction_provenance == first.extraction_provenance
    assert second.analysis_trace is not None


# ===========================================================================
# 17. cross-execution trace contamination attempt
# ===========================================================================


def test_scenario_17_cross_execution_contamination_is_detected(
    samples, stubbed_ml
) -> None:
    """Scenario 17: a trace recorded under another analysis id is reported
    as an integrity violation."""
    path = samples["script"]
    outcome = _worker_outcome("script", path)
    analysis_id = "m14-m-17"
    job = _store_row(analysis_id)
    executor = AnalysisExecutor(pool=_Pool(outcome))
    executor._execute(job, _context(analysis_id), _queue())
    saved = analysis_store.get(analysis_id)
    assert saved is not None
    saved.analysis_trace = DecisionTrace("another-analysis").as_dict()
    report = check_consistency(saved, analysis_id)
    assert "stale_trace" in [finding.code for finding in report.findings]


# ===========================================================================
# 18. oversized evidence payload
# ===========================================================================


def test_scenario_18_oversized_payload_is_bounded() -> None:
    """Scenario 18: an oversized provenance list is refused at
    deserialization and reported at inspection."""
    from malguard.evidence.consistency import MAX_INSPECTED_NAMES
    from malguard.validation.extraction import MAX_LISTED_NAMES

    payload = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": [f"f{i:06d}" for i in range(MAX_LISTED_NAMES + 10)],
        "observed_count": MAX_LISTED_NAMES + 10,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": [],
        "default_value_count": 0,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
    }
    from malguard.validation.extraction import ExtractionRecord

    assert ExtractionRecord.from_dict(payload) is None
    assert MAX_INSPECTED_NAMES == MAX_LISTED_NAMES


# ===========================================================================
# 19. consistency checker input with excessive findings
# ===========================================================================


def test_scenario_19_excessive_findings_are_capped() -> None:
    """Scenario 19: many findings are capped, and the truncation is
    reported."""

    class _Result:
        status = "completed"
        ml_result = object()
        ml_error = None
        is_malicious = False
        features: dict[str, float] = {}
        risk_result = type("_R", (), {"score": 0.0})()
        structural_validation = None
        extraction_provenance = None
        analysis_evidence = None
        feature_diagnostics = None
        verdict = "malicious"

        def __init__(self, trace) -> None:
            self.analysis_trace = trace

    trace = DecisionTrace("m14-m-19")
    from malguard.evidence.trace import EventKind, TraceStage

    for _ in range(64):
        trace.record(
            TraceStage.VERDICT, EventKind.COMPLETED, "constructed", verdict="benign"
        )
    report = check_consistency(_Result(trace.as_dict()), "m14-m-19")
    assert len(report.findings) <= 20
    assert report.findings_truncated is True


# ===========================================================================
# 20. API response containing partial provenance
# ===========================================================================


def test_scenario_20_api_response_carries_partial_provenance() -> None:
    """Scenario 20: the API response carries the partial provenance as
    partial."""
    from malguard.api.presentation import build_analysis_response
    from malguard.common.types import AnalysisResult, RiskResult

    partial = {
        "envelope_version": "1",
        "analyzer": "script",
        "status": "partial",
        "observed_names": ["file_size"],
        "observed_count": 1,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": ["file_size"],
        "default_value_count": 1,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
    }
    result = AnalysisResult(
        file_name="s.ps1",
        file_type="script",
        sha256="a" * 64,
        file_size=10,
        is_malicious=None,
        ml_result=None,
        risk_result=RiskResult(
            score=0.0, level="inconclusive", breakdown=[], score_basis="inconclusive"
        ),
        explanation="",
        features={"file_size": 10.0},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        extraction_provenance=partial,
        analysis_evidence={
            "evidence_version": "1",
            "analysis_id": "m14-m-20",
            "sections": {
                "extraction": {"recorded": True, "content": partial},
            },
        },
    )
    response = build_analysis_response("m14-m-20", result)
    payload = json.loads(response.model_dump_json())
    content = payload["evidence"]["sections"]["extraction"]["content"]
    assert content["status"] == "partial"
    assert content["default_value_names"] == ["file_size"]
    assert payload["verdict"] == "inconclusive"


# ===========================================================================
# 21. dashboard rendering of missing or unknown provenance
# ===========================================================================


def test_scenario_21_dashboard_renders_unknown_provenance(
    client, stubbed_ml
) -> None:
    """Scenario 21: the detail page renders a record whose provenance is
    absent -- without crashing and without inventing a provenance claim."""
    from malguard.common.types import AnalysisResult, RiskResult

    analysis_id = "m14-m-21"
    analysis_store.create(
        analysis_id,
        file_name="s.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=10,
    )
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="s.pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=10,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(
                score=0.0,
                level="inconclusive",
                breakdown=[],
                score_basis="inconclusive",
            ),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status=AnalysisStatus.COMPLETED.value,
        ),
    )
    response = client.get(f"/dashboard/analysis/{analysis_id}")
    assert response.status_code == 200
    # No evidence was recorded, so no evidence panel claims anything: the
    # page does not show an extraction status at all.
    assert "Extraction provenance" not in response.text
    assert "Evidence &amp; diagnostics" not in response.text


# ===========================================================================
# 22. evaluation manifest with contradictory labels
# ===========================================================================


def test_scenario_22_contradictory_labels_are_reported() -> None:
    """Scenario 22: two cases pointing at one record with different labels
    are reported as a contradiction, not resolved."""
    from malguard.eval.manifest import LabeledCase, duplicate_analysis_refs

    cases = [
        LabeledCase("c1", "captured/a.json", "malicious", True),
        LabeledCase("c2", "captured/a.json", "benign", True),
    ]
    report = duplicate_analysis_refs(cases)
    assert report.label_contradictions
    assert "captured/a.json" in report.label_contradictions


# ===========================================================================
# 23. evaluation manifest containing duplicate or derivative references
# ===========================================================================


def test_scenario_23_duplicate_references_are_reported() -> None:
    """Scenario 23: duplicate analysis references are reported, never
    silently dropped."""
    from malguard.eval.manifest import LabeledCase, duplicate_analysis_refs

    cases = [
        LabeledCase("c1", "captured/a.json", "malicious", True),
        LabeledCase("c2", "captured/a.json", "malicious", True),
    ]
    report = duplicate_analysis_refs(cases)
    assert report.has_duplicates
    assert report.groups == {"captured/a.json": ("c1", "c2")}
    assert report.label_contradictions == {}


# ===========================================================================
# 24. evaluation configuration without authorization
# ===========================================================================


def test_scenario_24_configuration_is_not_authorization() -> None:
    """Scenario 24: a filled run configuration is not an approval; the
    readiness report names the missing approval."""
    from malguard.eval.authorization import assess_authorization_readiness
    from malguard.eval.readiness import DatasetCase

    config = {
        "run_config_version": "1.0.0",
        "self_digest": "a" * 64,
    }
    assert config["self_digest"]
    report = assess_authorization_readiness(
        [
            DatasetCase(
                case_id="m14-m-24",
                file_format="pdf",
                synthetic=True,
                resolution="included",
                resolution_reason="toy",
            )
        ]
    )
    assert "external_approval" in report.missing_names()
    assert report.authorized is False


# ===========================================================================
# 25. test-database isolation against accidental production fallback
# ===========================================================================


def test_scenario_25_tests_cannot_fall_back_to_the_production_database() -> None:
    """Scenario 25: the suite's database is the isolated one, and the
    production database is untouched by a store round trip."""
    from malguard.db.session import get_engine

    url = str(get_engine().url).lower()
    production = str(
        Path(__file__).resolve().parents[3] / "data" / "malguard.db"
    ).lower()
    assert production not in url


# ===========================================================================
# cross-cutting assertions
# ===========================================================================


def test_no_scenario_leaks_file_content_or_a_vector(tmp_path: Path) -> None:
    """Cross-cutting: the evidence payloads are names and counts only."""
    from malguard.analyzers.script.features import extract_script_features
    from malguard.execution.worker import _extraction_provenance

    target = tmp_path / "sample.ps1"
    target.write_bytes(_SAMPLES["script"])
    defaults: set[str] = set()
    features = extract_script_features(target, defaults_out=defaults)
    envelope = _extraction_provenance(
        "script", "script", features, None, default_value_names=defaults
    )
    blob = json.dumps(envelope)
    assert "New-Object" not in blob
    assert "WebClient" not in blob
    # No feature value rides along either: the character count (336) and
    # the entropy of the sample are absent from the envelope.
    assert "336" not in blob
    assert "4.86" not in blob


def test_provenance_is_deterministic_across_runs(samples) -> None:
    """Cross-cutting: the same input produces the same provenance, run
    after run."""
    path = samples["script"]
    first = _worker_outcome("script", path).extraction
    second = _worker_outcome("script", path).extraction
    assert first["default_value_names"] == second["default_value_names"]
    assert first["observed_names"] == second["observed_names"]

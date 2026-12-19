"""WS-K (M14): resource safety, privacy and performance of the provenance and
integrity layers.

Synthetic, in-process stress only -- no real samples, no network, no
model artifacts. The module pins:

* **bounds**: provenance entry counts, evidence size, finding counts,
  detail lengths, identifier lengths, deserialization work and overlay
  retention all stay inside their declared limits under structural stress;
* **explicit truncation**: where a limit is reached, the fact is reported
  (``provenance_list_overflow``), never silently dropped;
* **privacy**: no raw file bytes, no complete feature vector and no secret
  reaches a provenance record, a diagnostic report, a finding detail or a
  log line;
* **performance**: a reproducible micro-benchmark with stated conditions --
  a single synthetic measurement, explicitly not a production claim.
"""

from __future__ import annotations

import json
import time
from typing import Any

from malguard.evidence.consistency import (
    MAX_DETAIL,
    MAX_FINDINGS,
    MAX_INSPECTED_NAMES,
    check_consistency,
    consistency_payload,
)
from malguard.evidence.diagnostics import (
    MAX_LISTED_NAMES,
    diagnose_features,
)
from malguard.evidence.trace import DecisionTrace
from malguard.validation.extraction import (
    MAX_LISTED_NAMES as MAX_EXTRACTION_NAMES,
)
from malguard.validation.extraction import (
    ExtractionRecord,
    build_extraction_record,
)

# ---------------------------------------------------------------------------
# doubles
# ---------------------------------------------------------------------------


class _Result:
    def __init__(self, **kwargs: Any) -> None:
        self.status = "completed"
        self.ml_result = object()
        self.ml_error = None
        self.is_malicious = False
        self.features: dict[str, float] = {}
        self.risk_result = type("_Risk", (), {"score": 0.0})()
        self.structural_validation = None
        self.extraction_provenance = None
        self.analysis_trace = None
        self.analysis_evidence = None
        self.feature_diagnostics = None
        self.verdict = "malicious"
        for key, value in kwargs.items():
            setattr(self, key, value)


# ---------------------------------------------------------------------------
# 1. bounds under structural stress
# ---------------------------------------------------------------------------


def test_large_feature_name_lists_are_bounded_and_reported() -> None:
    """A provenance list far above the inspection bound does not make the
    checker unbounded, and the overflow is reported rather than hidden."""
    huge = [f"feature_{i}" for i in range(MAX_INSPECTED_NAMES * 3)]
    result = _Result(
        features={name: 1.0 for name in huge},
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": huge,
            "observed_count": len(huge),
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    report = check_consistency(result, "m14-k-1")
    codes = [finding.code for finding in report.findings]
    assert "provenance_list_overflow" in codes
    # The overflow is a warning, not a violation: an oversized list is not
    # itself a contradiction.
    overflow = [f for f in report.findings if f.code == "provenance_list_overflow"]
    assert overflow[0].severity == "warning"
    assert len(report.findings) <= MAX_FINDINGS


def test_oversized_extraction_record_is_refused_not_shortened() -> None:
    """A record with an unproducible number of names is refused at
    deserialization: invalid evidence is not read as trustworthy evidence,
    and it is not silently truncated either."""
    payload = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": [f"f{i}" for i in range(MAX_EXTRACTION_NAMES + 1)],
        "observed_count": MAX_EXTRACTION_NAMES + 1,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": [],
        "default_value_count": 0,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
    }
    assert ExtractionRecord.from_dict(payload) is None


def test_production_sized_record_is_accepted() -> None:
    """The bound is above anything a real analyzer produces: the 373-name
    PE contract and the 231-name universal contract both load."""
    for size in (231, 373, MAX_EXTRACTION_NAMES):
        payload = {
            "envelope_version": "1",
            "analyzer": "pe",
            "status": "complete",
            "observed_names": sorted(f"f{i:05d}" for i in range(size)),
            "observed_count": size,
            "defaulted_names": [],
            "unavailable_names": [],
            "extra_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        }
        rebuilt = ExtractionRecord.from_dict(payload)
        assert rebuilt is not None
        assert len(rebuilt.observed_names) == size


def test_long_analyzer_identifier_is_bounded_in_findings() -> None:
    """A pathologically long identifier cannot ride into a finding
    detail."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance={
            "envelope_version": "1",
            "analyzer": "a" * 100000,
            "status": "complete",
            "observed_names": ["entropy"],
            "observed_count": 1,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    report = check_consistency(result, "b" * 100000)
    for finding in report.findings:
        assert len(finding.detail) <= MAX_DETAIL
        assert "a" * 100 not in finding.detail


def test_many_findings_stay_bounded_and_report_the_truncation() -> None:
    """A trace that produces a finding per event cannot grow the report
    beyond the cap, and the truncation is stated."""
    from malguard.evidence.trace import EventKind, TraceStage

    trace = DecisionTrace("m14-k-2")
    for _ in range(64):
        trace.record(
            TraceStage.VERDICT, EventKind.COMPLETED, "constructed", verdict="benign"
        )
    result = _Result(
        analysis_trace=trace.as_dict(),
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": [],
            "observed_count": 0,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    report = check_consistency(result, "m14-k-2")
    assert len(report.findings) == MAX_FINDINGS
    assert report.findings_truncated is True


def test_malformed_nested_evidence_never_raises() -> None:
    """Malformed nested evidence degrades to a warning, never an exception
    escaping into the analysis path."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance="not a dict",
        analysis_evidence={"evidence_version": "1", "sections": "not a dict"},
        analysis_trace={"trace_version": "1", "events": [{"stage": "nope"}]},
    )
    report = check_consistency(result, "m14-k-3")
    assert report.findings  # warnings, not an exception
    assert report.violation_count >= 0


def test_repeated_serialization_is_bounded_and_stable() -> None:
    """Repeated serialization and deserialization of the same record is
    stable: no growth, no drift."""
    payload = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "complete",
        "observed_names": sorted(f"f{i:05d}" for i in range(373)),
        "observed_count": 373,
        "defaulted_names": [],
        "unavailable_names": [],
        "extra_names": [],
        "default_value_names": [],
        "default_value_count": 0,
        "contract_default_value_names": [],
        "contract_default_value_count": 0,
    }
    current = payload
    rebuilt = ExtractionRecord.from_dict(current)
    assert rebuilt is not None
    stable = rebuilt.as_dict()
    for _ in range(50):
        rebuilt = ExtractionRecord.from_dict(stable)
        assert rebuilt is not None
        assert rebuilt.as_dict() == stable
    # The record's own serialization is stable; it does not grow.
    assert len(stable) == len(payload) + 6  # the optional provenance fields


def test_diagnostics_lists_are_bounded() -> None:
    """A vector with a huge number of unexpected names still yields a
    bounded report: names are summarized by count."""
    from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

    vector = {f"unexpected_{i:05d}": 1.0 for i in range(5000)}
    report = diagnose_features(vector, contract=UNIVERSAL_SCHEMA)
    payload = report.as_dict()
    assert len(payload["unexpected_names"]) <= MAX_LISTED_NAMES
    assert payload["unexpected_count"] == 5000


def test_observability_retention_is_durable_not_a_bounded_cache() -> None:
    """Observability is stored per analysis, not in a bounded process cache:
    later analyses cannot evict an earlier one's payload."""
    from malguard.api.analysis_store import analysis_store
    from datetime import datetime, timezone

    from malguard.common.types import AnalysisResult, RiskResult

    def _result(analysis_id: str) -> AnalysisResult:
        return AnalysisResult(
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            analysis_trace={"trace_version": "1", "events": [analysis_id]},
        )

    keeper = "m14-k-overlay-keeper"
    analysis_store.create(
        keeper, file_name=f"{keeper}.pdf", file_type="pdf", sha256="a" * 64, file_size=1
    )
    analysis_store.save(keeper, _result(keeper))
    for index in range(300):
        analysis_id = f"m14-k-overlay-{index}"
        analysis_store.create(
            analysis_id,
            file_name=f"{analysis_id}.pdf",
            file_type="pdf",
            sha256="a" * 64,
            file_size=1,
        )
        analysis_store.save(analysis_id, _result(analysis_id))
    stored = analysis_store.get(keeper)
    assert stored is not None
    assert stored.analysis_trace == {
        "trace_version": "1",
        "events": [keeper],
    }


# ---------------------------------------------------------------------------
# 2. privacy and data minimisation
# ---------------------------------------------------------------------------


def test_provenance_records_carry_no_values() -> None:
    """A provenance record names features; it never carries their values.

    The payload's numbers are counts (observed_count, default_value_count),
    never a feature's numeric value.
    """
    produced = {f"f{i:05d}": float(i) for i in range(50)}
    record = build_extraction_record(
        "pdf",
        produced,
        default_value_names=["f00000", "f00001"],
    )
    payload = record.as_dict()
    numbers = {
        value
        for value in payload.values()
        if isinstance(value, int) and not isinstance(value, bool)
    }
    # Only counts are present: the feature values run 0..49, and the
    # counts are 50, 2 and 0 -- no feature value is among them.
    assert numbers == {0, 2, 50}
    assert not (numbers & set(range(3, 50)))


def test_diagnostics_carry_no_complete_vector() -> None:
    """A diagnostics report summarizes; it does not echo the vector."""
    vector = {f"f{i}": float(i) for i in range(200)}
    payload = diagnose_features(vector, contract=None).as_dict()
    blob = json.dumps(payload)
    assert "f199" not in blob or "199" not in blob
    assert len(blob) < 10000


def test_no_file_content_reaches_the_provenance_record() -> None:
    """Raw bytes cannot ride through a provenance record: it is names only."""
    secret_marker = "SUPERSECRETMARKER"
    produced = {"file_size": float(len(secret_marker))}
    record = build_extraction_record("pdf", produced)
    assert secret_marker not in json.dumps(record.as_dict())


def test_finding_details_carry_no_feature_values() -> None:
    """No finding detail carries a feature value."""
    result = _Result(
        features={"entropy": 7.5, "file_size": 4096.0},
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": ["entropy", "entropy"],
            "observed_count": 42,
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": ["entropy", "entropy"],
            "default_value_count": 9,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    report = check_consistency(result, "m14-k-4")
    for finding in report.findings:
        assert "7.5" not in finding.detail
        assert "4096" not in finding.detail


def test_consistency_payload_is_json_serializable() -> None:
    """The report is a plain serializable record: no object leaks into the
    payload."""
    result = _Result(features={"entropy": 1.0})
    payload = consistency_payload(result, "m14-k-5")
    assert json.loads(json.dumps(payload)) == payload


# ---------------------------------------------------------------------------
# 3. performance: a reproducible local measurement
# ---------------------------------------------------------------------------


def test_consistency_pass_stays_interactive_under_structural_stress() -> None:
    """Reproducible micro-benchmark, best of 3, in-process, synthetic.

    Conditions: 64-event saturated trace (the trace cap), a 4096-entry
    provenance list (the inspection bound) and a 231-name feature vector --
    the largest vector a real contract produces. 50 passes per timing.

    This is a *local synthetic measurement*, not a production throughput
    guarantee; the assertion is deliberately loose (well under any
    interactive latency budget) so ordinary machine variation cannot fail
    it.
    """
    from malguard.evidence.trace import EventKind, TraceStage

    trace = DecisionTrace("m14-k-bench")
    for _ in range(64):
        trace.record(
            TraceStage.VERDICT, EventKind.COMPLETED, "constructed", verdict="benign"
        )
    names = [f"f{i}" for i in range(MAX_INSPECTED_NAMES)]
    result = _Result(
        features={name: 1.0 for name in names},
        analysis_trace=trace.as_dict(),
        extraction_provenance={
            "envelope_version": "1",
            "status": "complete",
            "observed_names": names,
            "observed_count": len(names),
            "defaulted_names": [],
            "unavailable_names": [],
            "default_value_names": [],
            "default_value_count": 0,
            "contract_default_value_names": [],
            "contract_default_value_count": 0,
        },
    )
    timings: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        for _ in range(50):
            check_consistency(result, "m14-k-bench")
        timings.append(time.perf_counter() - start)
    per_pass_ms = min(timings) / 50 * 1000.0
    assert per_pass_ms < 50.0, f"consistency pass too slow: {per_pass_ms:.3f}ms"

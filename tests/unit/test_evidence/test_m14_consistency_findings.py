"""WS-G (M14): the M14 consistency findings, each with its full duty.

Every new finding must satisfy the milestone's four-point duty, and this
file is that duty, executable:

1. a precise invariant (each test's docstring),
2. a reproducible violation of it,
3. a valid case that must NOT trigger it, and
4. an actionable detail (the finding says what is wrong, in counts and
   stage vocabulary only -- never a feature value, never file content).

The findings under test (M14 WS-G):

* ``extraction_count_mismatch``  -- a recorded count disagrees with the
  length of the list it counts.
* ``duplicate_provenance_names`` -- a provenance list repeats a name.
* ``provenance_outside_observed`` -- a policy-filled name is not among the
  names the envelope lists as observed.
* ``extraction_features_unaccounted`` -- the envelope's observed names and
  the feature vector disagree (a warning: an under-reporting, not a
  contradiction).

The checker's M13 properties are re-asserted here: read-only, deterministic,
bounded, no value leakage, and never able to change an analysis outcome.
"""

from __future__ import annotations

from typing import Any

from malguard.evidence.consistency import (
    MAX_DETAIL,
    MAX_FINDINGS,
    check_consistency,
    consistency_payload,
)

# ---------------------------------------------------------------------------
# helpers: a minimal completed result with a controllable extraction envelope
# ---------------------------------------------------------------------------


class _Result:
    """The smallest object the checker reads."""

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


def _envelope(**overrides: Any) -> dict[str, Any]:
    envelope = {
        "envelope_version": "1",
        "analyzer": "pdf",
        "status": "partial",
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
        "validation_ref": None,
        "contract_id": "universal-v1",
        "contract_version": "1.0.0",
    }
    envelope.update(overrides)
    return envelope


def _codes(report) -> list[str]:
    return [finding.code for finding in report.findings]


def _findings(report, code: str) -> list[Any]:
    return [finding for finding in report.findings if finding.code == code]


# ---------------------------------------------------------------------------
# 1. extraction_count_mismatch
# ---------------------------------------------------------------------------


def test_count_mismatch_is_reported() -> None:
    """Invariant: every recorded count equals the length of the list it
    counts. Violation: ``observed_count`` claims 2 while three names are
    listed."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "file_size", "extra"],
            observed_count=2,
        ),
    )
    report = check_consistency(result, "a-1")
    assert "extraction_count_mismatch" in _codes(report)
    finding = _findings(report, "extraction_count_mismatch")[0]
    assert finding.severity == "violation"
    # Actionable: the detail names the two fields that disagree.
    assert "observed_count" in finding.detail
    assert "observed_names" in finding.detail


def test_count_mismatch_does_not_fire_on_a_consistent_envelope() -> None:
    """Valid case: counts that match their lists produce no finding."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(),
    )
    report = check_consistency(result, "a-2")
    assert "extraction_count_mismatch" not in _codes(report)


def test_count_mismatch_does_not_fire_when_the_count_is_absent() -> None:
    """Valid case: a legacy envelope without counts cannot disagree with
    them; an absent field is not a mismatch."""
    legacy = _envelope()
    legacy.pop("observed_count")
    legacy.pop("default_value_count")
    legacy.pop("contract_default_value_count")
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=legacy,
    )
    report = check_consistency(result, "a-3")
    assert "extraction_count_mismatch" not in _codes(report)


def test_count_mismatch_ignores_malformed_field_types() -> None:
    """Valid case: a malformed count (not an integer) is the record's own
    problem; the checker must not raise and must not invent a mismatch."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(observed_count="two"),
    )
    report = check_consistency(result, "a-4")
    assert "extraction_count_mismatch" not in _codes(report)


# ---------------------------------------------------------------------------
# 2. duplicate_provenance_names
# ---------------------------------------------------------------------------


def test_duplicate_provenance_names_are_reported() -> None:
    """Invariant: a provenance list never repeats a name. Violation: the
    observed list names ``entropy`` twice."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "entropy"],
            observed_count=2,
        ),
    )
    report = check_consistency(result, "b-1")
    assert "duplicate_provenance_names" in _codes(report)
    finding = _findings(report, "duplicate_provenance_names")[0]
    assert finding.severity == "violation"
    assert "observed_names" in finding.detail


def test_duplicate_provenance_names_do_not_fire_on_unique_lists() -> None:
    """Valid case: unique names in every list produce no finding."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(),
    )
    report = check_consistency(result, "b-2")
    assert "duplicate_provenance_names" not in _codes(report)


def test_duplicate_in_any_provenance_list_is_caught() -> None:
    """Invariant: the rule covers every provenance list, not only the
    observed one."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(
            default_value_names=["file_size", "file_size"],
            default_value_count=2,
        ),
    )
    report = check_consistency(result, "b-3")
    assert "duplicate_provenance_names" in _codes(report)
    detail = _findings(report, "duplicate_provenance_names")[0].detail
    assert "default_value_names" in detail


# ---------------------------------------------------------------------------
# 3. provenance_outside_observed
# ---------------------------------------------------------------------------


def test_provenance_outside_observed_is_reported() -> None:
    """Invariant: a name the envelope claims as policy-filled must also be
    among the names it lists as observed. Violation: ``file_size`` is
    policy-filled but never observed."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy"],
            observed_count=1,
            default_value_names=["file_size"],
            default_value_count=1,
        ),
    )
    report = check_consistency(result, "c-1")
    assert "provenance_outside_observed" in _codes(report)
    finding = _findings(report, "provenance_outside_observed")[0]
    assert finding.severity == "violation"
    assert "default_value_names" in finding.detail


def test_provenance_outside_observed_does_not_fire_for_observed_names() -> None:
    """Valid case: a policy-filled name that *is* observed is the normal
    M13 shape and must not be reported."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(
            default_value_names=["file_size"],
            default_value_count=1,
        ),
    )
    report = check_consistency(result, "c-2")
    assert "provenance_outside_observed" not in _codes(report)


def test_provenance_outside_observed_does_not_fire_without_a_claim() -> None:
    """Valid case: no policy-fill claim means nothing to contradict."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy"],
            observed_count=1,
        ),
    )
    report = check_consistency(result, "c-3")
    assert "provenance_outside_observed" not in _codes(report)


# ---------------------------------------------------------------------------
# 4. extraction_features_unaccounted (a warning, by design)
# ---------------------------------------------------------------------------


def test_feature_divergence_is_reported_as_a_warning() -> None:
    """Invariant: the envelope's observed names and the feature vector
    describe one extraction. Divergence: the envelope names a value the
    vector does not carry. Severity: warning -- an under-reporting is not a
    contradiction an operator can act on as a hard failure."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "file_size"],
            observed_count=2,
        ),
    )
    report = check_consistency(result, "d-1")
    assert "extraction_features_unaccounted" in _codes(report)
    finding = _findings(report, "extraction_features_unaccounted")[0]
    assert finding.severity == "warning"


def test_feature_divergence_does_not_fire_when_both_agree() -> None:
    """Valid case: the production shape -- the envelope enumerates exactly
    the produced names -- produces no finding."""
    result = _Result(
        features={"entropy": 1.0, "file_size": 2.0},
        extraction_provenance=_envelope(),
    )
    report = check_consistency(result, "d-2")
    assert "extraction_features_unaccounted" not in _codes(report)


def test_feature_divergence_is_skipped_without_features() -> None:
    """Valid case: a legacy record whose feature vector was not persisted
    cannot be compared; an absent comparison is not a finding."""
    result = _Result(features={}, extraction_provenance=_envelope())
    report = check_consistency(result, "d-3")
    assert "extraction_features_unaccounted" not in _codes(report)


def test_feature_divergence_is_skipped_without_observed_names() -> None:
    """Valid case: an envelope without observed names states nothing that
    could disagree with the vector."""
    envelope = _envelope()
    envelope["observed_names"] = []
    envelope["observed_count"] = 0
    result = _Result(features={"entropy": 1.0}, extraction_provenance=envelope)
    report = check_consistency(result, "d-4")
    assert "extraction_features_unaccounted" not in _codes(report)


# ---------------------------------------------------------------------------
# The checker's M13 properties, re-asserted with the new findings in place
# ---------------------------------------------------------------------------


def test_checker_is_read_only() -> None:
    """Invariant: the checker mutates nothing it reads."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "entropy"],
            observed_count=5,
        ),
    )
    before = (
        dict(result.features),
        dict(result.extraction_provenance),
        result.verdict,
        result.status,
    )
    check_consistency(result, "e-1")
    after = (
        dict(result.features),
        dict(result.extraction_provenance),
        result.verdict,
        result.status,
    )
    assert before == after


def test_checker_is_deterministic() -> None:
    """Invariant: the same result always produces the same findings."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "entropy"],
            observed_count=5,
        ),
    )
    first = consistency_payload(result, "e-2")
    second = consistency_payload(result, "e-2")
    assert first == second


def test_details_never_carry_feature_values() -> None:
    """Invariant: no finding detail carries a feature value, a file path or
    file content -- counts and field names only."""
    result = _Result(
        features={"entropy": 7.5, "file_size": 1024.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "file_size", "entropy"],
            observed_count=9,
            default_value_names=["file_size", "file_size"],
            default_value_count=7,
        ),
    )
    report = check_consistency(result, "e-3")
    assert report.findings
    for finding in report.findings:
        assert "7.5" not in finding.detail
        assert "1024" not in finding.detail
        assert len(finding.detail) <= MAX_DETAIL


def test_finding_count_stays_bounded() -> None:
    """Invariant: the finding cap holds even when every new check triggers
    at once, and the truncation is reported rather than hidden."""
    from malguard.evidence.trace import DecisionTrace, EventKind, TraceStage

    trace = DecisionTrace("m14-bounds")
    for _ in range(64):
        trace.record(
            TraceStage.VERDICT,
            EventKind.COMPLETED,
            "constructed",
            verdict="benign",
        )
    result = _Result(
        features={f"f{i}": 1.0 for i in range(50)},
        extraction_provenance=_envelope(
            observed_names=[f"f{i}" for i in range(50)] + ["f0"],
            observed_count=1,
            default_value_names=["ghost", "ghost"],
            default_value_count=3,
            contract_default_value_names=["ghost2", "ghost2"],
            contract_default_value_count=4,
        ),
        analysis_trace=trace.as_dict(),
    )
    report = check_consistency(result, "e-4")
    assert len(report.findings) <= MAX_FINDINGS
    assert report.findings_truncated is True
    # The report says so explicitly rather than silently dropping the tail.
    assert report.as_dict()["findings_truncated"] is True


def test_new_findings_never_change_the_analysis_outcome() -> None:
    """Invariant: a finding is a statement about the recorded history; it
    cannot move a verdict, a score or a status."""
    result = _Result(
        features={"entropy": 1.0},
        extraction_provenance=_envelope(
            observed_names=["entropy", "entropy"],
            observed_count=9,
        ),
    )
    before = (result.verdict, result.risk_result.score, result.status)
    check_consistency(result, "e-5")
    after = (result.verdict, result.risk_result.score, result.status)
    assert before == after

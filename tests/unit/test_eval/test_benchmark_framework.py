"""Unit coverage for the detection benchmark framework.

``malguard/eval`` is the regression-benchmark layer: it couples a fixed
manifest of labelled cases with captured end-to-end verdicts and reports
confusion-matrix metrics whose undefined cases are ``None`` — never ``0`` —
while unresolved analyses (``inconclusive``/``failed``) stay in coverage
statistics instead of being silently counted as clean.
"""

from __future__ import annotations

import pytest

from malguard.eval.manifest import (
    DEMO_SYNTHETIC_MANIFEST,
    validate_manifest,
    verdict_of_captured_record,
)
from malguard.eval.metrics import (
    CaseRecord,
    accuracy,
    bench_summary,
    f1,
    fpr,
    precision,
    recall,
)

# ---------------------------------------------------------- undefined semantics


@pytest.mark.parametrize(
    ("metric", "args"),
    [
        (precision, (0, 0)),
        (recall, (0, 0)),
        (f1, (0, 0, 0)),
        (fpr, (0, 0)),
        (accuracy, (0, 0, 0, 0)),
    ],
)
def test_a_zero_denominator_metric_is_none_never_zero(metric, args) -> None:
    assert metric(*args) is None


def test_f1_is_none_when_precision_or_recall_is_undefined() -> None:
    assert f1(tp=0, fp=0, fn=4) is None, "no predicted positives -> undefined F1"
    assert f1(tp=0, fp=3, fn=0) is None, "zero/zero F1 is not definable"
    assert f1(tp=2, fp=2, fn=2) == pytest.approx(0.5)
    assert f1(tp=4, fp=0, fn=0) == pytest.approx(1.0)


def test_fpr_and_accuracy_compute_when_denominators_exist() -> None:
    assert fpr(fp=2, tn=8) == pytest.approx(0.2)
    assert accuracy(tp=5, fp=1, tn=3, fn=1) == pytest.approx(8 / 10)


# ------------------------------------------------------- unresolved handling


def test_inconclusive_and_failed_never_become_true_negatives() -> None:
    """The refusal cases must live in coverage, not in the TN cell — that is
    the difference between "cannot be computed" and "there were none"."""
    records = [
        CaseRecord(case_id="m", label="malicious", observed="malicious"),
        CaseRecord(case_id="r", label="malicious", observed="inconclusive"),
        CaseRecord(case_id="f", label="benign", observed="failed"),
        CaseRecord(case_id="c", label="benign", observed="benign"),
        CaseRecord(case_id="fp", label="benign", observed="malicious"),
    ]
    result = bench_summary(records)
    assert (result.tp, result.fp, result.tn, result.fn) == (1, 1, 1, 0)
    assert result.unresolved == {"inconclusive": 1, "failed": 1}
    assert result.resolved == 3
    assert result.coverage == pytest.approx(3 / 5)


def test_summary_publishes_none_for_every_undefined_metric() -> None:
    """A manifest where nothing got resolved must produce an all-None report:
    precision/recall/F1 say nothing here, and the coverage number is what
    honestly tells the operator that."""
    records = [
        CaseRecord(case_id="r1", label="malicious", observed="inconclusive"),
        CaseRecord(case_id="f1", label="benign", observed="failed"),
    ]
    summary = bench_summary(records).summary()
    assert summary["accuracy"] is None
    assert summary["precision"] is None
    assert summary["recall"] is None
    assert summary["f1"] is None
    assert summary["fpr"] is None
    assert summary["coverage"] == pytest.approx(0.0)
    assert summary["counts"]["unresolved"] == {"inconclusive": 1, "failed": 1}
    assert summary["counts"]["tn"] == 0


def test_the_demo_manifest_is_fully_synthetic_and_resolves_all_states() -> None:
    cases = validate_manifest(DEMO_SYNTHETIC_MANIFEST)
    assert cases, "the demo manifest ships as the reference format"
    assert all(case.synthetic for case in cases)

    captured = {
        "captured/demo-0001.json": {"verdict": "malicious"},
        "captured/demo-0002.json": {"verdict": "benign"},
        "captured/demo-0003.json": {"verdict": "inconclusive"},
        "captured/demo-0004.json": {"verdict": "failed"},
    }
    records = [
        CaseRecord(
            case_id=case.case_id,
            label=case.label,
            observed=verdict_of_captured_record(captured[case.analysis_ref]),
        )
        for case in cases
    ]
    result = bench_summary(records)
    # demo-0003 (label malicious, inconclusive) and demo-0004 (label benign,
    # failed) stay unresolved; they must not count as a clean or a miss.
    assert (result.tp, result.fp, result.tn, result.fn) == (1, 0, 1, 0)
    assert result.unresolved == {"inconclusive": 1, "failed": 1}
    report = result.summary()
    assert report["precision"] == pytest.approx(1.0)
    assert report["recall"] == pytest.approx(1.0)
    assert report["coverage"] == pytest.approx(0.5)


# ------------------------------------------------------------- record validity


def test_an_unknown_verdict_is_refused_not_classified() -> None:
    with pytest.raises(ValueError, match="not a real state|not one of"):
        verdict_of_captured_record({"verdict": "suspicious"})


def test_case_records_validate_label_and_observed() -> None:
    with pytest.raises(ValueError, match="label"):
        CaseRecord(case_id="x", label="unknown", observed="benign")
    with pytest.raises(ValueError, match="observed"):
        CaseRecord(case_id="x", label="benign", observed="suspicious")


# ------------------------------------------------------------ manifest honesty


def test_manifest_refuses_a_real_case_without_label_evidence() -> None:
    raw = {
        "manifest_version": "1.0.0",
        "cases": [
            {
                "case_id": "handlabelled-mystery",
                "analysis_ref": "captured/hm.json",
                "label": "malicious",
                "synthetic": False,
            }
        ],
    }
    with pytest.raises(ValueError, match="label_evidence"):
        validate_manifest(raw)


def test_manifest_refuses_an_undeclared_synthetic_flag() -> None:
    raw = {
        "manifest_version": "1.0.0",
        "cases": [
            {"case_id": "c1", "analysis_ref": "x", "label": "benign"}
        ],
    }
    with pytest.raises(ValueError, match="synthetic"):
        validate_manifest(raw)


def test_manifest_refuses_unknown_versions_and_duplicates() -> None:
    base_case = {"case_id": "c1", "analysis_ref": "x", "label": "benign", "synthetic": True}
    with pytest.raises(ValueError, match="manifest_version"):
        validate_manifest({"manifest_version": "9.9.9", "cases": [base_case]})
    with pytest.raises(ValueError, match="duplicate"):
        validate_manifest(
            {"manifest_version": "1.0.0", "cases": [base_case, dict(base_case)]}
        )
    with pytest.raises(ValueError, match="at least one"):
        validate_manifest({"manifest_version": "1.0.0", "cases": []})


def test_a_real_case_with_evidence_is_accepted() -> None:
    raw = {
        "manifest_version": "1.0.0",
        "cases": [
            {
                "case_id": "ember-pdf-heldout-row",
                "analysis_ref": "captured/row.json",
                "label": "malicious",
                "synthetic": False,
                "label_evidence": "ember2024 pdf *_test.jsonl official label",
            }
        ],
    }
    cases = validate_manifest(raw)
    assert cases[0].label_evidence.startswith("ember2024")


# ------------------------------------------- M9.1 readiness additions (2026-10)


def test_bench_summary_refuses_a_repeated_case_id() -> None:
    """The manifest layer refuses duplicate case ids at load, but records may
    also be built directly; the coupling itself must refuse to turn a repeated
    identifier into double-counted confusion cells (a verified gap)."""
    records = [
        CaseRecord(case_id="dup", label="malicious", observed="malicious"),
        CaseRecord(case_id="dup", label="malicious", observed="malicious"),
    ]
    with pytest.raises(ValueError, match="duplicate case_id"):
        bench_summary(records)
    # A fresh, unique set still couples even after a refusal — nothing was
    # mutated into a half-counted state.
    result = bench_summary(records[:1])
    assert (result.tp, result.unresolved) == (1, {})


def test_summary_publishes_its_contract_and_measurement_level() -> None:
    """A frozen summary must be interpretable without its surroundings: which
    verdict contract produced the cells, which states count as resolved, and
    that these are end-to-end verdict figures (this layer never publishes a
    model-level number; that is the split harness' job)."""
    summary = bench_summary(
        [CaseRecord(case_id="c", label="benign", observed="benign")]
    ).summary()
    assert summary["level"] == "end-to-end"
    assert summary["contract"]["observed_states"] == [
        "malicious",
        "benign",
        "inconclusive",
        "failed",
    ]
    assert summary["contract"]["resolved_states"] == ["malicious", "benign"]
    assert summary["contract"]["label_vocabulary"] == ["malicious", "benign"]


def test_provenance_is_echoed_onto_the_summary_and_defaults_to_empty() -> None:
    """Reproducibility context (manifest version, evaluation scope, dataset
    declaration, label provenance) is supplied by the caller and echoed
    verbatim; the layer never invents a claim about the data."""
    summary = bench_summary(
        [CaseRecord(case_id="s1", label="benign", observed="benign")],
        provenance={
            "manifest_version": "1.0.0",
            "evaluation_scope": "pdf",
            "dataset": "synthetic (in-repo fixtures)",
            "label_provenance": "declared synthetic; no real labels involved",
        },
    ).summary()
    assert summary["provenance"]["manifest_version"] == "1.0.0"
    assert summary["provenance"]["dataset"].startswith("synthetic")
    assert "real-world" not in str(summary["provenance"])

    plain = bench_summary(
        [CaseRecord(case_id="s2", label="benign", observed="benign")]
    ).summary()
    assert plain["provenance"] == {}


def test_a_malformed_input_case_is_representable_without_claimed_ground_truth() -> None:
    """M9.2 WS-D: a structurally invalid input that reaches inference has no
    defensible ground-truth label - a corrupted derivative never inherits its
    source's label. The framework's honest representation is therefore a
    *synthetic-declared* case whose note says exactly what the label claim is
    and is not. The counts below are what the coupling computes for such a
    case, and they mean here only what the declared synthetic provenance and
    the note say: an operational exercise of the framework semantics (a
    fabricated vector scored 'malicious' against a synthetic 'benign' claim)
    - not a real-world false-positive rate."""
    records = [
        CaseRecord(
            case_id="synthetic-fabricated-pdf-claim-scored",
            label="benign",
            observed="malicious",
            note=(
                "synthetic fabricated-vector case (M9.2): a contract-shaped"
                " vector from invalid bytes reached inference; the label is a"
                " declared synthetic claim, not measured malware ground truth"
            ),
        ),
        CaseRecord(
            case_id="synthetic-fabricated-pdf-claim-refused",
            label="malicious",
            observed="inconclusive",
            note="synthetic case: inference refused, so it stays in coverage",
        ),
    ]
    summary = bench_summary(
        records,
        provenance={
            "manifest_version": "1.0.0",
            "evaluation_scope": "fabricated-vector stage characterization (M9.2)",
            "dataset": "synthetic",
            "label_provenance": "declared synthetic; no measured ground truth exists",
        },
    ).summary()
    counts = summary["counts"]
    assert (counts["tp"], counts["fp"], counts["tn"], counts["fn"]) == (0, 1, 0, 0)
    assert counts["unresolved"] == {"inconclusive": 1}
    assert counts["total"] == 2 and summary["coverage"] == pytest.approx(0.5)
    assert summary["provenance"]["dataset"] == "synthetic"
    assert summary["level"] == "end-to-end"

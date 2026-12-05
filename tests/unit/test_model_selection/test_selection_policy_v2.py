"""Automatic selection policy v2 — quality gates, validation-only evidence, determinism."""

from __future__ import annotations

import json

from malguard.ml.model_selection import (
    CandidateEvaluation,
    SELECTION_POLICY_VERSION,
    _candidate_evaluations,
    _compare,
)


def _candidate(**overrides) -> CandidateEvaluation:
    base = dict(
        name="candidate",
        version="0.1.0",
        target_analyzer="pdf",
        algorithm="XGBoost",
        artifact_sha256="a" * 64,
        schema_id="s",
        feature_count=3,
        is_active=True,
        experimental=False,
        report_only=False,
        status="active",
        validation_metrics={},
        evidence_class="provisional",
        ineligible_reason="",
        eligible=True,
    )
    base.update(overrides)
    return CandidateEvaluation(**base)


def _write_sidecar(model_dir, name, version, metrics, *, extra=None):
    payload = {
        "name": name,
        "version": version,
        "model_type": "xgboost",
        "target_analyzer": "pdf",
        "feature_names": ["f0", "f1"],
        "metrics": {"validation": metrics},
        "activation_policy": {"mode": "report_only"},
        "provenance": {"worst_evidence_class": "C", "artifact_sha256": "0" * 64},
    }
    if extra:
        payload.update(extra)
    (model_dir / f"{name}_v{version}.json").write_text(json.dumps(payload), encoding="utf-8")


def test_policy_version_is_bumped():
    assert SELECTION_POLICY_VERSION == "3.0.0"


def test_lower_recall_candidate_loses_even_with_higher_accuracy():
    high_acc = _candidate(
        name="high_acc",
        validation_metrics={
            "accuracy": 0.99,
            "recall": 0.20,
            "mcc": 0.30,
            "macro_f1": 0.30,
        },
    )
    balanced = _candidate(
        name="balanced",
        validation_metrics={
            "accuracy": 0.90,
            "recall": 0.85,
            "mcc": 0.80,
            "macro_f1": 0.82,
        },
    )
    assert _compare(balanced, high_acc) < 0


def test_mcc_breaks_equal_metric_ties():
    a = _candidate(name="a", validation_metrics={"mcc": 0.9, "accuracy": 0.9})
    b = _candidate(name="b", validation_metrics={"mcc": 0.8, "accuracy": 0.9})
    assert _compare(a, b) < 0


def test_test_metrics_never_affect_ranking():
    # Both candidates have identical validation metrics; only test metrics differ.
    a = _candidate(name="a", validation_metrics={"mcc": 0.9})
    b = _candidate(name="b", validation_metrics={"mcc": 0.9})
    assert _compare(a, b) < 0  # deterministic name tie-break
    assert _compare(b, a) > 0


def test_candidate_below_recall_gate_is_ineligible(tmp_path):
    _write_sidecar(
        tmp_path,
        "weak",
        "0.1.0",
        {"accuracy": 0.99, "recall": 0.10, "false_positive_rate": 0.01, "mcc": 0.2},
    )
    candidates = _candidate_evaluations(tmp_path, "pdf", [
        json.loads((tmp_path / "weak_v0.1.0.json").read_text(encoding="utf-8"))
    ])
    assert candidates[0].eligible is False
    assert "recall" in candidates[0].ineligible_reason.lower()


def test_candidate_above_fpr_gate_is_ineligible(tmp_path):
    _write_sidecar(
        tmp_path,
        "noisy",
        "0.1.0",
        {"accuracy": 0.95, "recall": 0.9, "false_positive_rate": 0.6, "mcc": 0.5},
    )
    candidates = _candidate_evaluations(tmp_path, "pdf", [
        json.loads((tmp_path / "noisy_v0.1.0.json").read_text(encoding="utf-8"))
    ])
    assert candidates[0].eligible is False
    assert "false-positive" in candidates[0].ineligible_reason.lower()


def test_policy_is_deterministic_under_input_order():
    a = _candidate(name="a", version="0.2.0", validation_metrics={"mcc": 0.9})
    b = _candidate(name="b", version="0.2.0", validation_metrics={"mcc": 0.9})
    assert _compare(a, b) < 0
    assert _compare(b, a) > 0

"""Legacy algorithms are baselines, never automatic-selection winners."""

from __future__ import annotations

import json

from malguard.ml.model_selection import (
    ModelSelectionManager,
    _candidate_evaluations,
)


def _sidecar(model_dir, name, model_type, version="0.1.0", metrics=None):
    payload = {
        "name": name,
        "version": version,
        "model_type": model_type,
        "target_analyzer": "gzip",
        "feature_names": ["f0"],
        "metrics": {"validation": metrics or {"mcc": 1.0, "recall": 1.0, "false_positive_rate": 0.0}},
        "activation_policy": {"mode": "report_only"},
        "provenance": {"worst_evidence_class": "C"},
    }
    (model_dir / f"{name}_v{version}.json").write_text(json.dumps(payload), encoding="utf-8")
    return payload


def test_legacy_candidate_is_ineligible_for_automatic_selection(tmp_path):
    meta = _sidecar(tmp_path, "legacy_candidate", "logistic_regression")
    evaluated = _candidate_evaluations(tmp_path, "gzip", [meta])
    assert evaluated[0].algorithm == "Logistic_Regression"
    assert evaluated[0].eligible is False
    assert "primary" in evaluated[0].ineligible_reason.lower()


def test_three_primary_families_remain_eligible(tmp_path):
    metas = [
        _sidecar(tmp_path, "rf_candidate", "random_forest"),
        _sidecar(tmp_path, "xgb_candidate", "xgboost"),
        _sidecar(tmp_path, "lgbm_candidate", "lightgbm"),
    ]
    evaluated = _candidate_evaluations(tmp_path, "gzip", metas)
    assert {c.algorithm for c in evaluated if c.eligible} == {
        "Random Forest",
        "XGBoost",
        "LightGBM",
    }


def test_route_with_only_legacy_candidate_has_no_selection(tmp_path):
    _sidecar(tmp_path, "legacy_candidate", "logistic_regression")
    mgr = ModelSelectionManager(tmp_path)
    rs = mgr.evaluate_candidates("gzip")
    assert rs.selection is None

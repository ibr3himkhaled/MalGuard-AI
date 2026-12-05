"""Regression suite for repair_v3: feature-order tests (adapted from the
repair_v2 suite) + a new guard asserting that test metrics can never
influence candidate selection.

Run: pytest -q test_validation_selection_regression.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import joblib
import numpy as np
import pytest

REPO = Path(r"D:\MalGuard")
V3_DIR = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v3_validation_selected_2026-11-12"
MODEL_DIR = V3_DIR / "model"
sys.path.insert(0, str(V3_DIR))
sys.path.insert(0, str(REPO))

import validation_only_selection_impl as impl  # noqa: E402
from validation_only_selection_impl import (  # noqa: E402
    CANONICAL_LIST,
    MACRO_CORE,
    TestMetricLeakError,
    select_best_config,
    names_and_cols,
)
from malguard.ml.document_malware_schema import SCHEMA_ID  # noqa: E402


def _artifacts():
    return {p.stem: joblib.load(p) for p in sorted(MODEL_DIR.glob("*.joblib"))}


def _expected_variants():
    out = {}
    for fam, lst in impl.VARIANTS.items():
        for vname, drop in lst:
            out[f"govdocs1_repair_v3_{fam}_{vname}_candidate"] = set(drop)
    return out


# ------------------------------------------------------------------
# 1. Every rebuilt artifact exists
# ------------------------------------------------------------------
def test_all_nine_artifacts_exist():
    arts = _artifacts()
    missing = set(_expected_variants()) - set(arts)
    assert not missing, f"missing artifacts: {sorted(missing)}"
    assert len(arts) == 9


# ------------------------------------------------------------------
# 2. Canonical feature ordering (full 88 for full variants)
# ------------------------------------------------------------------
def test_full_variants_use_exactly_canonical_88():
    for name, a in _artifacts().items():
        drop = _expected_variants()[name]
        if drop:
            continue
        assert list(a["feature_names"]) == CANONICAL_LIST, name
        assert a["n_features"] == 88


# ------------------------------------------------------------------
# 3. Ablated variants are canonical subsequences with the exact drop list
# ------------------------------------------------------------------
def test_ablated_variants_are_exact_canonical_subsequences():
    for name, a in _artifacts().items():
        drop = _expected_variants()[name]
        if not drop:
            continue
        names = list(a["feature_names"])
        assert len(names) == 88 - len(drop), name
        assert set(CANONICAL_LIST) - set(names) == set(drop), name
        idx = [CANONICAL_LIST.index(n) for n in names]
        assert idx == sorted(idx), f"{name}: not a canonical subsequence"


# ------------------------------------------------------------------
# 4. Schema id and metadata
# ------------------------------------------------------------------
def test_schema_metadata():
    for name, a in _artifacts().items():
        assert a["feature_schema_id"] == SCHEMA_ID, name
        assert a["n_features"] == len(a["feature_names"]), name


# ------------------------------------------------------------------
# 5. Inactive experimental markers
# ------------------------------------------------------------------
def test_all_artifacts_inactive_and_experimental():
    for name, a in _artifacts().items():
        assert a["is_active"] is False, name
        assert a["experimental"] is True, name


# ------------------------------------------------------------------
# 6. Declared selected config matches the recorded selection evidence
# ------------------------------------------------------------------
def test_declared_config_matches_selection_evidence():
    sel = pytest.importorskip("json")
    import json as _json
    evidence = _json.loads(
        (REPO / "experiments" / "govdocs1_macro_robustness" / "audit"
         / "validation_only_model_selection_2026-11-12" / "selected_configurations.json").read_text())
    for name, a in _artifacts().items():
        ev = evidence["variants"][name]
        assert a["config"] == ev["selected_config"], name
        assert abs(a["threshold"] - ev["selected_threshold"]) < 1e-12, name
        assert ev["selection_basis"] == "validation_only", name


# ------------------------------------------------------------------
# 7. Feature-name list integrity (no duplicates, matches names sha)
# ------------------------------------------------------------------
def test_feature_names_sha_matches_manifest():
    import json as _json
    manifest = _json.loads(
        (REPO / "experiments" / "govdocs1_macro_robustness" / "audit"
         / "validation_only_model_selection_2026-11-12" / "training_manifest.json").read_text())
    for name, a in _artifacts().items():
        sha = impl.names_sha256(a["feature_names"])
        assert sha == manifest["variants"][name]["feature_names_sha256"], name


# ------------------------------------------------------------------
# 8. Artifact checksums match the recorded freeze checksums
# ------------------------------------------------------------------
def test_artifact_checksums_match_model_checksums():
    import hashlib
    import json as _json
    chk = _json.loads(
        (REPO / "experiments" / "govdocs1_macro_robustness" / "audit"
         / "validation_only_model_selection_2026-11-12" / "model_checksums.json").read_text())
    for name, d in chk["artifacts"].items():
        p = MODEL_DIR / f"{name}.joblib"
        assert hashlib.sha256(p.read_bytes()).hexdigest() == d["sha256"], name


# ------------------------------------------------------------------
# 9. NEW: test metrics can never influence candidate selection
# ------------------------------------------------------------------
def test_selection_refuses_test_metrics_and_follows_validation_order():
    a = {"config_name": "A", "val_metrics": {"mcc": 0.90, "f1": 0.95}}
    b = {"config_name": "B", "val_metrics": {"mcc": 0.95, "f1": 0.90}}
    c = {"config_name": "C", "val_metrics": {"mcc": 0.95, "f1": 0.97}}
    # selection follows validation ordering
    assert select_best_config([a, b, c])["config_name"] == "C"
    # tie on mcc -> higher validation f1 wins (not test anything)
    tie = [dict(a, val_metrics=dict(a["val_metrics"], mcc=0.95)),
           c]
    assert select_best_config(tie)["config_name"] == "C"
    # any test-metric key must be refused
    contaminated = dict(b, test_metrics={"mcc": 0.99})
    with pytest.raises(TestMetricLeakError):
        select_best_config([a, contaminated, c])
    for key in ("test_mcc", "test", "test_roc_auc", "test_prob"):
        with pytest.raises(TestMetricLeakError):
            select_best_config([a, dict(b, **{key: 1.0})])

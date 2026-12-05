"""Validation-only model-selection implementation for repair_v3.

Root cause being repaired: retrain_repair.py lines 451-459 selected each
variant's best configuration with `met = _binary_metrics(y[te], ...)` /
`score = (met["mcc"], ...)` — test-set metrics influenced model selection.
The original methodology (scripts/ml/cic_trap4phish_train.py, stage 4,
line 326) selects the best configuration by VALIDATION MCC with ties broken
by validation F1:

    best = max(results, key=lambda r: (val_mcc, val_f1))

This module is the single point where configuration selection happens, and it
structurally refuses any result dict that carries test-metric keys.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np

REPO = Path(r"D:\MalGuard")
REPAIR_V2 = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v2"
V3_DIR = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v3_validation_selected_2026-11-12"
AUD_DIR = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "validation_only_model_selection_2026-11-12"

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPAIR_V2) not in sys.path:
    sys.path.insert(0, str(REPAIR_V2))

from repair_lib import CANONICAL_LIST, N_CANONICAL, concatenate_aligned, validate_feature_names  # noqa: E402,F401
from malguard.ml.document_malware_schema import SCHEMA_ID  # noqa: E402
from malguard.ml.training.binary_metrics import binary_metrics, select_threshold  # noqa: E402

SEED = 20261112  # repair-established seed (unchanged from repair_v2)

#: Keys that indicate test data reached the selection stage. Selection is
#: validation-only; if any of these appear in a candidate result, stop.
TEST_METRIC_KEYS = frozenset({
    "test_metrics", "test", "test_mcc", "test_f1", "test_roc_auc", "test_prob",
    "y_test", "test_pred", "test_prob", "test_threshold_metrics",
})

VALIDATION_METRIC_KEYS = ("mcc", "f1", "precision", "recall")


class TestMetricLeakError(RuntimeError):
    """Raised when test-metric data is presented to the selection function."""


def select_best_config(results):
    """Select the best configuration using VALIDATION metrics only.

    Reproduces cic_trap4phish_train.py line 326 exactly:
        best = max(results, key=lambda r: (val_mcc, val_f1))

    Each result must carry its validation metrics under "val_metrics".
    Any result containing a test-metric key raises TestMetricLeakError.
    """
    cleaned = []
    for i, r in enumerate(results):
        leaked = TEST_METRIC_KEYS & set(r)
        if leaked:
            raise TestMetricLeakError(
                f"result[{i}] (cfg={r.get('config_name', '?')}) carries test-metric "
                f"key(s) {sorted(leaked)} — test data must never influence selection")
        vm = r.get("val_metrics")
        if not isinstance(vm, dict) or not all(k in vm for k in ("mcc", "f1")):
            raise ValueError(f"result[{i}] lacks validation metrics (mcc, f1)")
        cleaned.append(r)
    if not cleaned:
        raise ValueError("no candidate results provided")
    best = max(cleaned, key=lambda r: (r["val_metrics"]["mcc"], r["val_metrics"]["f1"]))
    return best


def evaluate_config_on_validation(cfg, model, X_val, y_val):
    """Original per-config sequence: validation threshold by MCC, then val metrics.

    Reproduces cic_trap4phish_train.py lines 315-325 with validation arrays only.
    """
    val_prob = model.predict_proba(X_val)[:, 1]
    choice = select_threshold(
        y_val, val_prob,
        objective=lambda t, yp=val_prob, yv=y_val: binary_metrics(yv, yp, threshold=float(t)).mcc,
        name="mcc",
    )
    thr = float(choice.value)
    from dataclasses import asdict
    val_metrics = asdict(binary_metrics(y_val, val_prob, threshold=thr))
    return {
        "config_name": cfg["name"],
        "config_params": cfg["params"],
        "model_type": cfg["model_type"],
        "seed": SEED,
        "threshold": thr,
        "threshold_choice": choice,          # ThresholdChoice (validation-selected)
        "val_prob": val_prob,
        "val_metrics": val_metrics,          # dict of validation metrics (asdict)
    }


# ---------------------------------------------------------------------
# Variant definitions (identical identities to repair_v2 — unchanged)
# ---------------------------------------------------------------------
MACRO_CORE = [
    "activex_scripting_token_count_log1p", "macro_vba_present_anywhere",
    "ole_macro_stream_count_log1p", "ole_vba_marker", "ole_mbd_stream_count_log1p",
    "ooxml_vba_project_entry_count_log1p", "ooxml_macro_bin_entry_count_log1p",
    "vba_keyword_token_count_log1p", "zip_vba_project_present",
    "ooxml_activex_entry_count_log1p", "dde_auto_token_count_log1p",
]

VARIANTS = {
    "excel": [
        ("pilot_repro_full", ()),
        ("pilot_repro_no_activex", ("activex_scripting_token_count_log1p",)),
        ("pilot_repro_no_macro_core", tuple(MACRO_CORE)),
        ("macro_benign_included", ()),
        ("no_activex_plus_macro_benign", ("activex_scripting_token_count_log1p",)),
        ("no_macro_core_plus_macro_benign", tuple(MACRO_CORE)),
    ],
    "word": [
        ("pilot_repro_full", ()),
        ("pilot_repro_no_activex", ("activex_scripting_token_count_log1p",)),
        ("pilot_repro_no_macro_core", tuple(MACRO_CORE)),
    ],
}


def include_macro_for(fam: str, vname: str) -> bool:
    """Same rule as retrain_repair.py line 444."""
    return vname.endswith("plus_macro_benign") or (fam == "excel" and vname == "macro_benign_included")


def artifact_name(fam: str, vname: str) -> str:
    return f"govdocs1_repair_v3_{fam}_{vname}_candidate"


def names_and_cols(drop) -> tuple[list[int], list[str]]:
    cols = [i for i, k in enumerate(CANONICAL_LIST) if k not in set(drop)]
    names = [CANONICAL_LIST[i] for i in cols]
    validate_feature_names(names, exact=(len(drop) == 0))
    return cols, names


def names_sha256(names) -> str:
    return hashlib.sha256(json.dumps(list(names)).encode()).hexdigest()

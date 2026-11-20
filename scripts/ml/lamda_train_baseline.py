"""LAMDA baseline training experiment (dataset-quality measurement).

This is NOT a production candidate. It measures the inherent quality of the
acquired LAMDA Baseline corpus so the dataset decision (Section 15) is backed by
real measured numbers rather than publisher claims.

It reuses malguard.ml.training.binary_metrics (Youden-J threshold) and
SelectionLedger-aware temporal partitioning via year_month.

Artifacts are written under E:/MalGuard_External/android/lamda_baseline/processed/.
No production model, schema, threshold, or serving code is touched.

Run:
    python -m scripts.ml.lamda_train_baseline
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import lightgbm as lgb
import numpy as np
import scipy.sparse as sp
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from xgboost import XGBClassifier

from malguard.ml.training.binary_metrics import binary_metrics, select_threshold

BASE = Path(os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline"))
PROC = BASE / "processed"
MATRIX = PROC / "lamda_baseline.npz"
META = PROC / "lamda_baseline_meta.npz"
OUTDIR = PROC / "baseline_experiment"
OUTDIR.mkdir(parents=True, exist_ok=True)

# Temporal split by year_month: strict chronological holdout.
TRAIN_YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020]
VALID_YEAR = 2021
TEST_YEARS = [2022, 2023, 2024, 2025]

SEED = 20261104


def load_corpus() -> tuple[sp.csr_matrix, np.ndarray, np.ndarray]:
    X = sp.load_npz(str(MATRIX))
    z = np.load(str(META), allow_pickle=True)
    y = z["y"].astype(np.int64)
    ym = z["year_months"].astype(object)
    return X, y, ym


def split_indices(ym: np.ndarray) -> dict[str, np.ndarray]:
    train_mask = np.array([int(str(v)[:4]) in TRAIN_YEARS for v in ym])
    valid_mask = np.array([int(str(v)[:4]) == VALID_YEAR for v in ym])
    test_mask = np.array([int(str(v)[:4]) in TEST_YEARS for v in ym])
    return {
        "train": np.nonzero(train_mask)[0],
        "valid": np.nonzero(valid_mask)[0],
        "test": np.nonzero(test_mask)[0],
    }


def run_model(name: str, model, Xtr, ytr, Xva, yva, Xte, yte) -> dict:
    model.fit(Xtr, ytr)
    va_score = model.predict_proba(Xva)[:, 1]
    te_score = model.predict_proba(Xte)[:, 1]

    # Threshold chosen on validation via Youden's J.
    thr = float(select_threshold(yva, va_score, name="youden_j").value)
    va_metrics = binary_metrics(yva, va_score, threshold=thr)
    te_metrics = binary_metrics(yte, te_score, threshold=thr)

    return {
        "model": name,
        "threshold": thr,
        "validation": va_metrics.to_dict(),
        "test": te_metrics.to_dict(),
        "roc_auc_validation": float(roc_auc_score(yva, va_score)),
        "roc_auc_test": float(roc_auc_score(yte, te_score)),
        "n_train": int(Xtr.shape[0]),
        "n_valid": int(Xva.shape[0]),
        "n_test": int(Xte.shape[0]),
        "pos_train": int(ytr.sum()),
        "pos_valid": int(yva.sum()),
        "pos_test": int(yte.sum()),
    }


def main() -> None:
    X, y, ym = load_corpus()
    idx = split_indices(ym)
    Xtr, ytr = X[idx["train"]], y[idx["train"]]
    Xva, yva = X[idx["valid"]], y[idx["valid"]]
    Xte, yte = X[idx["test"]], y[idx["test"]]

    results: list[dict] = []
    scale_pos_weight = float((ytr == 0).sum()) / max(1, int(ytr.sum()))
    # Logistic Regression (sparse-compatible linear baseline).
    lr = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=1,
        solver="saga",
    )
    results.append(run_model("logistic_regression", lr, Xtr, ytr, Xva, yva, Xte, yte))

    # LightGBM (sparse-compatible).
    lgb_model = lgb.LGBMClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.05,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=2,
        verbosity=-1,
    )
    results.append(
        run_model("lightgbm", lgb_model, Xtr, ytr, Xva, yva, Xte, yte)
    )

    # XGBoost (sparse-compatible).
    xgb = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.05,
        scale_pos_weight=scale_pos_weight,
        random_state=SEED,
        n_jobs=2,
        verbosity=0,
    )
    results.append(run_model("xgboost", xgb, Xtr, ytr, Xva, yva, Xte, yte))

    out_path = OUTDIR / "baseline_results.json"
    out_path.write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    print(f"\nWROTE {out_path}")


if __name__ == "__main__":
    main()

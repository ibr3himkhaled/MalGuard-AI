#!/usr/bin/env python
"""Train and evaluate APK malware detection models using LAMDA Baseline dataset."""

from __future__ import annotations

import hashlib
import json
import os
import pickle
import time
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix,
    f1_score, precision_score, recall_score, roc_auc_score,
    average_precision_score, brier_score_loss, matthews_corrcoef
)
from xgboost import XGBClassifier

# Paths
DATA_DIR = Path("E:/Malguard_External/android/lamda_baseline/processed")
MAPPING_CSV = Path("E:/Malguard_External/android/lamda_baseline/Baseline/feature_mapping.csv")
VOCAB_TXT = Path("E:/Malguard_External/android/lamda_baseline/Baseline/vocabulary_selected.txt")
RESULTS_DIR = Path("experiments/apk_lamda_parity/results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
EXP_DIR = Path("experiments/apk_candidate")
EXP_DIR.mkdir(parents=True, exist_ok=True)

SEED = 20261104


def load_data() -> tuple[csr_matrix, np.ndarray, np.ndarray, np.ndarray]:
    """Load the LAMDA Baseline dataset."""
    print("Loading data...")
    data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
    X = csr_matrix((data['data'], data['indices'], data['indptr']), shape=data['shape'])
    meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
    y = meta['y'].astype(np.int64)
    hashes = meta['hashes']
    year_months = meta['year_months']
    splits = meta['splits']
    print(f"Total samples: {X.shape[0]}")
    print(f"Features: {X.shape[1]}")
    print(f"Benign: {np.sum(y == 0)}, Malicious: {np.sum(y == 1)}")
    return X, y, year_months, hashes


def create_temporal_splits(year_months: np.ndarray) -> dict[str, np.ndarray]:
    """Create temporal splits based on year_month."""
    year_month_str = np.array([str(ym) for ym in year_months])
    train_mask = np.array([int(ym[:4]) <= 2020 for ym in year_month_str])
    val_mask = np.array([int(ym[:4]) == 2021 for ym in year_month_str])
    test_mask = np.array([int(ym[:4]) >= 2022 for ym in year_month_str])
    return {
        "train": np.where(train_mask)[0],
        "validation": np.where(val_mask)[0],
        "test": np.where(test_mask)[0]
    }


def verify_split_integrity(year_months: np.ndarray, hashes: np.ndarray,
                           split_indices: dict[str, np.ndarray]) -> bool:
    """Verify no hash overlap across splits."""
    hashes_list = list(hashes)
    hashes_train = set(hashes_list[i] for i in split_indices["train"])
    hashes_val = set(hashes_list[i] for i in split_indices["validation"])
    hashes_test = set(hashes_list[i] for i in split_indices["test"])
    overlap_tv = hashes_train & hashes_val
    overlap_tt = hashes_train & hashes_test
    overlap_vt = hashes_val & hashes_test
    if overlap_tv or overlap_tt or overlap_vt:
        print(f"WARNING: Hash overlap detected!")
        print(f"  train & val: {len(overlap_tv)}")
        print(f"  train & test: {len(overlap_tt)}")
        print(f"  val & test: {len(overlap_vt)}")
        return False
    print("No hash overlap across splits: OK")
    return True


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray,
                    y_prob: np.ndarray) -> dict[str, float]:
    """Compute comprehensive metrics."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    metrics = {
        "accuracy": accuracy_score(y_true, y_pred),
        "balanced_accuracy": balanced_accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "mcc": matthews_corrcoef(y_true, y_pred),
        "roc_auc": roc_auc_score(y_true, y_prob),
        "pr_auc": average_precision_score(y_true, y_prob),
        "brier": brier_score_loss(y_true, y_prob),
        "fpr": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
        "fnr": fn / (fn + tp) if (fn + tp) > 0 else 0.0,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }
    return metrics


def select_threshold(y_true: np.ndarray, y_prob: np.ndarray,
                     method: str = "youden") -> tuple[float, dict]:
    """Select threshold based on validation data."""
    from sklearn.metrics import roc_curve
    fpr, tpr, thresholds = roc_curve(y_true, y_prob)
    if method == "youden":
        j_scores = tpr - fpr
        best_idx = np.argmax(j_scores)
        best_threshold = thresholds[best_idx]
    elif method == "max_mcc":
        best_mcc = -1
        best_threshold = 0.5
        for thresh in thresholds:
            y_pred = (y_prob >= thresh).astype(int)
            mcc = matthews_corrcoef(y_true, y_pred)
            if mcc > best_mcc:
                best_mcc = mcc
                best_threshold = thresh
        return best_threshold, {"method": "max_mcc", "threshold": best_threshold, "mcc": best_mcc}
    elif method == "fpr_constraint":
        valid = fpr <= 0.01
        if np.any(valid):
            valid_idx = np.where(valid)[0]
            best_idx = valid_idx[np.argmax(tpr[valid_idx])]
            best_threshold = thresholds[best_idx]
        else:
            j_scores = tpr - fpr
            best_idx = np.argmax(j_scores)
            best_threshold = thresholds[best_idx]
        return best_threshold, {"method": "fpr_1pct", "threshold": best_threshold, "fpr": fpr[best_idx]}
    return best_threshold, {"method": method, "threshold": best_threshold}


def train_logistic_regression(X_train: csr_matrix, y_train: np.ndarray,
                              X_val: csr_matrix, y_val: np.ndarray) -> dict:
    """Train Logistic Regression with class balancing."""
    print("Training Logistic Regression...")
    n_pos = np.sum(y_train)
    n_neg = len(y_train) - n_pos
    class_weight = {0: 1.0, 1: n_neg / n_pos} if n_pos > 0 else {0: 1.0, 1: 1.0}
    model = LogisticRegression(
        penalty='l2', C=1.0, class_weight=class_weight,
        max_iter=1000, random_state=SEED, solver='saga', verbose=0
    )
    start = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - start
    y_val_prob = model.predict_proba(X_val)[:, 1]
    return {"model": model, "train_time": train_time,
            "y_val_prob": y_val_prob,
            "params": {"C": 1.0, "class_weight": class_weight}}


def train_lightgbm(X_train: csr_matrix, y_train: np.ndarray,
                   X_val: csr_matrix, y_val: np.ndarray) -> dict:
    """Train LightGBM model."""
    print("Training LightGBM...")
    n_pos = np.sum(y_train)
    n_neg = len(y_train) - n_pos
    scale_pos_weight = n_neg / n_pos if n_pos > 0 else 1.0
    model = lgb.LGBMClassifier(
        n_estimators=500, max_depth=8, learning_rate=0.05,
        scale_pos_weight=scale_pos_weight, random_state=SEED,
        n_jobs=2, verbosity=-1, objective='binary',
        num_leaves=63, min_child_samples=20,
        subsample=0.8, colsample_bytree=0.8,
    )
    start = time.time()
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)],
              eval_metric='auc',
              callbacks=[lgb.early_stopping(50, verbose=False)])
    train_time = time.time() - start
    y_val_prob = model.predict_proba(X_val)[:, 1]
    return {
        "model": model, "train_time": train_time,
        "y_val_prob": y_val_prob,
        "params": {"n_estimators": 500, "scale_pos_weight": scale_pos_weight}
    }


def train_xgboost(X_train: csr_matrix, y_train: np.ndarray,
                  X_val: csr_matrix, y_val: np.ndarray) -> dict:
    """Train XGBoost model."""
    print("Training XGBoost...")
    n_pos = np.sum(y_train)
    n_neg = len(y_train) - n_pos
    scale_pos_weight = n_neg / n_pos if n_pos > 0 else 1.0
    model = XGBClassifier(
        n_estimators=500, max_depth=8, learning_rate=0.05,
        scale_pos_weight=scale_pos_weight, random_state=SEED,
        n_jobs=2, verbosity=0,
        objective='binary:logistic',
        subsample=0.8, colsample_bytree=0.8,
    )
    start = time.time()
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
    train_time = time.time() - start
    y_val_prob = model.predict_proba(X_val)[:, 1]
    return {
        "model": model, "train_time": train_time,
        "y_val_prob": y_val_prob,
        "params": {"n_estimators": 500, "scale_pos_weight": scale_pos_weight}
    }


def evaluate_model(model_name: str, model: Any, X_test: csr_matrix,
                   y_test: np.ndarray, threshold: float) -> dict:
    """Evaluate model on test set."""
    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= threshold).astype(int)
    metrics = compute_metrics(y_test, y_pred, y_prob)
    metrics["threshold"] = threshold
    metrics["model"] = model_name
    return metrics


def evaluate_temporal(model_name: str, model: Any, X: csr_matrix,
                      y: np.ndarray, year_months: np.ndarray,
                      threshold: float) -> list[dict]:
    """Evaluate model per year."""
    results = []
    year_month_str = np.array([str(ym) for ym in year_months])
    for year in range(2013, 2026):
        mask = np.array([str(ym).startswith(str(year)) for ym in year_month_str])
        if np.sum(mask) == 0:
            continue
        X_year = X[mask]
        y_year = y[mask]
        if len(np.unique(y_year)) < 2:
            print(f"  {year}: Only one class present, skipping")
            continue
        y_prob = model.predict_proba(X_year)[:, 1]
        y_pred = (y_prob >= threshold).astype(int)
        metrics = compute_metrics(y_year, y_pred, model.predict_proba(X_year)[:, 1])
        metrics["year"] = year
        metrics["samples"] = int(np.sum(mask))
        metrics["positives"] = int(np.sum(y_year))
        results.append(metrics)
    return results


def save_model_artifacts(model: Any, model_name: str,
                         feature_info: dict,
                         threshold: float, metrics: dict,
                         train_config: dict) -> dict:
    """Save model artifacts."""
    model_dir = Path("experiments/apk_candidate")
    model_dir.mkdir(parents=True, exist_ok=True)
    version = "0.1.0"
    model_name_full = f"apk_candidate_v0.1.0"
    model_path = model_dir / f"{model_name_full}.joblib"
    with open(model_path, 'wb') as f:
        pickle.dump(model, f)
    mapping_info = {
        "feature_mapping_path": str(MAPPING_CSV),
        "vocabulary_path": str(VOCAB_TXT),
        "feature_count": 4561,
        "schema_version": "1.0"
    }
    sidecar = {
        "model_name": "apk_candidate",
        "version": version,
        "model_family": "lgbm" if "lgbm" in model_name.lower()
        else "xgboost" if "xgb" in model_name.lower() else "logistic",
        "feature_count": 4561,
        "threshold": float(threshold),
        "target_analyzer": "apk",
        "supported_formats": ["apk"],
        "is_active": False,
        "experimental": True,
        "experimental_candidate": True,
        "feature_mapping": mapping_info,
        "threshold_selection_method": "youden",
        "metrics": metrics,
        "train_config": train_config,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": SEED,
    }
    sidecar_path = model_dir / f"{model_name_full}.json"
    with open(sidecar_path, 'w') as f:
        json.dump(sidecar, f, indent=2)
    with open(model_path, 'rb') as f:
        model_hash = hashlib.sha256(f.read()).hexdigest()
    with open(sidecar_path, 'rb') as f:
        sidecar_hash = hashlib.sha256(f.read()).hexdigest()
    return {
        "model_path": str(model_path),
        "sidecar_path": str(sidecar_path),
        "model_hash": model_hash,
        "sidecar_hash": sidecar_hash
    }


def main():
    SEED = 20261104
    MAPPING_CSV = Path("E:/Malguard_External/android/lamda_baseline/Baseline/feature_mapping.csv")
    VOCAB_TXT = Path("E:/Malguard_External/android/lamda_baseline/Baseline/vocabulary_selected.txt")

    print("=" * 70)
    print("APK Malware Detection - LAMDA Baseline Training")
    print("=" * 70)

    X, y, year_months, hashes = load_data()
    split_indices = create_temporal_splits(year_months)
    verify_split_integrity(year_months, hashes, split_indices)

    for name, idx in {"train": split_indices["train"],
                       "validation": split_indices["validation"],
                       "test": split_indices["test"]}.items():
        y_split = y[idx]
        print(f"{name}: {len(y_split)} samples, "
              f"{np.sum(y_split)} malicious, "
              f"{len(y_split) - np.sum(y_split)} benign")

    X_train, y_train = X[split_indices["train"]], y[split_indices["train"]]
    X_val, y_val = X[split_indices["validation"]], y[split_indices["validation"]]
    X_test, y_test = X[split_indices["test"]], y[split_indices["test"]]

    print("\n" + "=" * 70)
    print("TRAINING MODELS")
    print("=" * 70)

    lr_result = train_logistic_regression(X_train, y_train, X_val, y_val)
    lgbm_result = train_lightgbm(X_train, y_train, X_val, y_val)
    xgb_result = train_xgboost(X_train, y_train, X_val, y_val)

    print("\n" + "=" * 70)
    print("THRESHOLD SELECTION (validation set)")
    print("=" * 70)

    models = {
        "LogisticRegression": (lr_result["model"], "LogisticRegression"),
        "LightGBM": (lgbm_result["model"], "LightGBM"),
        "XGBoost": (xgb_result["model"], "XGBoost"),
    }

    val_X = X[split_indices["validation"]]
    y_val = y[split_indices["validation"]]

    best_models = {}
    for name, (model, name_str) in models.items():
        y_val_prob = model.predict_proba(X_val)[:, 1]
        threshold, thresh_info = select_threshold(y_val, y_val_prob, method="youden")
        print(f"{name}: threshold={threshold:.4f}, method={thresh_info['method']}")
        y_pred = (y_val_prob >= threshold).astype(int)
        val_metrics = compute_metrics(y_val, y_pred, y_val_prob)
        print(f"  Val MCC: {val_metrics['mcc']:.4f}, FPR: {val_metrics['fpr']:.4f}, "
              f"Recall: {val_metrics['recall']:.4f}, Precision: {val_metrics['precision']:.4f}")
        models[name] = {
            "model": models[name][0],
            "threshold": threshold,
            "threshold_info": thresh_info,
            "val_metrics": val_metrics
        }

    best_model_name = max(models.keys(), key=lambda k: models[k]["val_metrics"]["mcc"])
    best_model = models[best_model_name]["model"]
    best_threshold = models[best_model_name]["threshold"]
    best_threshold_info = models[best_model_name]["threshold_info"]

    print(f"\nBest model: {best_model_name} "
          f"(Val MCC: {models[best_model_name]['val_metrics']['mcc']:.4f})")
    print(f"Threshold: {best_threshold:.4f} "
          f"(method: {best_threshold_info['method']})")

    print("\n" + "=" * 70)
    print("TEST SET EVALUATION (Historical Benchmark)")
    print("=" * 70)

    test_metrics = evaluate_model("apk_candidate",
                                  models[best_model_name]["model"],
                                  X_test, y_test, best_threshold)
    print(f"Test Metrics:")
    for k, v in test_metrics.items():
        if k not in ["tp", "fp", "tn", "fn", "model"]:
            if isinstance(v, float):
                print(f"  {k}: {v:.4f}")
            else:
                print(f"  {k}: {v}")

    print("\nTemporal Analysis (Test Set):")
    temporal_results = evaluate_temporal("apk_candidate",
                                         models[best_model_name]["model"],
                                         X_test, y_test,
                                         year_months[split_indices["test"]],
                                         best_threshold)
    for r in temporal_results:
        print(f"  {r['year']}: n={r['samples']}, pos={r['positives']}, "
              f"MCC={r['mcc']:.4f}, FPR={r['fpr']:.4f}, Recall={r['recall']:.4f}")

    print("\n" + "=" * 70)
    print("SAVING EXPERIMENTAL CANDIDATE")
    print("=" * 70)

    final_metrics = compute_metrics(
        y[split_indices["test"]],
        (models[best_model_name]["model"].predict_proba(X_test)[:, 1] >= best_threshold).astype(int),
        models[best_model_name]["model"].predict_proba(X_test)[:, 1]
    )
    final_metrics["threshold"] = best_threshold
    final_metrics["threshold_method"] = "youden"

    train_config = {
        "seed": SEED,
        "model_family": best_model_name.lower(),
        "validation_threshold_method": "youden",
        "temporal_split": "year_month based (train<=2020, val=2021, test>=2022)",
        "feature_count": 4561,
        "variance_threshold": 0.001
    }

    artifacts = save_model_artifacts(models[best_model_name]["model"], best_model_name,
                                     {"feature_mapping": str(MAPPING_CSV),
                                      "vocabulary": str(VOCAB_TXT)},
                                     best_threshold,
                                     models[best_model_name]["val_metrics"],
                                     train_config)

    print(f"Model saved: {artifacts['model_path']}")
    print(f"Sidecar: {artifacts['sidecar_path']}")
    print(f"Model SHA-256: {artifacts['model_hash']}")
    print(f"Sidecar SHA-256: {artifacts['sidecar_hash']}")

    report = {
        "experiment": "apk_candidate_training",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": SEED,
        "dataset": "LAMDA Baseline (Baseline config)",
        "feature_count": 4561,
        "variance_threshold": 0.001,
        "temporal_splits": {
            "train": "2013-2020",
            "validation": "2021",
            "test": "2022-2025"
        },
        "data_counts": {
            "train": int(np.sum(split_indices["train"])),
            "validation": int(np.sum(split_indices["validation"])),
            "test": int(np.sum(split_indices["test"]))
        },
        "models_trained": ["LogisticRegression", "LightGBM", "XGBoost"],
        "best_model": best_model_name,
        "threshold": float(best_threshold),
        "threshold_method": "youden",
        "test_metrics": {
            k: float(v) if isinstance(v, (np.floating, np.integer)) else v
            for k, v in test_metrics.items()
        },
        "artifacts": {
            "model_hash": artifacts["model_hash"],
            "sidecar_hash": artifacts["sidecar_hash"],
            "model_path": artifacts["model_path"],
            "sidecar_path": artifacts["sidecar_path"]
        },
        "limitations": [
            "Test set (2022-2025) previously inspected in baseline experiment",
            "No independent unseen test set available",
            "Future independently acquired temporal dataset needed for final confirmation",
            "No production model modified or activated"
        ]
    }

    report_path = Path("docs/reports/APK_MODEL_TRAINING_REPORT.md")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with open("experiments/apk_candidate/training_report.json", 'w') as f:
        json.dump(report, f, indent=2)

    md = f"""# APK Model Training Report

**Status:** experimental candidate trained  
**Date:** {time.strftime("%Y-%m-%d")}  
**Seed:** {SEED}  

## Dataset

- **Dataset:** LAMDA Baseline (Baseline config)
- **Features:** 4561 (VarianceThreshold=0.001)
- **Temporal splits:** Train=2013-2020, Val=2021, Test=2022-2025
- **Samples:** Train={int(np.sum(split_indices["train"]))}, Val={int(np.sum(split_indices["validation"]))}, Test={int(np.sum(split_indices["test"]))}

## Models Trained

- Logistic Regression
- LightGBM  
- XGBoost

## Best Model: {best_model_name}

- Threshold: {best_threshold:.4f} (Youden's J)
- Val MCC: {models[best_model_name]['val_metrics']['mcc']:.4f}

## Test Metrics

| Metric | Value |
|---|---|
| MCC | {test_metrics['mcc']:.4f} |
| F1 | {test_metrics['f1']:.4f} |
| Precision | {test_metrics['precision']:.4f} |
| Recall | {test_metrics['recall']:.4f} |
| FPR | {test_metrics['fpr']:.4f} |
| FNR | {test_metrics['fnr']:.4f} |
| ROC-AUC | {test_metrics['roc_auc']:.4f} |
| PR-AUC | {test_metrics['pr_auc']:.4f} |

## Artifacts

- Model: {artifacts['model_path']} (SHA-256: {artifacts['model_hash']})
- Sidecar: {artifacts['sidecar_path']} (SHA-256: {artifacts['sidecar_hash']})

## Limitations

- Test set (2022-2025) previously inspected in baseline experiment
- No independent unseen test set available
- Future independently acquired temporal dataset needed for final confirmation
- No production model modified or activated
"""

    report_path = Path("docs/reports/APK_MODEL_TRAINING_REPORT.md")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with open(report_path, 'w') as f:
        f.write(md)

    print(f"\nReport saved: {report_path}")
    print("\n" + "=" * 70)
    print("TRAINING COMPLETE")
    print("=" * 70)
    print(f"Best model: {best_model_name}")
    print(f"Threshold: {best_threshold:.4f}")
    print(f"Test MCC: {test_metrics['mcc']:.4f}")
    print(f"Test FPR: {test_metrics['fpr']:.4f}")
    print(f"Candidate artifacts saved to experiments/apk_candidate/")


if __name__ == "__main__":
    main()
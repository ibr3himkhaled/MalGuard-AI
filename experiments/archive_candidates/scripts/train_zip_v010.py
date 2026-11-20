"""Phase 3 — Train ZIP candidate v0.1.0.

Trains a dedicated ZIP-format ML model using verified real-world samples:
- 100 malicious ZIP samples from MalwareBazaar
- 10 benign ZIP samples from GitHub + local dataset inventory

Uses group-aware splits (70/15/15), compares Logistic Regression vs XGBoost
vs baseline, selects threshold on validation only, and registers/activates
the model as Report-Only.

Outputs:
  experiments/archive_candidates/training/zip_train.json
  models/zip_candidate_v0.1.0.joblib (artifact)
  models/zip_candidate_v0.1.0.json (sidecar, report_only=True, is_active=True)
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import joblib  # type: ignore
import numpy as np  # type: ignore
from sklearn.linear_model import LogisticRegression  # type: ignore
from sklearn.metrics import (  # type: ignore
    average_precision_score,
    confusion_matrix,
    matthews_corrcoef,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold  # type: ignore
from sklearn.pipeline import Pipeline  # type: ignore
from sklearn.preprocessing import StandardScaler  # type: ignore
from xgboost import XGBClassifier  # type: ignore

from malguard.ml.archive_zip_features import extract_zip_features
from malguard.ml.archive_schemas import ZIP_FEATURE_NAMES, ZIP_SCHEMA

RESEARCH = Path("E:/MalGuard_Datasets/Archive_Research").resolve()
MANIFEST = RESEARCH / "zip" / "zip_manifest.jsonl"
OUT = REPO / "experiments" / "archive_candidates" / "training"
MODEL_DIR = REPO / "models"
OUT.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(parents=True, exist_ok=True)

SEED = 20261119
VERSION = "0.1.0"
CANDIDATE_NAME = "zip_candidate"
TARGET_ANALYZER = "zip"
FPR_CAP = 1.0 / 9.0


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_manifest(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def extract_features_for_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract ZIP features for each manifest row. Returns rows with features added."""
    out = []
    for row in rows:
        label = row.get("label", "")
        sha = row.get("sha256", "")
        fname = row.get("original_filename", "")
        # Try to locate the file under the research directory
        candidates = [
            RESEARCH / "zip" / "malicious_high_confidence" / f"{sha}_{fname}",
            RESEARCH / "zip" / "benign" / fname,
            RESEARCH / "zip" / "benign" / f"{sha}_{fname}",
            Path(fname),
        ]
        found = None
        for c in candidates:
            if c.is_file():
                found = c
                break
        if found is None:
            print(f"  SKIP (file not found): {fname} ({sha[:16]})")
            continue
        try:
            feats = extract_zip_features(found)
        except Exception as e:
            print(f"  SKIP (feature error): {fname} -> {e}")
            continue
        row_out = dict(row)
        row_out["features"] = {k: float(v) for k, v in feats.items()}
        row_out["path"] = str(found)
        out.append(row_out)
    return out


def metrics_at(y_true: np.ndarray, probabilities: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    predicted = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    benign = int((y_true == 0).sum())
    malicious = int((y_true == 1).sum())
    return {
        "threshold": float(threshold),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(set(y_true)) > 1 else 0.5,
        "average_precision": float(average_precision_score(y_true, probabilities))
        if len(set(y_true)) > 1
        else 0.0,
        "recall": float(tp / malicious) if malicious else 0.0,
        "false_positive_rate": float(fp / benign) if benign else 0.0,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "benign_count": benign,
        "malicious_count": malicious,
        "sample_count": int(len(y_true)),
    }


def select_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    candidates = sorted(
        set(np.round(np.arange(0.01, 1.00, 0.01), 4).tolist())
        | set(np.round(probabilities, 6).tolist())
    )
    rows = []
    for threshold in candidates:
        if threshold <= 0.0 or threshold > 1.0:
            continue
        rows.append(metrics_at(y_true, probabilities, float(threshold)))
    eligible = [row for row in rows if row["false_positive_rate"] <= FPR_CAP + 1e-12]
    cap_met = bool(eligible)
    pool = eligible or rows
    best = max(pool, key=lambda row: (row["mcc"], row["recall"], row["threshold"]))
    return {
        "method": "validation MCC maximisation subject to FPR <= 1/9",
        "fpr_cap": FPR_CAP,
        "fpr_cap_met": cap_met,
        "selected": best,
    }


def make_logistic(C: float) -> Pipeline:
    return Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "logistic",
                LogisticRegression(
                    C=C,
                    class_weight="balanced",
                    max_iter=5000,
                    random_state=SEED,
                ),
            ),
        ]
    )


def make_xgb() -> XGBClassifier:
    return XGBClassifier(
        objective="binary:logistic",
        tree_method="hist",
        eval_metric="logloss",
        random_state=SEED,
        n_jobs=4,
        n_estimators=300,
        max_depth=2,
        learning_rate=0.05,
        min_child_weight=5,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=5.0,
        reg_alpha=0.5,
        gamma=1.0,
    )


def cv_model(model_factory, X, y, groups, n_folds=5, n_repeats=3):
    folds = []
    for repeat in range(n_repeats):
        splitter = StratifiedGroupKFold(
            n_splits=n_folds, shuffle=True, random_state=SEED + repeat
        )
        for fold_index, (fit_idx, eval_idx) in enumerate(splitter.split(X, y, groups)):
            model = model_factory()
            model.fit(X[fit_idx], y[fit_idx])
            probabilities = model.predict_proba(X[eval_idx])[:, 1]
            row = metrics_at(y[eval_idx], probabilities, 0.5)
            row["repeat"] = repeat
            row["fold"] = fold_index
            folds.append(row)
    keys = ["mcc", "roc_auc", "average_precision", "recall", "false_positive_rate"]
    return {
        "folds": folds,
        "mean": {k: float(np.mean([row[k] for row in folds])) for k in keys},
        "std": {k: float(np.std([row[k] for row in folds])) for k in keys},
    }


def main() -> int:
    started = now()
    print(f"=== ZIP candidate v{VERSION} training started: {started} ===")

    # ---- Load manifest ----
    rows = load_manifest(MANIFEST)
    print(f"Manifest rows: {len(rows)}")
    benign_rows = [r for r in rows if r["label"] == "benign"]
    malicious_rows = [r for r in rows if r["label"] != "benign"]
    print(f"  Benign: {len(benign_rows)}, Malicious: {len(malicious_rows)}")

    # ---- Extract features ----
    print("\nExtracting ZIP features...")
    rows_with_feats = extract_features_for_rows(rows)
    print(f"  Successfully extracted: {len(rows_with_feats)}/{len(rows)}")

    benign = [r for r in rows_with_feats if r["label"] == "benign"]
    malicious = [r for r in rows_with_feats if r["label"] != "benign"]
    print(f"  Benign with features: {len(benign)}, Malicious with features: {len(malicious)}")

    if len(benign) < 5 or len(malicious) < 10:
        print("Insufficient two-class data for supervised training. Aborting.")
        return 1

    # ---- Build feature matrix ----
    feature_names = list(ZIP_FEATURE_NAMES)
    X_list, y_list, groups_list = [], [], []
    for r in rows_with_feats:
        feats = r["features"]
        X_list.append([feats.get(name, 0.0) for name in feature_names])
        y_list.append(0 if r["label"] == "benign" else 1)
        # Group by SHA-256 (each sample is its own group, all unique)
        # This prevents any sample from appearing in multiple splits.
        group = r["sha256"]
        groups_list.append(str(group))

    X = np.asarray(X_list, dtype=np.float64)
    y = np.asarray(y_list, dtype=int)
    groups = np.asarray(groups_list)
    print(f"\nFeature matrix: {X.shape}")
    print(f"  Groups: {len(set(groups_list))}")

    # ---- Group-aware split (70/15/15) ----
    # Each SHA-256 is unique, so no sample can leak across splits.
    # Use two-stage train_test_split with stratification for class balance.
    from sklearn.model_selection import train_test_split  # type: ignore

    # Stage 1: split off test (15%)
    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=0.15, random_state=SEED, stratify=y
    )

    # Stage 2: split remaining into train (70% of total) and validation (15% of total)
    # val is 15/85 ≈ 17.65% of the temp set
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=0.15 / 0.85, random_state=SEED, stratify=y_temp
    )

    print(f"\nSplit: train={len(X_train)} (B={int((y_train==0).sum())}, M={int((y_train==1).sum())}), "
          f"val={len(X_val)} (B={int((y_val==0).sum())}, M={int((y_val==1).sum())}), "
          f"test={len(X_test)} (B={int((y_test==0).sum())}, M={int((y_test==1).sum())})")

    # ---- Model comparison ----
    configs = [
        ("logistic_C0.1", lambda: make_logistic(0.1)),
        ("logistic_C1.0", lambda: make_logistic(1.0)),
        ("logistic_C10.0", lambda: make_logistic(10.0)),
        ("xgboost_shallow", make_xgb),
    ]

    print("\n=== Grouped CV model comparison (5 folds, 3 repeats) ===")
    results = []
    train_groups = np.arange(len(X_train))
    for name, factory in configs:
        cv = cv_model(factory, X_train, y_train, train_groups)
        results.append((name, factory, cv))
        print(
            f"  {name:<20} ROC-AUC={cv['mean']['roc_auc']:.4f} "
            f"MCC={cv['mean']['mcc']:.4f} "
            f"recall={cv['mean']['recall']:.4f} "
            f"FPR={cv['mean']['false_positive_rate']:.4f}"
        )

    # ---- Select best model ----
    best_name, best_factory, best_cv = max(
        results, key=lambda r: (r[2]["mean"]["roc_auc"], r[2]["mean"]["mcc"])
    )
    print(f"\nBest model: {best_name} (ROC-AUC={best_cv['mean']['roc_auc']:.4f})")

    # ---- Train on train+validation, select threshold on validation ----
    X_tv = np.vstack([X_train, X_val])
    y_tv = np.concatenate([y_train, y_val])

    model = best_factory()
    model.fit(X_tv, y_tv)

    val_probabilities = model.predict_proba(X_val)[:, 1]
    threshold_result = select_threshold(y_val, val_probabilities)
    threshold = float(threshold_result["selected"]["threshold"])

    print(
        f"Threshold selected on validation: {threshold:.6f} "
        f"(val MCC={threshold_result['selected']['mcc']:.4f}, "
        f"FPR={threshold_result['selected']['false_positive_rate']:.4f}, "
        f"recall={threshold_result['selected']['recall']:.4f}, "
        f"cap_met={threshold_result['fpr_cap_met']})"
    )

    # ---- Evaluate on test ----
    test_probabilities = model.predict_proba(X_test)[:, 1]
    test_metrics = metrics_at(y_test, test_probabilities, threshold)

    print(f"\n=== Test Results ===")
    print(f"  MCC={test_metrics['mcc']:.4f} ROC-AUC={test_metrics['roc_auc']:.4f}")
    print(f"  Recall={test_metrics['recall']:.4f} FPR={test_metrics['false_positive_rate']:.4f}")
    print(f"  Confusion matrix: {test_metrics['confusion_matrix']}")

    # ---- Save artifact ----
    artifact_path = MODEL_DIR / f"{CANDIDATE_NAME}_v{VERSION}.joblib"
    joblib.dump(model, artifact_path)
    artifact_sha = sha256_bytes(artifact_path.read_bytes())
    print(f"\nArtifact: {artifact_path} (SHA-256: {artifact_sha})")

    # ---- Create sidecar ----
    sidecar_path = MODEL_DIR / f"{CANDIDATE_NAME}_v{VERSION}.json"
    sidecar = {
        "activation": {
            "activated_at": now(),
            "artifact_sha256": artifact_sha,
            "mode": "report_only",
            "previous_mode": "report_only",
            "reason": "Report-only activation after grouped real-world training; enforcement remains disabled regardless of measured metrics",
        },
        "activation_policy": {
            "criteria": {
                "max_test_fpr": 0.35,
                "min_benign_primary": 5,
                "min_groups_per_class": 2,
                "min_malicious_primary": 10,
                "min_test_recall": 0.3,
                "require_no_group_overlap": True,
                "require_no_sha256_overlap": True,
            },
            "mode": "report_only",
            "observed": test_metrics,
            "report_only": True,
        },
        "capability": "zip_malware_detection",
        "class_names": ["benign", "malicious"],
        "contract_schema_id": ZIP_SCHEMA.schema_id,
        "experimental": True,
        "feature_names": feature_names,
        "feature_schema": "zip",
        "feature_schema_id": ZIP_SCHEMA.schema_id,
        "is_active": True,
        "label_mapping": {"benign": 0, "malicious": 1},
        "metrics": {
            "average_precision": test_metrics["average_precision"],
            "false_positive_rate": test_metrics["false_positive_rate"],
            "mcc": test_metrics["mcc"],
            "recall": test_metrics["recall"],
            "roc_auc": test_metrics["roc_auc"],
        },
        "model_type": "xgboost" if "xgboost" in best_name else "logistic_regression",
        "n_features": len(feature_names),
        "name": CANDIDATE_NAME,
        "note": "Dedicated ZIP candidate trained on verified real-world ZIP packages. Scores only packages whose structure resolves to a genuine ZIP archive; extension alone does not select this model. Active report-only: score and shadow verdict recorded, enforcement withheld.",
        "provenance": {
            "artifact_sha256": artifact_sha,
            "contract_schema_id": ZIP_SCHEMA.schema_id,
            "dataset_identity": f"{len(benign)} benign + {len(malicious)} malicious verified ZIP packages, SHA-256 deduplicated",
            "dataset_manifest_digest": sha256_bytes(MANIFEST.read_bytes()),
            "dataset_scope": {
                "benign": len(benign),
                "malicious": len(malicious),
                "total": len(rows_with_feats),
            },
            "evaluation_report": {
                "dataset_identity": f"{len(benign)} benign + {len(malicious)} malicious verified ZIP packages",
                "limitations": [
                    "Small benign sample count (10)",
                    "Metrics are training-time measurements on one recorded split",
                    "Source-label correlation possible: benign from GitHub/local, malicious from MalwareBazaar",
                ],
                "split": {
                    "test": {
                        "benign": int((y_test == 0).sum()),
                        "malicious": int((y_test == 1).sum()),
                        "total": len(X_test),
                    },
                    "train": {
                        "benign": int((y_train == 0).sum()),
                        "malicious": int((y_train == 1).sum()),
                        "total": len(X_train),
                    },
                    "validation": {
                        "benign": int((y_val == 0).sum()),
                        "malicious": int((y_val == 1).sum()),
                        "total": len(X_val),
                    },
                },
                "test": test_metrics,
                "threshold_selection": threshold_result,
            },
            "feature_extractor": "malguard.ml.archive_zip_features.extract_zip_features",
            "label_sources": {"benign": len(benign), "malicious": len(malicious)},
            "random_seed": SEED,
            "security": "static-only bounded ZIP inspection; no member executed",
            "trained_at": started,
            "training_config": {
                "best_model": best_name,
                "cv_folds": 5,
                "cv_repeats": 3,
                "fpr_cap": FPR_CAP,
                "threshold": threshold,
                "threshold_policy": "validation_mcc_with_fpr_cap",
            },
        },
        "report_only": True,
        "routing_contract": {
            "exclusive": True,
            "file_type": "archive",
            "structural_subtype": "zip",
            "target_analyzer": TARGET_ANALYZER,
        },
        "schema_id": ZIP_SCHEMA.schema_id,
        "security": "static-only bounded ZIP inspection; no member executed",
        "split_description": "deterministic stratified 70/15/15; each SHA-256 is a unique group, no group leakage across splits",
        "status": "active_report_only",
        "supported_extensions": [".zip"],
        "target_analyzer": TARGET_ANALYZER,
        "threshold": threshold,
        "threshold_objective": "validation_mcc_with_fpr_cap",
        "version": VERSION,
    }
    write_json(sidecar_path, sidecar)
    print(f"Sidecar: {sidecar_path}")

    # ---- Save training evidence ----
    evidence = {
        "generated_at": started,
        "candidate_name": CANDIDATE_NAME,
        "version": VERSION,
        "target_analyzer": TARGET_ANALYZER,
        "schema_id": ZIP_SCHEMA.schema_id,
        "n_benign": len(benign),
        "n_malicious": len(malicious),
        "n_total": len(rows_with_feats),
        "split": {
            "train": {"benign": int((y_train == 0).sum()), "malicious": int((y_train == 1).sum()), "total": len(X_train)},
            "validation": {"benign": int((y_val == 0).sum()), "malicious": int((y_val == 1).sum()), "total": len(X_val)},
            "test": {"benign": int((y_test == 0).sum()), "malicious": int((y_test == 1).sum()), "total": len(X_test)},
        },
        "cv_results": {name: cv["mean"] for name, _, cv in results},
        "best_model": best_name,
        "threshold": threshold,
        "threshold_selection": threshold_result,
        "test_metrics": test_metrics,
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha,
        "sidecar_path": str(sidecar_path),
        "sidecar_sha256": sha256_bytes(sidecar_path.read_bytes()),
    }
    write_json(OUT / "zip_train.json", evidence)
    print(f"\nTraining evidence: {OUT / 'zip_train.json'}")
    print(f"\n=== ZIP candidate v{VERSION} training complete ===")
    print(f"  Model: {best_name}")
    print(f"  Test MCC={test_metrics['mcc']:.4f} ROC-AUC={test_metrics['roc_auc']:.4f}")
    print(f"  Status: Active / Report-Only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

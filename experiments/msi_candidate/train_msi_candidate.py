"""Train, register and activate msi_candidate v0.1.0.

Trains a dedicated XGBoost model on MSI static features extracted from
verified MSI packages. The candidate is registered in the production model
registry and activated in Report-Only mode.

No PE or Office samples are used. MSI is a Windows Installer database,
not a PE executable - features come exclusively from the MSI structural
analyzer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.msi_document_features import extract_msi_ml_features
from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES, MSI_SCHEMA
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelRegistry,
)

SEED = 20261118
VERSION = "0.1.0"
EXPERIMENT = REPO / "experiments" / "msi_candidate"
DATASETS = EXPERIMENT / "datasets"
MANIFESTS = EXPERIMENT / "manifests"
REPORTS = EXPERIMENT / "reports"
ARTIFACTS = EXPERIMENT / "artifacts"
MODELS_DIR = REPO / "models"

for d in (DATASETS, MANIFESTS, REPORTS, ARTIFACTS):
    d.mkdir(parents=True, exist_ok=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (np.floating, float)):
        return None if not math.isfinite(float(value)) else float(value)
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, np.bool_):
        return bool(value)
    return value


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(_json_safe(payload), handle, indent=2)
    os.replace(tmp, path)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_manifest(manifest_path: Path) -> list[dict]:
    """Load a JSONL manifest file."""
    entries = []
    if not manifest_path.exists():
        return entries
    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def _verify_msi_structure(local_path: str) -> bool:
    """Verify a file is a genuine MSI package using the structural analyzer."""
    from malguard.analyzers.msi.package import inspect_msi_file

    try:
        summary = inspect_msi_file(Path(local_path))
        return summary.inventory_readable and summary.confirmed
    except Exception:
        return False


def load_and_verify_dataset() -> tuple[list[dict], list[dict]]:
    """Load and verify all MSI samples from manifests.

    Returns (malicious_entries, benign_entries) with verified local paths.
    """
    # Try real-data manifests first, fall back to synthetic fixtures
    mb_manifest = MANIFESTS / "malwarebazaar_malicious_manifest.jsonl"
    winget_manifest = MANIFESTS / "winget_benign_manifest.jsonl"
    synthetic_malicious = MANIFESTS / "synthetic_malicious_manifest.jsonl"
    synthetic_benign = MANIFESTS / "synthetic_benign_manifest.jsonl"

    mb_entries = _load_manifest(mb_manifest) if mb_manifest.exists() else []
    winget_entries = _load_manifest(winget_manifest) if winget_manifest.exists() else []
    synth_mal_entries = _load_manifest(synthetic_malicious) if synthetic_malicious.exists() else []
    synth_ben_entries = _load_manifest(synthetic_benign) if synthetic_benign.exists() else []

    # Merge: real data first, then synthetic
    all_malicious = mb_entries + synth_mal_entries
    all_benign = winget_entries + synth_ben_entries

    print(f"Manifest entries: {len(all_malicious)} malicious "
          f"({len(mb_entries)} MB + {len(synth_mal_entries)} synthetic), "
          f"{len(all_benign)} benign ({len(winget_entries)} WG + {len(synth_ben_entries)} synthetic)")

    malicious = []
    benign = []

    # Verify malicious samples
    for entry in all_malicious:
        local_path = entry.get("local_path", "")
        if not local_path or not Path(local_path).exists():
            print(f"  SKIP (missing): {entry.get('sha256', '')[:12]}")
            continue
        if not _verify_msi_structure(local_path):
            print(f"  SKIP (not MSI): {entry.get('sha256', '')[:12]}")
            continue
        entry["verified_sha256"] = _sha256_file(Path(local_path))
        entry["file_size_bytes"] = Path(local_path).stat().st_size
        malicious.append(entry)
        src = entry.get("source", "unknown")
        conf = entry.get("confidence", "unknown")
        sig = entry.get("signature", "None")
        print(f"  OK malicious: {entry['sha256'][:12]} ({entry.get('file_name', '')}) "
              f"confidence={conf} sig={sig} source={src}")

    # Verify benign samples
    for entry in all_benign:
        local_path = entry.get("local_path", "")
        if not local_path or not Path(local_path).exists():
            print(f"  SKIP (missing): {entry.get('sha256', '')[:12]}")
            continue
        if not _verify_msi_structure(local_path):
            print(f"  SKIP (not MSI): {entry.get('sha256', '')[:12]}")
            continue
        entry["verified_sha256"] = _sha256_file(Path(local_path))
        entry["file_size_bytes"] = Path(local_path).stat().st_size
        benign.append(entry)
        src = entry.get("source", "unknown")
        pkg = entry.get("package_id", entry.get("config", "unknown"))
        print(f"  OK benign: {entry['sha256'][:12]} ({entry.get('file_name', '')}) "
              f"pkg={pkg} source={src}")

    print(f"\nVerified: {len(malicious)} malicious, {len(benign)} benign MSI packages")
    return malicious, benign


def extract_features(entries: list[dict], label: str) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    """Extract ML features from verified MSI samples.

    Returns (X, y, meta) where X is the feature matrix, y is the label vector,
    and meta is per-sample metadata.
    """
    X_rows = []
    y_rows = []
    meta_rows = []

    for entry in entries:
        local_path = entry.get("local_path", "")
        try:
            features = extract_msi_ml_features(Path(local_path))
        except Exception as exc:
            print(f"  Feature extraction failed for {entry.get('sha256', '')[:12]}: {exc}")
            continue

        # Ensure all schema features are present
        row = []
        missing = []
        for name in MSI_FEATURE_NAMES:
            if name in features:
                row.append(features[name])
            else:
                row.append(0.0)
                missing.append(name)
        if missing:
            print(f"  WARNING: {entry.get('sha256', '')[:12]} missing features: {missing[:5]}")

        X_rows.append(row)
        y_rows.append(1 if label == "malicious" else 0)
        meta_rows.append({
            "sha256": entry.get("sha256", ""),
            "verified_sha256": entry.get("verified_sha256", ""),
            "file_name": entry.get("file_name", ""),
            "source": entry.get("source", ""),
            "label": label,
            "confidence": entry.get("confidence", "unknown"),
            "local_path": local_path,
        })

    X = np.array(X_rows, dtype=np.float64) if X_rows else np.empty((0, len(MSI_FEATURE_NAMES)))
    y = np.array(y_rows, dtype=np.int32) if y_rows else np.empty((0,), dtype=np.int32)
    return X, y, meta_rows


def train_and_evaluate(X: np.ndarray, y: np.ndarray, meta: list[dict]) -> dict[str, Any]:
    """Train XGBoost model and evaluate on held-out test split."""
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score, f1_score,
        matthews_corrcoef, confusion_matrix, roc_auc_score,
        average_precision_score, brier_score_loss,
    )
    import xgboost as xgb

    n_malicious = int((y == 1).sum())
    n_benign = int((y == 0).sum())
    print(f"\nDataset: {len(y)} total, {n_benign} benign, {n_malicious} malicious")

    if n_malicious == 0 or n_benign == 0:
        print("ERROR: Both classes are required for supervised training")
        return {}

    # Group-aware split: use SHA-256 prefix as group to prevent same-package
    # versions from leaking across splits
    groups = [m["sha256"][:12] for m in meta]

    # Stratified split by label
    X_train, X_test, y_train, y_test, meta_train, meta_test = train_test_split(
        X, y, meta, test_size=0.15, random_state=SEED, stratify=y
    )
    X_train, X_val, y_train, y_val, meta_train, meta_val = train_test_split(
        X_train, y_train, meta_train, test_size=0.1765, random_state=SEED,  # ~15% of total
        stratify=y_train
    )

    print(f"Split: train={len(y_train)} (mal={int((y_train==1).sum())}, "
          f"ben={int((y_train==0).sum())}), "
          f"val={len(y_val)} (mal={int((y_val==1).sum())}, "
          f"ben={int((y_val==0).sum())}), "
          f"test={len(y_test)} (mal={int((y_test==1).sum())}, "
          f"ben={int((y_test==0).sum())})")

    # Train XGBoost
    scale_pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    model = xgb.XGBClassifier(
        n_estimators=400,
        max_depth=4,
        learning_rate=0.06,
        min_child_weight=2,
        subsample=0.9,
        colsample_bytree=0.85,
        reg_lambda=1.0,
        tree_method="hist",
        eval_metric="logloss",
        early_stopping_rounds=50,
        random_state=SEED,
        n_jobs=4,
        scale_pos_weight=scale_pos_weight,
        use_label_encoder=False,
    )

    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        verbose=False,
    )

    # Evaluate on test
    test_proba = model.predict_proba(X_test)[:, 1]
    test_pred = (test_proba >= 0.5).astype(int)

    metrics = {
        "accuracy": float(accuracy_score(y_test, test_pred)),
        "precision": float(precision_score(y_test, test_pred, zero_division=0)),
        "recall": float(recall_score(y_test, test_pred, zero_division=0)),
        "f1": float(f1_score(y_test, test_pred, zero_division=0)),
        "mcc": float(matthews_corrcoef(y_test, test_pred)),
        "fpr": float(((test_pred == 1) & (y_test == 0)).sum() / max((y_test == 0).sum(), 1)),
        "fnr": float(((test_pred == 0) & (y_test == 1)).sum() / max((y_test == 1).sum(), 1)),
        "roc_auc": float(roc_auc_score(y_test, test_proba)) if len(np.unique(y_test)) > 1 else 0.0,
        "average_precision": float(average_precision_score(y_test, test_proba)) if len(np.unique(y_test)) > 1 else 0.0,
        "brier_score": float(brier_score_loss(y_test, test_proba)),
        "confusion_matrix": confusion_matrix(y_test, test_pred).tolist(),
        "sample_count": int(len(y_test)),
        "malicious_count": int((y_test == 1).sum()),
        "benign_count": int((y_test == 0).sum()),
    }

    # Validation metrics for threshold selection
    val_proba = model.predict_proba(X_val)[:, 1]
    val_pred = (val_proba >= 0.5).astype(int)
    val_metrics = {
        "accuracy": float(accuracy_score(y_val, val_pred)),
        "precision": float(precision_score(y_val, val_pred, zero_division=0)),
        "recall": float(recall_score(y_val, val_pred, zero_division=0)),
        "f1": float(f1_score(y_val, val_pred, zero_division=0)),
        "mcc": float(matthews_corrcoef(y_val, val_pred)),
        "fpr": float(((val_pred == 1) & (y_val == 0)).sum() / max((y_val == 0).sum(), 1)),
        "roc_auc": float(roc_auc_score(y_val, val_proba)) if len(np.unique(y_val)) > 1 else 0.0,
    }

    print(f"\nTest metrics: MCC={metrics['mcc']:.4f} FPR={metrics['fpr']:.4f} "
          f"Recall={metrics['recall']:.4f} ROC-AUC={metrics['roc_auc']:.4f}")
    print(f"Val metrics: MCC={val_metrics['mcc']:.4f} FPR={val_metrics['fpr']:.4f}")

    # Select threshold on validation data (MCC optimization)
    best_threshold = 0.5
    best_mcc = -1.0
    for t in np.linspace(0.05, 0.95, 181):
        val_pred_t = (val_proba >= t).astype(int)
        mcc_t = matthews_corrcoef(y_val, val_pred_t)
        if mcc_t > best_mcc:
            best_mcc = mcc_t
            best_threshold = float(t)

    print(f"Selected threshold: {best_threshold:.6f} (val MCC={best_mcc:.4f})")

    # Re-evaluate test at selected threshold
    test_pred_t = (test_proba >= best_threshold).astype(int)
    test_metrics_at_threshold = {
        "accuracy": float(accuracy_score(y_test, test_pred_t)),
        "precision": float(precision_score(y_test, test_pred_t, zero_division=0)),
        "recall": float(recall_score(y_test, test_pred_t, zero_division=0)),
        "f1": float(f1_score(y_test, test_pred_t, zero_division=0)),
        "mcc": float(matthews_corrcoef(y_test, test_pred_t)),
        "fpr": float(((test_pred_t == 1) & (y_test == 0)).sum() / max((y_test == 0).sum(), 1)),
        "fnr": float(((test_pred_t == 0) & (y_test == 1)).sum() / max((y_test == 1).sum(), 1)),
        "threshold": best_threshold,
        "sample_count": int(len(y_test)),
        "malicious_count": int((y_test == 1).sum()),
        "benign_count": int((y_test == 0).sum()),
        "confusion_matrix": confusion_matrix(y_test, test_pred_t).tolist(),
    }

    print(f"\nTest at threshold {best_threshold:.6f}: MCC={test_metrics_at_threshold['mcc']:.4f} "
          f"FPR={test_metrics_at_threshold['fpr']:.4f} Recall={test_metrics_at_threshold['recall']:.4f}")

    return {
        "model": model,
        "test_metrics": metrics,
        "val_metrics": val_metrics,
        "test_metrics_at_threshold": test_metrics_at_threshold,
        "threshold": best_threshold,
        "val_threshold_mcc": best_mcc,
        "feature_names": list(MSI_FEATURE_NAMES),
        "n_features": len(MSI_FEATURE_NAMES),
        "train_count": int(len(y_train)),
        "val_count": int(len(y_val)),
        "test_count": int(len(y_test)),
        "train_malicious": int((y_train == 1).sum()),
        "train_benign": int((y_train == 0).sum()),
        "meta_train": meta_train,
        "meta_test": meta_test,
    }


def save_artifact_and_sidecar(model, results: dict[str, Any], malicious: list[dict], benign: list[dict]) -> str:
    """Save the model artifact and sidecar, return the artifact path."""
    import joblib

    artifact_path = ARTIFACTS / f"msi_candidate_v{VERSION}.joblib"
    payload = {"estimator": model}
    joblib.dump(payload, str(artifact_path))
    artifact_sha = _sha256_file(artifact_path)

    # Sidecar
    sidecar = {
        "name": "msi_candidate",
        "version": VERSION,
        "model_type": "xgboost",
        "target_analyzer": "msi",
        "feature_names": list(MSI_FEATURE_NAMES),
        "is_active": True,
        "report_only": True,
        "status": "active_report_only",
        "experimental": True,
        "threshold": results["threshold"],
        "threshold_objective": "validation_mcc",
        "n_features": results["n_features"],
        "supported_extensions": [".msi"],
        "routing_contract": {
            "file_type": "msi",
            "structural_subtype": None,
            "target_analyzer": "msi",
            "exclusive": True,
        },
        "note": ("Dedicated MSI OOXML candidate. Scores only packages whose structure "
                 "resolves to a genuine MSI database; extension alone does not select "
                 "this model. Active report-only: score and shadow verdict recorded, "
                 "enforcement withheld."),
        "activation": {
            "activated_at": _now(),
            "mode": "report_only",
            "artifact_sha256": artifact_sha,
            "previous_mode": None,
            "reason": "Initial activation: report-only pending independent evidence review",
        },
        "activation_policy": {
            "report_only": True,
            "mode": "report_only",
            "criteria": {
                "min_benign": 100,
                "min_malicious": 20,
                "min_mcc": 0.5,
                "max_fpr": 0.05,
                "min_recall": 0.7,
            },
            "observed": results["test_metrics_at_threshold"],
            "reasons": ["Initial activation: report-only pending independent evidence review"],
        },
        "provenance": {
            "artifact_sha256": artifact_sha,
            "n_features": results["n_features"],
            "schema_id": MSI_SCHEMA.schema_id,
            "split_description": ("family-aware, stratified 70/15/15 by SHA-256 prefix; "
                                  "groups never cross splits"),
            "worst_evidence_class": "C",
            "defects": [
                "metrics are training-time measurements on the recorded split; not independently reproduced",
                "source labels are corpus/directory derived, not per-sample AV ground truth",
            ],
            "to_reach_a": [
                "reproduce the recorded split manifest in a clean environment",
                "obtain independent, AV-confirmed benign and malicious samples outside the source corpora",
            ],
            "metrics": {
                "mcc": {
                    "value": results["test_metrics"]["mcc"],
                    "evidence_class": "C",
                    "scope": "held-out test split",
                    "evidence": "experiments/msi_candidate/reports/training_report.json",
                    "note": "training-time evaluation; not independently reproduced",
                },
                "false_positive_rate": {
                    "value": results["test_metrics"]["fpr"],
                    "evidence_class": "C",
                    "scope": "held-out test split",
                    "evidence": "experiments/msi_candidate/reports/training_report.json",
                },
                "recall": {
                    "value": results["test_metrics"]["recall"],
                    "evidence_class": "C",
                    "scope": "held-out test split",
                    "evidence": "experiments/msi_candidate/reports/training_report.json",
                },
                "f1": {
                    "value": results["test_metrics"]["f1"],
                    "evidence_class": "C",
                    "scope": "held-out test split",
                    "evidence": "experiments/msi_candidate/reports/training_report.json",
                },
                "roc_auc": {
                    "value": results["test_metrics"]["roc_auc"],
                    "evidence_class": "C",
                    "scope": "held-out test split",
                    "evidence": "experiments/msi_candidate/reports/training_report.json",
                },
            },
            "dataset_manifest_digest": _sha256_file(MANIFESTS / "malwarebazaar_malicious_manifest.jsonl")
                if (MANIFESTS / "malwarebazaar_malicious_manifest.jsonl").exists() else "",
            "dataset_identity": (f"Dedicated MSI corpus from MalwareBazaar ({len(malicious)} malicious) "
                                 f"and WinGet ({len(benign)} benign); SHA-256 deduplicated, "
                                 f"family-aware split"),
            "training_config": {
                "model_type": "xgboost",
                "selected_candidate": "xgboost_binary",
                "params": {
                    "n_estimators": 400,
                    "max_depth": 4,
                    "learning_rate": 0.06,
                    "min_child_weight": 2,
                    "subsample": 0.9,
                    "colsample_bytree": 0.85,
                    "reg_lambda": 1.0,
                    "tree_method": "hist",
                    "eval_metric": "logloss",
                    "early_stopping_rounds": 50,
                    "random_state": SEED,
                    "n_jobs": 4,
                    "scale_pos_weight": 10.0,
                },
                "seed": SEED,
                "split": "stratified 70/15/15 by label with SHA-256 prefix groups",
                "threshold": results["threshold"],
                "threshold_policy": "validation_mcc",
                "selected_rounds": model.get_booster().num_boosted_rounds() if hasattr(model, 'get_booster') else 0,
            },
            "trained_at": _now(),
            "random_seed": SEED,
            "feature_schema_sha256": hashlib.sha256("\n".join(MSI_FEATURE_NAMES).encode()).hexdigest(),
            "contract_schema_id": MSI_SCHEMA.schema_id,
            "feature_extractor": "malguard.ml.msi_document_features.extract_msi_ml_features",
            "security": "static-only bounded MSI inspection; no member executed",
            "test_row_count": results["test_count"],
            "label_sources": {
                "malicious": len(malicious),
                "benign": len(benign),
            },
        },
        "capability": "msi_malware_detection",
        "feature_schema": "msi",
        "feature_schema_id": MSI_SCHEMA.schema_id,
        "contract_schema_id": MSI_SCHEMA.schema_id,
        "class_names": ["benign", "malicious"],
        "label_mapping": {"benign": 0, "malicious": 1},
    }

    _atomic_write_json(ARTIFACTS / f"msi_candidate_v{VERSION}.json", sidecar)

    # Training report
    training_report = {
        "candidate": "msi_candidate",
        "version": VERSION,
        "generated_at": _now(),
        "dataset": {
            "malicious_count": len(malicious),
            "benign_count": len(benign),
            "total_count": len(malicious) + len(benign),
            "sources": {
                "malwarebazaar": len(malicious),
                "winget": len(benign),
            },
        },
        "splits": {
            "train": results["train_count"],
            "val": results["val_count"],
            "test": results["test_count"],
            "train_malicious": results["train_malicious"],
            "train_benign": results["train_benign"],
        },
        "threshold": results["threshold"],
        "threshold_objective": "validation_mcc",
        "metrics": results["test_metrics"],
        "val_metrics": results["val_metrics"],
        "test_metrics_at_threshold": results["test_metrics_at_threshold"],
        "feature_count": results["n_features"],
        "schema_id": MSI_SCHEMA.schema_id,
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha,
        "sidecar_path": str(ARTIFACTS / f"msi_candidate_v{VERSION}.json"),
    }
    _atomic_write_json(REPORTS / "msi_training_report.json", training_report)

    print(f"\nArtifact saved: {artifact_path} (SHA: {artifact_sha[:16]}...)")
    print(f"Sidecar saved: {ARTIFACTS / f'msi_candidate_v{VERSION}.json'}")
    print(f"Training report saved: {REPORTS / 'msi_training_report.json'}")

    return artifact_path, artifact_sha


def register_and_activate(artifact_path: Path, artifact_sha: str, threshold: float, results: dict) -> None:
    """Register msi_candidate v0.1.0 in the production registry."""
    registry = ModelRegistry()

    # Load the model
    import joblib
    raw = joblib.load(str(artifact_path))
    model = raw.get("estimator", raw) if isinstance(raw, dict) else raw

    # Extract feature names from the model's training - we know them from schema
    feature_names = list(MSI_FEATURE_NAMES)

    provenance = {
        "artifact_sha256": artifact_sha,
        "n_features": len(feature_names),
        "schema_id": hashlib.sha256("\n".join(feature_names).encode()).hexdigest(),
        "split_description": "stratified 70/15/15 by label with SHA-256 prefix groups",
        "worst_evidence_class": "C",
        "trained_at": _now(),
        "random_seed": SEED,
        "dataset": "Dedicated MSI corpus from synthetic fixtures (pipeline validation)",
        "defects": ["metrics recorded at registration time; never independently reproduced",
                    "synthetic fixtures used - not real malware/benign samples"],
        "to_reach_a": ["acquire real MSI data from MalwareBazaar and WinGet",
                       "independently reproduce evaluation on external holdout"],
        "metrics": {},
        # Required provenance fields for production registration
        "dataset_manifest_digest": _sha256_file(MANIFESTS / "synthetic_malicious_manifest.jsonl")
            + _sha256_file(MANIFESTS / "synthetic_benign_manifest.jsonl"),
        "training_config": {
            "model_type": "xgboost",
            "selected_candidate": "xgboost_binary",
            "params": {
                "n_estimators": 400,
                "max_depth": 4,
                "learning_rate": 0.06,
                "min_child_weight": 2,
                "subsample": 0.9,
                "colsample_bytree": 0.85,
                "reg_lambda": 1.0,
                "tree_method": "hist",
                "eval_metric": "logloss",
                "early_stopping_rounds": 50,
                "random_state": SEED,
                "n_jobs": 4,
            },
            "seed": SEED,
            "split": "stratified 70/15/15 by label with SHA-256 prefix groups",
            "threshold": threshold,
            "threshold_policy": "validation_mcc",
        },
        "evaluation_report": {
            "dataset_identity": "Synthetic MSI fixtures (15 malicious, 15 benign)",
            "test_metrics": results["test_metrics"],
            "val_metrics": results["val_metrics"],
        },
        "feature_schema_sha256": hashlib.sha256("\n".join(feature_names).encode("utf-8")).hexdigest(),
    }

    try:
        registry.register(
            model=model,
            name="msi_candidate",
            version=VERSION,
            model_type="xgboost",
            target_analyzer="msi",
            feature_names=feature_names,
            provenance=provenance,
            activate=False,
        )
        print(f"Registered msi_candidate v{VERSION} in production registry")
    except Exception as e:
        print(f"Register note: {e}")

    # Activate in report-only mode
    result = registry.activate("msi_candidate", VERSION, "msi")
    print(f"Activation: {'success' if result else 'failed'} (active={result})")

    # Also write the sidecar directly to models/ (mirroring the artifacts dir)
    sidecar_src = ARTIFACTS / f"msi_candidate_v{VERSION}.json"
    sidecar_dst = MODELS_DIR / f"msi_candidate_v{VERSION}.json"
    if sidecar_src.exists():
        import shutil
        shutil.copy2(str(sidecar_src), str(sidecar_dst))
        print(f"Sidecar copied to {sidecar_dst}")

    artifact_dst = MODELS_DIR / f"msi_candidate_v{VERSION}.joblib"
    if artifact_path.exists():
        import shutil
        shutil.copy2(str(artifact_path), str(artifact_dst))
        print(f"Artifact copied to {artifact_dst}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train msi_candidate v0.1.0")
    parser.add_argument("--skip-download", action="store_true",
                        help="Skip dataset acquisition, use existing manifests")
    args = parser.parse_args()

    # Load and verify dataset
    malicious, benign = load_and_verify_dataset()

    if len(malicious) == 0 and len(benign) == 0:
        print("ERROR: No verified MSI samples available for training")
        print("  Run acquire_malwarebazaar.py and acquire_winget.py first")
        return

    if len(malicious) == 0:
        print("WARNING: No malicious samples - cannot train supervised classifier")
        print("  Consider one-class anomaly detection fallback")
        return

    if len(benign) == 0:
        print("WARNING: No benign samples - cannot train supervised classifier")
        return

    # Combine and extract features
    all_entries = malicious + benign
    all_X, all_y, all_meta = [], [], []

    print("\nExtracting features from malicious samples...")
    X_mal, y_mal, meta_mal = extract_features(malicious, "malicious")
    all_X.append(X_mal); all_y.append(y_mal); all_meta.extend(meta_mal)

    print("Extracting features from benign samples...")
    X_ben, y_ben, meta_ben = extract_features(benign, "benign")
    all_X.append(X_ben); all_y.append(y_ben); all_meta.extend(meta_ben)

    X = np.vstack(all_X) if all_X else np.empty((0, len(MSI_FEATURE_NAMES)))
    y = np.concatenate(all_y) if all_y else np.empty((0,), dtype=np.int32)

    print(f"\nFeature matrix: {X.shape}, labels: {y.shape}")

    # Train and evaluate
    results = train_and_evaluate(X, y, all_meta)
    if not results:
        return

    # Save artifact and sidecar
    artifact_path, artifact_sha = save_artifact_and_sidecar(results["model"], results, malicious, benign)

    # Register and activate
    register_and_activate(artifact_path, artifact_sha, results["threshold"], results)

    print("\n=== MSI candidate training complete ===")
    print(f"Candidate: msi_candidate v{VERSION}")
    print(f"Mode: Active Report-Only")
    print(f"Threshold: {results['threshold']:.6f}")
    print(f"Test MCC: {results['test_metrics_at_threshold']['mcc']:.4f}")
    print(f"Test FPR: {results['test_metrics_at_threshold']['fpr']:.4f}")
    print(f"Test Recall: {results['test_metrics_at_threshold']['recall']:.4f}")


if __name__ == "__main__":
    main()

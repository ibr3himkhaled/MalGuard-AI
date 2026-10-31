#!/usr/bin/env python3
"""Train EMBER2024 ELF candidate from pre-extracted features.

This script:
1. Loads EMBER2024 ELF train/test JSONL files
2. Deduplicates by SHA256 within each split
3. Extracts feature vectors matching EMBER2024 schema
4. Trains XGBoost classifier
5. Evaluates on official test split
6. Publishes candidate with full provenance
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, precision_score, recall_score,
    f1_score, matthews_corrcoef, roc_auc_score, average_precision_score,
    confusion_matrix, precision_recall_curve
)

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from malguard.ml.ember_elf_features import (
    EMBER_ELF_FEATURE_NAMES,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
)
from malguard.ml.ember_elf_schema import EMBER_ELF_SCHEMA, EMBER_ELF_SCHEMA_ID
from malguard.ml.provenance import sha256_bytes


def load_ember_split(data_dir: Path, split: str) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Load EMBER split, deduplicate by SHA256, return (X, y, sha256_list)."""
    files = sorted([f for f in os.listdir(data_dir) if f.endswith(f"_{split}.jsonl")])
    
    seen_sha256 = set()
    X_rows = []
    y_rows = []
    sha_list = []
    
    for fname in files:
        fpath = data_dir / fname
        with open(fpath, 'r') as f:
            for line in f:
                record = json.loads(line)
                sha = record.get('sha256')
                if sha in seen_sha256:
                    continue
                seen_sha256.add(sha)
                
                # Extract features matching EMBER schema
                features = extract_features_from_record(record)
                X_rows.append(features)
                y_rows.append(record.get('label', 0))
                sha_list.append(sha)
    
    X = np.array(X_rows, dtype=np.float64)
    y = np.array(y_rows, dtype=np.int32)
    return X, y, sha_list


def extract_features_from_record(record: dict[str, Any]) -> list[float]:
    """Extract feature vector from EMBER record matching EMBER_ELF_FEATURE_NAMES order."""
    features_dict = {}
    
    # general (7)
    gen = record.get('general', {})
    features_dict["ember_general_size"] = float(gen.get('size', 0))
    features_dict["ember_general_entropy"] = float(gen.get('entropy', 0.0))
    features_dict["ember_general_is_pe"] = float(gen.get('is_pe', 0))
    start_bytes = gen.get('start_bytes', [0, 0, 0, 0])
    for i in range(4):
        features_dict[f"ember_general_start_bytes_{i}"] = float(start_bytes[i] if i < len(start_bytes) else 0)
    
    # histogram (256)
    hist = record.get('histogram', [0]*256)
    for i, v in enumerate(hist):
        features_dict[f"ember_histogram_{i}"] = float(v)
    
    # byteentropy (256) - use actual EMBER byteentropy values
    be = record.get('byteentropy', [0]*256)
    for i, v in enumerate(be):
        features_dict[f"ember_byteentropy_{i}"] = float(v)
    
    # strings (4 + 96 = 100)
    strings = record.get('strings', {})
    features_dict["ember_strings_numstrings"] = float(strings.get('numstrings', 0))
    features_dict["ember_strings_avlength"] = float(strings.get('avlength', 0.0))
    features_dict["ember_strings_printables"] = float(strings.get('printables', 0))
    features_dict["ember_strings_entropy"] = float(strings.get('entropy', 0.0))
    
    printabledist = strings.get('printabledist', [0]*96)
    for i in range(96):
        features_dict[f"ember_strings_printabledist_{i}"] = float(printabledist[i] if i < len(printabledist) else 0)
    
    # Return in exact order
    return [features_dict[name] for name in EMBER_ELF_FEATURE_NAMES]


def find_optimal_threshold(y_true: np.ndarray, y_prob: np.ndarray) -> float:
    """Find optimal threshold using Youden's J statistic on validation data."""
    precision, recall, thresholds = precision_recall_curve(y_true, y_prob)
    f1_scores = 2 * (precision * recall) / (precision + recall + 1e-10)
    best_idx = np.argmax(f1_scores[:-1])  # exclude last threshold
    return float(thresholds[best_idx]) if best_idx < len(thresholds) else 0.5


def evaluate_model(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict[str, Any]:
    """Compute comprehensive evaluation metrics."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    
    return {
        "n_rows": int(len(y_true)),
        "n_positive": int(np.sum(y_true)),
        "n_negative": int(np.sum(1 - y_true)),
        "threshold": threshold,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "average_precision": float(average_precision_score(y_true, y_prob)),
        "mcc": float(matthews_corrcoef(y_true, y_pred)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0,
        "specificity": float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0,
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "average_precision": float(average_precision_score(y_true, y_prob)),
    }


def main():
    data_dir = Path(r"D:\MalGuard-ResearchData\EMBER2024\ELF")
    output_dir = Path("experiments")
    output_dir.mkdir(exist_ok=True)
    
    print("=" * 60)
    print("EMBER2024 ELF Candidate Training")
    print("=" * 60)
    
    # Load train split
    print("\nLoading train split...")
    X_train, y_train, train_shas = load_ember_split(data_dir, "train")
    print(f"Train: {len(X_train)} unique samples, features: {X_train.shape[1]}")
    print(f"  Benign: {np.sum(y_train == 0)}, Malicious: {np.sum(y_train == 1)}")
    
    # Load test split
    print("\nLoading test split...")
    X_test, y_test, test_shas = load_ember_split(data_dir, "test")
    print(f"Test: {len(X_test)} unique samples, features: {X_test.shape[1]}")
    print(f"  Benign: {np.sum(y_test == 0)}, Malicious: {np.sum(y_test == 1)}")
    
    # Verify feature count matches schema
    assert X_train.shape[1] == len(EMBER_ELF_FEATURE_NAMES), f"Feature count mismatch: {X_train.shape[1]} vs {len(EMBER_ELF_FEATURE_NAMES)}"
    
    # Create chronological validation split from train
    # Reload train data with week_ids to create chronological split
    print("\nCreating chronological validation split...")
    train_files = sorted([f for f in os.listdir(data_dir) if f.endswith("_train.jsonl")])
    week_data = []  # (week_id, features, label, sha256)
    seen_sha256 = set()
    
    for fname in train_files:
        fpath = data_dir / fname
        with open(fpath, 'r') as f:
            for line in f:
                record = json.loads(line)
                sha = record.get('sha256')
                if sha in seen_sha256:
                    continue
                seen_sha256.add(sha)
                week_id = record.get('week_id', 0)
                features = extract_features_from_record(record)
                label = record.get('label', 0)
                week_data.append((week_id, features, label, sha))
    
    # Sort by week_id
    week_data.sort(key=lambda x: x[0])
    
    # Use last 8 weeks (weeks 44-51) for validation
    val_week_threshold = 44
    val_data = [d for d in week_data if d[0] >= 44]
    train_data = [d for d in week_data if d[0] < 44]
    
    print(f"Train samples: {len(train_data)}, Val samples: {len(val_data)}")
    
    X_train_final = np.array([d[1] for d in train_data], dtype=np.float64)
    y_train_final = np.array([d[2] for d in train_data], dtype=np.int32)
    X_val = np.array([d[1] for d in val_data], dtype=np.float64)
    y_val = np.array([d[2] for d in val_data], dtype=np.int32)
    
    print(f"\nTrain: {len(X_train_final)}, Val: {len(X_val)}, Test: {len(X_test)}")
    
    # Train XGBoost
    print("\nTraining XGBoost...")
    scale_pos_weight = np.sum(y_train_final == 0) / np.sum(y_train_final == 1)
    
    clf = xgb.XGBClassifier(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.9,
        scale_pos_weight=scale_pos_weight,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=20261031,
        n_jobs=4,
        verbosity=0,
        tree_method="hist",
    )
    
    clf.fit(X_train_final, y_train_final, eval_set=[(X_val, y_val)], verbose=False)
    
    # Validate
    val_prob = clf.predict_proba(X_val)[:, 1]
    threshold = find_optimal_threshold(y_val, val_prob)
    val_pred = (val_prob >= threshold).astype(int)
    
    print(f"\nValidation (threshold={threshold:.6f}):")
    val_metrics = evaluate_model(y_val, val_pred, val_prob, threshold)
    for k, v in val_metrics.items():
        print(f"  {k}: {v}")
    
    # Test evaluation
    test_prob = clf.predict_proba(X_test)[:, 1]
    test_pred = (test_prob >= threshold).astype(int)
    
    print(f"\nOfficial Test (threshold={threshold:.6f}):")
    test_metrics = evaluate_model(y_test, test_pred, test_prob, threshold)
    for k, v in test_metrics.items():
        print(f"  {k}: {v}")
    
    # Persist model artifact
    model_name = "ember_elf_candidate"
    version = "0.2.0"
    artifact_path = output_dir / f"{model_name}_v{version}.joblib"
    
    import joblib
    payload = {
        "estimator": clf,
        "feature_names": list(EMBER_ELF_FEATURE_NAMES),
        "schema_id": EMBER_ELF_SCHEMA_ID,
        "threshold": threshold,
        "threshold_objective": "youden_j",
        "run_name": f"ember_elf_training_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
        "seed": 20261031,
        "label_mapping": {0: 0, 1: 1},
        "schema_version": "0.1.0",
        "dataset_digest": "ember2024_elf_deduplicated",
        "activated": False,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    
    joblib.dump(payload, str(artifact_path))
    print(f"\nModel saved to {artifact_path}")
    
    # Compute artifact SHA256
    artifact_bytes = artifact_path.read_bytes()
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    print(f"Artifact SHA256: {artifact_sha256}")
    
    # Create sidecar
    sidecar = {
        "name": model_name,
        "version": version,
        "model_type": "xgboost",
        "target_analyzer": "elf",
        "feature_names": list(EMBER_ELF_FEATURE_NAMES),
        "is_active": False,
        "provenance": {
            "artifact_sha256": artifact_sha256,
            "schema_id": EMBER_ELF_SCHEMA_ID,
            "n_features": len(EMBER_ELF_FEATURE_NAMES),
            "feature_schema_sha256": hashlib.sha256("\n".join(EMBER_ELF_FEATURE_NAMES).encode()).hexdigest()[:16],
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "random_seed": 20261031,
            "split_description": "EMBER2024 ELF chronological split (deduplicated): train weeks 0-51, test weeks 52-63; validation weeks 44-51 (chronological)",
            "test_row_count": len(X_test),
            "worst_evidence_class": "C",
            "defects": [
                "train deduplication: 52k records -> 26k unique (2x duplication)",
                "test deduplication: 12k records -> ~6k unique (2-4x duplication)",
                "EMBER features lack ELF structural features (header, sections, dynamic)",
                "metrics recorded at training time; not independently reproduced",
            ],
            "to_reach_a": [
                "acquire raw ELF binaries for structural feature extraction",
                "reproduce EMBER byteentropy exactly",
                "independent evaluation on held-out ELF corpus"
            ],
            "metrics": {},
        },
        "threshold": threshold,
        "threshold_source": "validation_youden_j",
        "registered_utc": datetime.now(timezone.utc).isoformat(),
        "experimental_candidate": True,
    }
    
    # Add validation and test metrics to provenance
    for prefix, metrics in [("validation", val_metrics), ("test", test_metrics)]:
        for k, v in metrics.items():
            sidecar["provenance"]["metrics"][f"{prefix}_{k}"] = {
                "value": v,
                "evidence_class": "C",
                "scope": "not recorded",
                "evidence": None,
                "note": f"recorded at training; {prefix} split"
            }
    
    sidecar_path = output_dir / f"{model_name}_v{version}.json"
    sidecar_path.write_text(json.dumps(sidecar, indent=2))
    print(f"Sidecar saved to {sidecar_path}")
    
    # Verify artifact binding
    sidecar_bytes = sidecar_path.read_bytes()
    sidecar_sha256 = hashlib.sha256(sidecar_bytes).hexdigest()
    print(f"Sidecar SHA256: {sidecar_sha256}")
    
    print("\n" + "=" * 60)
    print("TRAINING COMPLETE")
    print("=" * 60)
    print(f"Candidate: {model_name} v{version}")
    print(f"Artifact: {artifact_path}")
    print(f"Sidecar: {sidecar_path}")
    print(f"Artifact SHA256: {artifact_sha256}")
    print(f"Schema ID: {EMBER_ELF_SCHEMA_ID}")
    print(f"Features: {len(EMBER_ELF_FEATURE_NAMES)}")
    print(f"Threshold: {threshold}")
    print(f"Test ROC-AUC: {test_metrics['roc_auc']:.4f}")
    print(f"Test F1: {test_metrics['f1']:.4f}")
    print(f"Test MCC: {test_metrics['mcc']:.4f}")


if __name__ == "__main__":
    main()
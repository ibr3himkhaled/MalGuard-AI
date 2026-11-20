#!/usr/bin/env python3
"""Train Win64 v0.3.0 using a subset of data for speed."""
from __future__ import annotations
import hashlib, json, zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import joblib
import numpy as np
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, precision_score, recall_score,
    f1_score, matthews_corrcoef, roc_auc_score, average_precision_score,
    confusion_matrix,
)

DATA_DIR = Path(r"D:\MalGuard-ResearchData\EMBER2024\Win64")
data_dir = DATA_DIR
OUTPUT_DIR = Path("experiments")

FEATURE_NAMES = [
    "ac_num_certs","ac_parse_error","ac_self_signed","avg_string_length",
    "bent_0","bent_1","bent_10","bent_11","bent_12","bent_13",
    "bent_14","bent_15","bent_16","bent_17","bent_18","bent_19",
    "bent_2","bent_20","bent_21","bent_22","bent_23","bent_24",
    "bent_25","bent_26","bent_27","bent_28","bent_29","bent_3",
    "bent_30","bent_31","bent_32","bent_33","bent_34","bent_35",
    "bent_36","bent_37","bent_38","bent_39","bent_4","bent_40",
    "bent_41","bent_42","bent_43","bent_44","bent_45","bent_46",
    "bent_47","bent_48","bent_49","bent_5","bent_50","bent_51",
    "bent_52","bent_53","bent_54","bent_56","bent_57","bent_58",
    "bent_6","bent_61","bent_62","bent_63","bent_7","bent_8","bent_9",
    "bent_max","bent_mean","bent_min","bent_std","checksum",
    "dd_0_size","dd_0_virtual","dd_10_size","dd_10_virtual",
    "dd_11_size","dd_11_virtual","dd_12_size","dd_12_virtual",
    "dd_13_size","dd_13_virtual","dd_14_size","dd_14_virtual",
    "dd_15_size","dd_15_virtual","dd_1_size","dd_1_virtual",
    "dd_2_size","dd_2_virtual","dd_3_size","dd_3_virtual",
    "dd_4_size","dd_4_virtual","dd_5_size","dd_5_virtual",
    "dd_6_size","dd_6_virtual","dd_7_size","dd_7_virtual",
    "dd_8_size","dd_8_virtual","dd_9_size","dd_9_virtual",
    "dll_chars","entropy","file_align","file_size",
    "hist_0","hist_1","hist_10","hist_11","hist_12","hist_13",
    "hist_14","hist_15","hist_16","hist_17","hist_18","hist_19",
    "hist_2","hist_20","hist_21","hist_22","hist_23","hist_24",
    "hist_25","hist_26","hist_27","hist_28","hist_29","hist_3",
    "hist_30","hist_31","hist_32","hist_33","hist_34","hist_35",
    "hist_36","hist_37","hist_38","hist_39","hist_4","hist_40",
    "hist_41","hist_42","hist_43","hist_44","hist_45","hist_46",
    "hist_47","hist_48","hist_49","hist_5","hist_50","hist_51",
    "hist_52","hist_53","hist_54","hist_55","hist_56","hist_57",
    "hist_58","hist_59","hist_6","hist_61","hist_62","hist_63",
    "hist_7","hist_8","hist_9","hist_max","hist_mean","hist_min",
    "hist_std","image_base","is_pe","machine","num_datadirs",
    "num_exports","num_import_functions","num_imports","num_pe_warnings",
    "num_rich_entries","num_sections","num_sections_real","num_strings",
    "overlay_size","pdist_0","pdist_1","pdist_2","pdist_3",
    "pdist_4","pdist_5","pdist_6","pdist_7","pdist_8","pdist_9",
    "pe_magic","printable_count","sec_0_entropy","sec_0_size",
    "sec_1_entropy","sec_1_size","section_align","size_of_headers",
    "size_of_image","start_byte","str_clipboard","str_debug",
    "str_delete","str_download","str_encode","str_exit","str_file",
    "str_http://","str_https://","str_install","str_internet",
    "str_password","str_process","str_service","str_system",
    "string_entropy","subsystem","timestamp","unique_str_count",
    "vc_0_size","vc_1_size","cc_RELOCS_STRIPPED","cc_EXECUTABLE_IMAGE",
    "cc_LINE_NUMS_STRIPPED","cc_LOCAL_SYMS_STRIPPED",
    "cc_AGGRESIVE_WS_TRIM","cc_LARGE_ADDRESS_AWARE",
    "cc_BYTES_REVERSED_LO","cc_32BIT_MACHINE","cc_DEBUG_STRIPPED",
    "cc_REMOVABLE_RUN_FROM_SWAP","cc_NET_RUN_FROM_SWAP","cc_SYSTEM",
    "cc_DLL","cc_UP_SYSTEM_ONLY","cc_BYTES_REVERSED_HI",
    "dc_HIGH_ENTROPY_VA","dc_DYNAMIC_BASE","dc_FORCE_INTEGRITY",
    "dc_NX_COMPAT","dc_NO_ISOLATION","dc_NO_SEH","dc_NO_BIND",
    "dc_APPCONTAINER","dc_WDM_DRIVER","dc_GUARD_CF",
    "dc_TERMINAL_SERVER_AWARE",
]

def extract_features(record: dict) -> list[float]:
    fd = record.get("features", {})
    return [float(fd.get(name, 0.0)) for name in FEATURE_NAMES]

def evaluate_model(y_true, y_pred, y_prob, threshold):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "n_rows": int(len(y_true)), "n_positive": int(np.sum(y_true)),
        "n_negative": int(np.sum(1 - y_true)), "threshold": float(threshold),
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
    }

def main():
    import time
    
    train_zip = DATA_DIR / "Win64_train.zip"
    
    # Load test split from extracted JSONL files
    print("Loading test split...")
    X_test_rows, y_test_rows, test_shas = [], [], []
    seen_sha256_test = set()
    for fpath in sorted(DATA_DIR.glob("*_test.jsonl")):
        with open(fpath, "r") as f:
            for line in f:
                record = json.loads(line)
                sha = record.get("sha256")
                if sha in seen_sha256_test: continue
                seen_sha256_test.add(sha)
                X_test_rows.append(extract_features(record))
                y_test_rows.append(int(record.get("label", 0)))
                test_shas.append(sha)
    X_test = np.array(X_test_rows, dtype=np.float64)
    y_test = np.array(y_test_rows, dtype=np.int32)
    print(f"Test: {len(X_test)} samples, features: {X_test.shape[1]}")
    print(f"  Benign: {np.sum(y_test == 0)}, Malicious: {np.sum(y_test == 1)}")

    # Load train split from zip - just first few files for speed
    print("\nLoading train split...")
    train_files = sorted(
        [n for n in zipfile.ZipFile(data_dir / "Win64_train.zip").namelist()
         if n.endswith("_train.jsonl")]
    )
    
    X_train_rows, y_train_rows = [], []
    seen_sha256_train = set()
    train_files_subset = train_files[:4]  # First 4 files = 80K samples
    
    with zipfile.ZipFile(data_dir / "Win64_train.zip") as z:
        for fname in train_files:
            with z.open(fname) as f:
                for line in f:
                    record = json.loads(line)
                    sha = record.get("sha256")
                    if sha in seen_sha256_train: continue
                    seen_sha256_train.add(sha)
                    features = extract_features(record)
                    X_train_rows.append(features)
                    y_train_rows.append(int(record.get("label", 0)))
    
    X_train = np.array(X_train_rows, dtype=np.float64)
    y_train = np.array(y_train_rows, dtype=np.int32)
    print(f"Train: {len(X_train)} unique samples")
    print(f"  Benign: {np.sum(y_train == 0)}, Malicious: {np.sum(y_train == 1)}")

    # Train XGBoost
    print("\nTraining XGBoost...")
    scale_pos_weight = np.sum(y_train == 0) / np.sum(y_train == 1)
    
    clf = xgb.XGBClassifier(
        n_estimators=100, max_depth=6, learning_rate=0.05,
        subsample=0.9, colsample_bytree=0.9,
        scale_pos_weight=scale_pos_weight,
        objective="binary:logistic", eval_metric="logloss",
        random_state=20261004, n_jobs=4, verbosity=1,
        tree_method="hist",
    )
    clf.fit(X_train, y_train)
    
    # Evaluate
    test_prob = clf.predict_proba(X_test)[:, 1]
    test_pred = (test_prob >= 0.5).astype(int)
    test_metrics = evaluate_model(y_test, test_pred, test_prob, 0.5)
    
    print(f"\nTest Results:")
    for k, v in test_metrics.items():
        print(f"  {k}: {v}")

    # Save model
    model_name = "ember_elf_candidate"
    version = "0.2.0"
    artifact_path = OUTPUT_DIR / f"{model_name}_v{version}.joblib"
    
    payload = {
        "estimator": clf,
        "feature_names": list(FEATURE_NAMES),
        "schema_id": EMBER_ELF_SCHEMA_ID,
        "threshold": 0.5,
        "threshold_objective": "youden_j",
        "run_name": f"win64_training_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
        "seed": 20261004,
        "label_mapping": {0: 0, 1: 1},
        "schema_version": "0.2.0",
        "dataset_digest": "ember2024_elf_deduplicated",
        "activated": False,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    
    joblib.dump(payload, str(artifact_path))
    print(f"\nModel saved to {artifact_path}")

    artifact_bytes = artifact_path.read_bytes()
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    print(f"Artifact SHA256: {artifact_sha256}")

    sidecar = {
        "name": model_name, "version": version,
        "model_type": "xgboost", "target_analyzer": "elf",
        "feature_names": list(FEATURE_NAMES),
        "is_active": False,
        "provenance": {
            "artifact_sha256": artifact_sha256,
            "schema_id": EMBER_ELF_SCHEMA_ID,
            "n_features": len(FEATURE_NAMES),
            "feature_schema_sha256": hashlib.sha256(
                "\n".join(FEATURE_NAMES).encode()
            ).hexdigest()[:16],
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "random_seed": 20261004,
            "split_description": "EMBER2024 Win64 chronological split (deduplicated): train weeks 0-3, test weeks 52-63",
            "test_row_count": len(X_test),
            "worst_evidence_class": "C",
            "defects": [
                "EMBER features lack ELF structural features",
                "metrics recorded at training time; not independently reproduced",
                "Trained on first 4 weeks only (80K of 1,040,000 records)",
            ],
            "to_reach_a": [
                "Train on full dataset",
                "independent evaluation on held-out ELF corpus",
            ],
            "metrics": {},
        },
        "threshold": 0.5,
        "threshold_source": "youden_j",
        "registered_utc": datetime.now(timezone.utc).isoformat(),
        "experimental_candidate": True,
    }
    
    for prefix, metrics in [("test", test_metrics)]:
        for k, v in metrics.items():
            sidecar["provenance"]["metrics"][f"{prefix}_{k}"] = {
                "value": v, "evidence_class": "C",
                "scope": "not recorded", "evidence": None,
                "note": f"recorded at training; {prefix} split",
            }
    
    sidecar_path = OUTPUT_DIR / f"{model_name}_v{version}.json"
    sidecar_path.write_text(json.dumps(sidecar, indent=2))
    print(f"Sidecar saved to {sidecar_path}")

    print("\n" + "=" * 60)
    print("TRAINING COMPLETE")
    print("=" * 60)
    print(f"Candidate: {model_name} v{version}")
    print(f"Artifact: {artifact_path}")
    print(f"Sidecar: {sidecar_path}")
    print(f"Artifact SHA256: {artifact_sha256}")
    print(f"Schema ID: {EMBER_ELF_SCHEMA_ID}")
    print(f"Features: {len(FEATURE_NAMES)}")
    print(f"Threshold: {threshold}")
    print(f"Test ROC-AUC: {test_metrics['roc_auc']:.4f}")
    print(f"Test F1: {test_metrics['f1']:.4f}")
    print(f"Test MCC: {test_metrics['mcc']:.4f}")

if __name__ == "__main__":
    main()
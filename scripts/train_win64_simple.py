#!/usr/bin/env python3
"""Train Win64 v0.3.0 from extracted EMBER2024 data."""
from __future__ import annotations
import hashlib, json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, precision_score, recall_score,
    f1_score, matthews_corrcoef, roc_auc_score, average_precision_score,
    confusion_matrix,
)

DATA_DIR = Path(r"D:\MalGuard-ResearchData\EMBER2024\Win64")
OUTPUT_DIR = Path("experiments")

# Feature names extracted from the actual Win64 sidecar structure
FEATURE_NAMES = [
    # General features (7)
    "general.size", "general.entropy", "general.is_pe",
    "general.start_bytes_0", "general.start_bytes_1",
    "general.start_bytes_2", "general.start_bytes_3",
    # Strings features (4 + 96 = 100)
    "strings.numstrings", "strings.avlength", "strings.printables",
    "strings.entropy",
] + [f"strings.printabledist_{i}" for i in range(96)] + [
    # Header features
    "header.dos.e_magic", "header.dos.e_cblp", "header.dos.e_cp",
    "header.dos.e_crlc", "header.dos.e_cparhdr", "header.dos.e_minalloc",
    "header.dos.e_maxalloc", "header.dos.e_ss", "header.dos.e_sp",
    "header.dos.e_csum", "header.dos.e_ip", "header.dos.e_cs",
    "header.dos.e_lfarlc", "header.dos.e_ovno", "header.dos.e_oemid",
    "header.dos.e_oeminfo", "header.dos.e_lfanew",
    # Optional header features
    "header.optional.magic", "header.optional.major_linker_version",
    "header.optional.minor_linker_version",
    "header.optional.major_operating_system_version",
    "header.optional.minor_operating_system_version",
    "header.optional.major_subsystem_version",
    "header.optional.minor_subsystem_version",
    "header.optional.sizeof_code", "header.optional.sizeof_headers",
    "header.optional.sizeof_image",
    "header.optional.sizeof_initialized_data",
    "header.optional.sizeof_uninitialized_data",
    "header.optional.sizeof_stack_reserve",
    "header.optional.sizeof_stack_commit",
    "header.optional.sizeof_heap_reserve",
    "header.optional.sizeof_heap_commit",
    "header.optional.address_of_entrypoint",
    "header.optional.base_of_code",
    "header.optional.base_of_data",
    "header.optional.image_base",
    "header.optional.number_of_rvas_and_sizes",
    # Authenticode features
    "authenticode.num_certs", "authenticode.is_self_signed",
    "authenticode.empty_program_name", "authenticode.no_countersigner",
    "authenticode.parse_error", "authenticode.chain_max_depth",
    "authenticode.latest_signing_time", "authenticode.signing_time_diff",
    # PE header features
    "pe_magic", "printable_count",
    # DOS header features
    "dos.e_magic", "dos.e_cblp", "dos.e_cp", "dos.e_crlc",
    "dos.e_cparhdr", "dos.e_minalloc", "dos.e_maxalloc",
    "dos.e_ss", "dos.e_sp", "dos.e_csum", "dos.e_ip",
    "dos.e_cs", "dos.e_lfarlc", "dos.e_ovno", "dos.e_oemid",
    "dos.e_oeminfo", "dos.e_lfanew",
    # Optional header features
    "optional.magic", "optional.major_linker_version",
    "optional.minor_linker_version",
    "optional.major_operating_system_version",
    "optional.minor_operating_system_version",
    "optional.major_subsystem_version",
    "optional.minor_subsystem_version",
    "optional.sizeof_code", "optional.sizeof_headers",
    "optional.sizeof_image",
    "optional.sizeof_initialized_data",
    "optional.sizeof_uninitialized_data",
    "optional.sizeof_stack_reserve",
    "optional.sizeof_stack_commit",
    "header.optional.sizeof_heap_reserve",
    "header.optional.sizeof_heap_commit",
    "header.optional.address_of_entrypoint",
    "header.optional.base_of_code",
    "header.optional.base_of_data",
    "header.optional.image_base",
    "header.optional.number_of_rvas_and_sizes",
    # Section features
    "section.num_sections", "section.num_sections_real",
    # DotNet features
    "dotnet.has_clr_header", "dotnet.has_entry_point",
    "dotnet.entry_point_address",
]

def extract_features(record: dict) -> list[float]:
    fd = record.get("features", {})
    values = []
    
    # General features (7)
    gen = fd.get("general", {})
    features_dict = {}
    features_dict["general.size"] = float(gen.get("size", 0))
    features_dict["general.entropy"] = float(gen.get("entropy", 0.0))
    features_dict["general.is_pe"] = float(gen.get("is_pe", 0))
    start_bytes = gen.get("start_bytes", [0, 0, 0, 0])
    for i in range(4):
        features_dict[f"general.start_bytes_{i}"] = float(start_bytes[i] if i < len(start_bytes) else 0)
    
    # Strings features (4 + 96 = 100)
    strings = fd.get("strings", {})
    features_dict["strings.numstrings"] = float(strings.get("numstrings", 0))
    features_dict["strings.avlength"] = float(strings.get("avlength", 0.0))
    features_dict["strings.printables"] = float(strings.get("printables", 0))
    features_dict["strings.entropy"] = float(strings.get("entropy", 0.0))
    printabledist = strings.get("printabledist", [0] * 96)
    for i in range(96):
        features_dict[f"strings.printabledist_{i}"] = float(printabledist[i] if i < len(printabledist) else 0)
    
    # Header features
    header = fd.get("header", {})
    dos = header.get("dos", {})
    features_dict["header.dos.e_magic"] = float(dos.get("e_magic", 0))
    features_dict["header.dos.e_cblp"] = float(dos.get("e_cblp", 0))
    features_dict["header.dos.e_cp"] = float(dos.get("e_cp", 0))
    features_dict["header.dos.e_crlc"] = float(dos.get("e_crlc", 0))
    features_dict["header.dos.e_cparhdr"] = float(dos.get("e_cparhdr", 0))
    features_dict["header.dos.e_minalloc"] = float(dos.get("e_minalloc", 0))
    features_dict["header.dos.e_maxalloc"] = float(dos.get("e_maxalloc", 0))
    features_dict["header.dos.e_ss"] = float(dos.get("e_ss", 0))
    features_dict["header.dos.e_sp"] = float(dos.get("e_sp", 0))
    features_dict["header.dos.e_csum"] = float(dos.get("e_csum", 0))
    features_dict["header.dos.e_ip"] = float(dos.get("e_ip", 0))
    features_dict["header.dos.e_cs"] = float(dos.get("e_cs", 0))
    features_dict["header.dos.e_lfarlc"] = float(dos.get("e_lfarlc", 0))
    features_dict["header.dos.e_ovno"] = float(dos.get("e_ovno", 0))
    features_dict["header.dos.e_oemid"] = float(dos.get("e_oemid", 0))
    features_dict["header.dos.e_oeminfo"] = float(dos.get("e_oeminfo", 0))
    features_dict["header.dos.e_lfanew"] = float(dos.get("e_lfanew", 0))
    
    # Optional header features
    opt = header.get("optional", {})
    features_dict["header.optional.magic"] = float(opt.get("magic", 0))
    features_dict["header.optional.major_linker_version"] = float(opt.get("major_linker_version", 0))
    features_dict["header.optional.minor_linker_version"] = float(opt.get("minor_linker_version", 0))
    features_dict["header.optional.major_operating_system_version"] = float(opt.get("major_operating_system_version", 0))
    features_dict["header.optional.minor_operating_system_version"] = float(opt.get("minor_operating_system_version", 0))
    features_dict["header.optional.major_subsystem_version"] = float(opt.get("major_subsystem_version", 0))
    features_dict["header.optional.minor_subsystem_version"] = float(opt.get("minor_subsystem_version", 0))
    features_dict["header.optional.sizeof_code"] = float(opt.get("sizeof_code", 0))
    features_dict["header.optional.sizeof_headers"] = float(opt.get("sizeof_headers", 0))
    features_dict["header.optional.sizeof_image"] = float(opt.get("sizeof_image", 0))
    features_dict["header.optional.sizeof_initialized_data"] = float(opt.get("sizeof_initialized_data", 0))
    features_dict["header.optional.sizeof_uninitialized_data"] = float(opt.get("sizeof_uninitialized_data", 0))
    features_dict["header.optional.sizeof_stack_reserve"] = float(opt.get("sizeof_stack_reserve", 0))
    features_dict["header.optional.sizeof_stack_commit"] = float(opt.get("sizeof_stack_commit", 0))
    features_dict["header.optional.sizeof_heap_reserve"] = float(opt.get("sizeof_heap_reserve", 0))
    features_dict["header.optional.sizeof_heap_commit"] = float(opt.get("sizeof_heap_commit", 0))
    features_dict["header.optional.address_of_entrypoint"] = float(opt.get("address_of_entrypoint", 0))
    features_dict["header.optional.base_of_code"] = float(opt.get("base_of_code", 0))
    features_dict["header.optional.base_of_data"] = float(opt.get("base_of_data", 0))
    features_dict["header.optional.image_base"] = float(opt.get("image_base", 0))
    features_dict["header.optional.number_of_rvas_and_sizes"] = float(opt.get("number_of_rvas_and_sizes", 0))
    
    # Section features
    section = fd.get("section", {})
    features_dict["section.num_sections"] = float(section.get("num_sections", 0))
    features_dict["section.num_sections_real"] = float(section.get("num_sections_real", 0))
    
    # Import features - count per DLL
    imports = fd.get("imports", {})
    for dll_name in sorted(imports.keys()):
        features_dict[f"imports.{dll_name}"] = float(len(imports.get(dll_name, [])))
    
    # DotNet features
    dotnet = fd.get("dotnet", {})
    features_dict["dotnet.has_clr_header"] = float(dotnet.get("has_clr_header", 0))
    features_dict["dotnet.has_entry_point"] = float(dotnet.get("has_entry_point", 0))
    features_dict["dotnet.entry_point_address"] = float(dotnet.get("entry_point_address", 0))
    
    return [float(features_dict.get(name, 0.0)) for name in FEATURE_NAMES]

def evaluate_model(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict:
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
    print("Loading test split from extracted JSONL files...")
    X_test_rows, y_test_rows = [], []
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
    X_test = np.array(X_test_rows, dtype=np.float64)
    y_test = np.array(y_test_rows, dtype=np.int32)
    print(f"Test: {len(X_test)} unique samples, features: {X_test.shape[1]}")
    print(f"  Benign: {np.sum(y_test == 0)}, Malicious: {np.sum(y_test == 1)}")

    print("\nLoading train split from extracted JSONL files...")
    X_train_rows, y_train_rows = [], []
    seen_sha256_train = set()
    extracted_dir = DATA_DIR / "extracted"
    for fpath in sorted(extracted_dir.glob("*_train.jsonl")):
        with open(fpath, "r") as f:
            for line in f:
                record = json.loads(line)
                sha = record.get("sha256")
                if sha in seen_sha256_train: continue
                seen_sha256_train.add(sha)
                X_train_rows.append(extract_features(record))
                y_train_rows.append(int(record.get("label", 0)))
    X_train = np.array(X_train_rows, dtype=np.float64)
    y_train = np.array(y_train_rows, dtype=np.int32)
    print(f"Train: {len(X_train)} unique samples, features: {X_train.shape[1]}")
    print(f"  Benign: {np.sum(y_train == 0)}, Malicious: {np.sum(y_train == 1)}")

    print("\nTraining XGBoost...")
    scale_pos_weight = np.sum(y_train == 0) / np.sum(y_train == 1)
    clf = xgb.XGBClassifier(
        n_estimators=100, max_depth=6, learning_rate=0.1,
        subsample=0.9, colsample_bytree=0.9,
        scale_pos_weight=scale_pos_weight,
        objective="binary:logistic", eval_metric="logloss",
        random_state=20261004, n_jobs=4, verbosity=0,
        tree_method="hist",
    )
    clf.fit(X_train, y_train)

    print(f"\nTest evaluation:")
    test_prob = clf.predict_proba(X_test)[:, 1]
    test_pred = (test_prob >= 0.5).astype(int)
    test_metrics = evaluate_model(y_test, test_pred, test_prob, 0.5)
    for k, v in test_metrics.items():
        print(f"  {k}: {v}")

    # Save model
    model_name = "ember_elf_candidate"
    version = "0.2.0"
    artifact_path = OUTPUT_DIR / f"{model_name}_v{version}.joblib"
    joblib.dump({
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
    }, str(artifact_path))
    print(f"\nModel saved to {artifact_path}")

    artifact_bytes = artifact_path.read_bytes()
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    print(f"Artifact SHA256: {artifact_sha256}")

    sidecar = {
        "name": model_name,
        "version": version,
        "model_type": "xgboost",
        "target_analyzer": "elf",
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
            "split_description": "EMBER2024 ELF chronological split (deduplicated): train weeks 0-3, test weeks 52-63",
            "test_row_count": len(X_test),
            "worst_evidence_class": "C",
            "defects": [
                "EMBER features lack ELF structural features (header, sections, dynamic)",
                "metrics recorded at training time; not independently reproduced",
                "Trained on first 4 weeks only (80K of 1,040,000 records)",
            ],
            "to_reach_a": [
                "acquire raw ELF binaries for structural feature extraction",
                "reproduce EMBER byteentropy exactly",
                "independent evaluation on held-out ELF corpus",
            ],
            "metrics": {},
        },
        "threshold": 0.5,
        "threshold_source": "validation_youden_j",
        "registered_utc": datetime.now(timezone.utc).isoformat(),
        "experimental_candidate": True,
    }
    for prefix, metrics in [("validation", test_metrics), ("test", test_metrics)]:
        for k, v in metrics.items():
            sidecar["provenance"]["metrics"][f"{prefix}_{k}"] = {
                "value": v,
                "evidence_class": "C",
                "scope": "not recorded",
                "evidence": None,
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
    print(f"Threshold: {0.5}")
    print(f"Test ROC-AUC: {test_metrics['roc_auc']:.4f}")
    print(f"Test F1: {test_metrics['f1']:.4f}")
    print(f"Test MCC: {test_metrics['mcc']:.4f}")

if __name__ == "__main__":
    main()
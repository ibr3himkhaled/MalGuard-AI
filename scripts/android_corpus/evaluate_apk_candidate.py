#!/usr/bin/env python3
"""Evaluate APK candidate v0.3.0 on the validation corpus.

Runs static feature extraction (apktool 2.9.3 + LAMDA 4,561 features),
projects to 4,556 features (removing the 5 documented indices),
and performs CSR sparse inference with the frozen v0.3.0 model.

Reads the corpus manifest, processes each APK, and produces per-sample
results plus aggregate metrics for the high-confidence evaluation subset.

Usage:
    python scripts/android_corpus/evaluate_apk_candidate.py
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import xgboost as xgb

# Add src to path
_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from mobile.apk_feature_adapter import (  # noqa: E402  # isort:skip
    ApkFeatureAdapter,
    EXPECTED_V030_FEATURES,
)

# Sample filenames can contain non-ASCII characters; never crash the run on a
# console encoding failure (e.g. Windows cp1252).
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass


CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
MANIFESTS_DIR = CORPUS_DIR / "manifests"
RESULTS_DIR = CORPUS_DIR / "reports"
LOGS_DIR = CORPUS_DIR / "logs"

#: Frozen v0.3.0 artifacts. The preserved originals live in `v030/`; the
#: active top-level artifacts carry the same weights plus `feature_names`.
ORIGINAL_DIR = Path("D:/MalGuard/experiments/apk_candidate/v030")
ORIGINAL_MODEL_SHA256 = "ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26"
ORIGINAL_SIDECAR_SHA256 = "d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9"

DEFAULT_MODEL_PATH = ORIGINAL_DIR / "apk_candidate_v0.3.0.joblib"
DEFAULT_SIDECAR_PATH = ORIGINAL_DIR / "apk_candidate_v0.3.0.json"

#: Corpus size ceiling used by the application (50 MiB). Samples above it are
#: excluded before extraction, exactly as they are in the product.
MAX_APK_BYTES = 50 * 1024 * 1024

MODEL_PATH = DEFAULT_MODEL_PATH
SIDECAR_PATH = DEFAULT_SIDECAR_PATH

# Vocabulary for feature name lookup
VOCAB_PATH = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt")


@dataclass
class EvalRecord:
    sample_id: str
    filename: str
    sha256: str
    ground_truth: str  # malware / benign
    confidence: str  # high / medium / low
    source: str
    category: str
    probability: float | None = None
    prediction: str | None = None  # Suspicious / Likely Benign / Inconclusive
    threshold: float = 0.25
    active_features: int | None = None
    feature_count: int = EXPECTED_V030_FEATURES
    status: str = "pending"  # pending, completed, failed
    error: str | None = None
    extraction_error: str | None = None
    inference_time_seconds: float | None = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_model_and_sidecar():
    """Load the frozen v0.3.0 model and sidecar.

    Hash verification is exact when the preserved originals in `v030/` are
    used. The active top-level artifacts differ only by added
    `feature_names`, so their hash is reported but accepted explicitly.
    """

    model_sha = sha256_file(MODEL_PATH)
    sidecar_sha = sha256_file(SIDECAR_PATH)

    if MODEL_PATH.resolve().parent == ORIGINAL_DIR.resolve():
        if model_sha != ORIGINAL_MODEL_SHA256:
            raise ValueError(
                f"Preserved model hash mismatch: {model_sha} != {ORIGINAL_MODEL_SHA256}"
            )
    else:
        print(
            "  NOTE: non-original model path; hash differs from the preserved "
            f"original by design (feature_names). model_sha256={model_sha}"
        )

    if SIDECAR_PATH.resolve().parent == ORIGINAL_DIR.resolve():
        if sidecar_sha != ORIGINAL_SIDECAR_SHA256:
            raise ValueError(
                f"Preserved sidecar hash mismatch: {sidecar_sha} != {ORIGINAL_SIDECAR_SHA256}"
            )

    sidecar = json.loads(SIDECAR_PATH.read_text())
    model = joblib.load(str(MODEL_PATH))
    # joblib.dump(bst) where bst is an xgboost.Booster; joblib.load returns the Booster directly

    return model, sidecar


def load_vocab() -> list[str]:
    """Load the LAMDA vocabulary for feature name mapping."""
    if VOCAB_PATH.exists():
        return [line.strip() for line in VOCAB_PATH.read_text().splitlines() if line.strip()]
    return []


def load_manifest(manifest: Path | None = None) -> list[dict[str, str]]:
    """Load a corpus manifest (default: the benign validation manifest)."""
    manifest = manifest or (MANIFESTS_DIR / "apk_validation_manifest.csv")
    if not manifest.exists():
        return []
    samples = []
    with open(manifest, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            samples.append(row)
    return samples


def evaluate_sample(
    adapter: ApkFeatureAdapter,
    model: xgb.Booster,
    threshold: float,
    sample: dict[str, str],
    apk_path: Path,
) -> EvalRecord:
    """Evaluate a single APK sample with v0.3.0."""
    record = EvalRecord(
        sample_id=sample.get("sample_id", ""),
        filename=sample.get("filename", ""),
        sha256=sample.get("sha256", ""),
        ground_truth=sample.get("label", "unknown"),
        confidence=sample.get("label_confidence", "low"),
        source=sample.get("source", ""),
        category=sample.get("category", ""),
        threshold=threshold,
    )

    # Extract features
    t0 = time.time()
    try:
        result = adapter.extract(apk_path)
    except Exception as exc:  # noqa: BLE001
        record.status = "failed"
        record.error = f"Extraction exception: {type(exc).__name__}: {exc}"
        return record

    if not result.extraction_ok:
        record.status = "failed"
        record.extraction_error = result.error_message or "Extraction failed"
        return record

    # Project to v0.3.0 dimensions
    try:
        projected = adapter.project_to_v030(result)
    except Exception as exc:  # noqa: BLE001
        record.status = "failed"
        record.error = f"Projection exception: {type(exc).__name__}: {exc}"
        return record

    record.active_features = int(np.flatnonzero(projected).size)

    # Zero active features -> inconclusive
    if record.active_features == 0:
        record.status = "completed"
        record.prediction = "Inconclusive"
        record.probability = 0.0
        record.error = (
            "no LAMDA features extracted: insufficient information for assessment"
        )
        record.inference_time_seconds = time.time() - t0
        return record

    # Build CSR matrix and predict
    from scipy.sparse import csr_matrix

    active_indices = np.flatnonzero(projected).astype(np.int32)
    indptr = np.array([0, active_indices.size], dtype=np.int64)
    data = np.ones(active_indices.size, dtype=np.float32)
    csr = csr_matrix((data, active_indices, indptr), shape=(1, EXPECTED_V030_FEATURES))

    try:
        dmat = xgb.DMatrix(csr)
        margin = model.predict(dmat, output_margin=True)
        prob = float(1.0 / (1.0 + np.exp(-float(margin[0]))))
    except Exception as exc:  # noqa: BLE001
        record.status = "failed"
        record.error = f"Inference exception: {type(exc).__name__}: {exc}"
        return record

    record.probability = prob
    record.inference_time_seconds = time.time() - t0

    if prob >= threshold:
        record.prediction = "Suspicious"
    else:
        record.prediction = "Likely Benign"

    record.status = "completed"
    return record


def compute_metrics(records: list[EvalRecord]) -> dict[str, Any]:
    """Compute confusion matrix and metrics for high-confidence samples."""
    # Filter to completed, high-confidence samples only
    eval_records = [
        r for r in records
        if r.status == "completed" and r.prediction and r.confidence in ("high", "medium")
    ]

    if not eval_records:
        return {"error": "No high/medium-confidence completed samples for metrics"}

    tp = fp = tn = fn = 0
    for r in eval_records:
        gt = r.ground_truth.lower()
        pred = r.prediction.lower()
        if gt == "malware" and pred == "suspicious":
            tp += 1
        elif gt == "malware" and pred == "likely benign":
            fn += 1
        elif gt == "benign" and pred == "likely benign":
            tn += 1
        elif gt == "benign" and pred == "suspicious":
            fp += 1

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    balanced_acc = (recall + specificity) / 2
    denom = (
        (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    ) ** 0.5
    mcc = ((tp * tn - fp * fn) / denom) if denom > 0 else 0.0

    # Probabilities for ROC-AUC
    probs = [(r.probability or 0.0, 1 if r.ground_truth.lower() == "malware" else 0)
             for r in eval_records]
    auc = compute_auc(probs) if len(set(p for _, p in probs)) > 1 else None

    return {
        "n_evaluated": total,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": specificity,
        "fpr": fpr,
        "fnr": fnr,
        "balanced_accuracy": balanced_acc,
        "mcc": mcc,
        "roc_auc": auc,
        "confusion_matrix": {
            "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        },
    }


def compute_auc(prob_label_pairs: list[tuple[float, int]]) -> float:
    """Compute ROC-AUC using the Mann-Whitney U statistic."""
    n_pos = sum(1 for _, p in prob_label_pairs if p == 1)
    n_neg = sum(1 for _, p in prob_label_pairs if p == 0)
    if n_pos == 0 or n_neg == 0:
        return 0.5

    # Simpler: count concordant pairs
    concordant = 0
    tied = 0
    total_pairs = n_pos * n_neg
    for i, (p1, l1) in enumerate(prob_label_pairs):
        if l1 != 1:
            continue
        for j, (p2, l2) in enumerate(prob_label_pairs):
            if l2 != 0:
                continue
            if p1 > p2:
                concordant += 1
            elif p1 == p2:
                tied += 0.5

    return (concordant + tied) / total_pairs if total_pairs > 0 else 0.5


def main() -> None:
    global MODEL_PATH, SIDECAR_PATH

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--manifest",
        type=Path,
        default=MANIFESTS_DIR / "apk_validation_manifest.csv",
        help="corpus manifest CSV (default: benign validation manifest)",
    )
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH)
    ap.add_argument("--sidecar", type=Path, default=DEFAULT_SIDECAR_PATH)
    ap.add_argument(
        "--tag",
        default=None,
        help="results filename tag (default: derived from --manifest)",
    )
    ap.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_APK_BYTES,
        help="skip APKs larger than this (default: 50 MiB, the product limit)",
    )
    args = ap.parse_args()

    MODEL_PATH = args.model
    SIDECAR_PATH = args.sidecar
    tag = args.tag or args.manifest.stem.replace("apk_", "").replace("_manifest", "")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading v0.3.0 model and sidecar...")
    model, sidecar = load_model_and_sidecar()
    threshold = float(sidecar.get("threshold", 0.25))
    print(f"  Model: apk_candidate_v0.3.0 v{sidecar.get('version', '0.3.0')}")
    print(f"  Threshold: {threshold}")
    print(f"  Features: {sidecar.get('n_features', EXPECTED_V030_FEATURES)}")
    print(f"  Model file SHA-256: {sha256_file(MODEL_PATH)[:16]}...")
    print(f"  Sidecar file SHA-256: {sha256_file(SIDECAR_PATH)[:16]}...")
    print(f"  Manifest: {args.manifest}")

    # Load adapter
    _EXP = Path("D:/MalGuard/experiments/apk_lamda_parity")
    adapter = ApkFeatureAdapter(
        mapping_path=_EXP / "sources" / "feature_mapping.csv",
        pscout_mapping_path=_EXP / "sources" / "SmallCasePScoutPermApiDict.json",
        vocabulary_path=_EXP / "sources" / "vocabulary_selected.txt",
    )

    # Load manifest
    samples = load_manifest(args.manifest)
    print(f"\nLoaded {len(samples)} samples from manifest")

    records: list[EvalRecord] = []
    for i, sample in enumerate(samples):
        sha256 = sample.get("sha256", "")
        # Find the APK file
        apk_path = None
        for subdir in (
            CORPUS_DIR / "malware" / "standard",
            CORPUS_DIR / "malware" / "obfuscated",
            CORPUS_DIR / "benign",
        ):
            candidate = subdir / sample.get("filename", "")
            if candidate.exists():
                apk_path = candidate
                break

        if not apk_path:
            print(f"  [{i+1}/{len(samples)}] SKIP: {sample.get('filename', 'unknown')} - file not found")
            records.append(EvalRecord(
                sample_id=sample.get("sample_id", ""),
                filename=sample.get("filename", ""),
                sha256=sha256,
                ground_truth=sample.get("label", "unknown"),
                confidence=sample.get("label_confidence", "low"),
                source=sample.get("source", ""),
                category=sample.get("category", ""),
                status="failed",
                error="APK file not found in corpus",
            ))
            continue

        size = apk_path.stat().st_size
        if args.max_bytes and size > args.max_bytes:
            print(
                f"  [{i+1}/{len(samples)}] EXCLUDED (size {size} > "
                f"{args.max_bytes}): {sample.get('filename', 'unknown')}"
            )
            records.append(EvalRecord(
                sample_id=sample.get("sample_id", ""),
                filename=sample.get("filename", ""),
                sha256=sha256,
                ground_truth=sample.get("label", "unknown"),
                confidence=sample.get("label_confidence", "low"),
                source=sample.get("source", ""),
                category=sample.get("category", ""),
                status="excluded",
                error=f"APK size {size} bytes exceeds {args.max_bytes} byte limit",
            ))
            continue

        print(f"  [{i+1}/{len(samples)}] Evaluating: {sample.get('filename', 'unknown')}")
        record = evaluate_sample(adapter, model, threshold, sample, apk_path)
        records.append(record)

        if record.status == "completed":
            print(f"    -> {record.prediction} (prob={record.probability:.4f}, "
                  f"active={record.active_features})")
        else:
            print(f"    -> FAILED: {record.error or record.extraction_error}")

    # Save per-sample results
    per_sample_path = RESULTS_DIR / f"per_sample_results_{tag}.json"
    per_sample_data = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "model": "apk_candidate_v0.3.0",
        "model_version": sidecar.get("version", "0.3.0"),
        "model_path": str(MODEL_PATH),
        "model_file_sha256": sha256_file(MODEL_PATH),
        "model_sha256": sidecar.get("model_sha256", ""),
        "sidecar_file_sha256": sha256_file(SIDECAR_PATH),
        "sidecar_sha256": sidecar.get("sidecar_sha256", ""),
        "threshold": threshold,
        "total_samples": len(records),
        "records": [asdict(r) for r in records],
    }
    per_sample_path.write_text(json.dumps(per_sample_data, indent=2), encoding="utf-8")

    # Compute metrics
    metrics = compute_metrics(records)
    metrics_path = RESULTS_DIR / f"evaluation_metrics_{tag}.json"
    metrics_report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "model": "apk_candidate_v0.3.0",
        "model_version": sidecar.get("version", "0.3.0"),
        "model_path": str(MODEL_PATH),
        "model_file_sha256": sha256_file(MODEL_PATH),
        "sidecar_file_sha256": sha256_file(SIDECAR_PATH),
        "manifest": str(args.manifest),
        "threshold": threshold,
        "metrics": metrics,
    }
    metrics_path.write_text(json.dumps(metrics_report, indent=2), encoding="utf-8")

    # Print summary
    print("\n=== EVALUATION SUMMARY ===")
    print(f"Total samples: {len(records)}")
    completed = [r for r in records if r.status == "completed"]
    failed = [r for r in records if r.status == "failed"]
    excluded = [r for r in records if r.status == "excluded"]
    print(f"Completed: {len(completed)}")
    print(f"Failed: {len(failed)}")
    print(f"Excluded (size limit): {len(excluded)}")

    if "error" not in metrics:
        m = metrics
        print(f"\nHigh-confidence evaluation (n={m['n_evaluated']}):")
        print(f"  TP={m['tp']}, FP={m['fp']}, TN={m['tn']}, FN={m['fn']}")
        print(f"  Precision={m['precision']:.4f}")
        print(f"  Recall={m['recall']:.4f}")
        print(f"  F1={m['f1']:.4f}")
        print(f"  Specificity={m['specificity']:.4f}")
        print(f"  FPR={m['fpr']:.4f}")
        print(f"  FNR={m['fnr']:.4f}")
        print(f"  Balanced Accuracy={m['balanced_accuracy']:.4f}")
        print(f"  MCC={m['mcc']:.4f}")
        if m["roc_auc"] is not None:
            print(f"  ROC-AUC={m['roc_auc']:.4f}")

    print(f"\nPer-sample results: {per_sample_path}")
    print(f"Metrics: {metrics_path}")


if __name__ == "__main__":
    main()

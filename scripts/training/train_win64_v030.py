"""Train ``win64_candidate v0.3.0`` on official EMBER2024 Win64 features.

Scope and safety rules enforced by this script:

* Only EMBER2024 ``Win64`` rows are read.  Rows whose ``file_type`` is anything
  else abort the run rather than being silently mixed in.
* Labels, week identifiers and SHA-256 values come from the corpus; nothing is
  synthesised.  Duplicate rows are removed by SHA-256 before allocation.
* The split is chronological by ``week_id``: train 0-43, validation 44-51,
  official test 52-63.  The test partition is touched once, after the decision
  threshold has been fixed on validation.
* The candidate is written to ``experiments/`` only, with
  ``is_active: false`` and ``experimental_candidate: true``.

The corpus (tens of GB) is external.  Its identity is recorded as SHA-256
digests of the zip archive and each test JSONL file.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import sys
import time
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from malguard.ml.ember_pe_features import (  # noqa: E402
    EMBER_PE_FEATURE_NAMES,
    raw_record_to_vector,
)
from malguard.ml.ember_pe_model import EmberPEModel  # noqa: E402
from malguard.ml.ember_pe_schema import (  # noqa: E402
    EMBER_PE_SCHEMA_ID,
    EMBER_PE_SCHEMA_VERSION,
)
from malguard.ml.schema import feature_schema_id  # noqa: E402

#: Registry-style digest of the ordered feature-name list (order-insensitive).
FEATURE_NAMES_ID = feature_schema_id(list(EMBER_PE_FEATURE_NAMES))

DATA_DIR = Path(r"D:\MalGuard-ResearchData\EMBER2024\Win64")
TRAIN_ZIP = DATA_DIR / "Win64_train.zip"
OUT_DIR = ROOT / "experiments"
WORK_DIR = OUT_DIR / "win64_v030"

TRAIN_WEEKS = range(0, 44)
VAL_WEEKS = range(44, 52)
TEST_WEEKS = range(52, 64)

SEED = 20261031
MODEL_NAME = "win64_candidate"
MODEL_VERSION = "0.3.0"


def log(message: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)


def sha256_file(path: Path, chunk: int = 8 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def iter_train_records():
    with zipfile.ZipFile(TRAIN_ZIP) as archive:
        for member in sorted(archive.namelist()):
            with archive.open(member) as handle:
                for line in handle:
                    yield json.loads(line)


def iter_test_records():
    for path in sorted(DATA_DIR.glob("*_test.jsonl")):
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                yield json.loads(line)


def dataset_identity() -> dict:
    cached = WORK_DIR / "dataset_identity.json"
    if cached.exists():
        return json.loads(cached.read_text(encoding="utf-8"))
    log("hashing corpus files (one-time)")
    test_files = []
    for path in sorted(DATA_DIR.glob("*_test.jsonl")):
        test_files.append(
            {
                "name": path.name,
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    identity = {
        "name": "EMBER2024 Win64",
        "source": "https://huggingface.co/datasets/joyce8/EMBER2024",
        "train_archive": {
            "name": TRAIN_ZIP.name,
            "bytes": TRAIN_ZIP.stat().st_size,
            "sha256": sha256_file(TRAIN_ZIP),
            "members": len(zipfile.ZipFile(TRAIN_ZIP).namelist()),
        },
        "test_files": test_files,
    }
    payload = json.dumps(
        {
            "train": [
                identity["train_archive"]["name"],
                identity["train_archive"]["sha256"],
            ],
            "test": [[entry["name"], entry["sha256"]] for entry in test_files],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    identity["digest"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    identity["digest_kind"] = "sha256 over sorted [name, sha256] corpus files"
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(identity, indent=2), encoding="utf-8")
    return identity


def count_unique_train() -> dict[int, int]:
    """First pass: count unique SHA-256 rows per week with global dedup.

    Returns only the unique counts per week. The raw SHA sets are released
    before returning to minimise peak memory before the dense matrix allocation.
    """
    per_week: dict[int, set[str]] = defaultdict(set)
    rows = 0
    for record in iter_train_records():
        if record.get("file_type") != "Win64":
            raise SystemExit(
                f"non-Win64 row encountered: {record.get('file_type')!r}"
            )
        week = int(record["week_id"])
        per_week[week].add(str(record["sha256"]))
        rows += 1
        if rows % 200_000 == 0:
            log(f"count pass: {rows:,} rows")
    seen: set[str] = set()
    unique_per_week: dict[int, int] = {}
    for week in sorted(per_week):
        fresh = per_week[week] - seen
        unique_per_week[week] = len(fresh)
        seen.update(fresh)
        # Release the per-week SHA set immediately after computing its unique count.
        per_week[week].clear()
    # The defaultdict now holds only empty sets; drop the whole thing.
    per_week.clear()
    del per_week, seen
    gc.collect()
    log(
        "count pass complete: "
        + ", ".join(f"w{week}={unique_per_week[week]}" for week in sorted(unique_per_week))
    )
    return unique_per_week


def build_train_matrices(
    unique_per_week: dict[int, int],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, set[str]]:
    train_rows = sum(unique_per_week[week] for week in TRAIN_WEEKS)
    val_rows = sum(unique_per_week[week] for week in VAL_WEEKS)
    dim = len(EMBER_PE_FEATURE_NAMES)
    log(f"allocating train={train_rows:,} x {dim} and val={val_rows:,} x {dim}")
    X_train = np.empty((train_rows, dim), dtype=np.float32)
    y_train = np.empty(train_rows, dtype=np.int8)
    X_val = np.empty((val_rows, dim), dtype=np.float32)
    y_val = np.empty(val_rows, dtype=np.int8)

    used: set[str] = set()
    train_index = 0
    val_index = 0
    rows = 0
    started = time.time()
    for record in iter_train_records():
        rows += 1
        sha = str(record["sha256"])
        if sha in used:
            continue
        used.add(sha)
        week = int(record["week_id"])
        vector = raw_record_to_vector(record)
        label = int(record["label"])
        if week in TRAIN_WEEKS:
            X_train[train_index] = vector
            y_train[train_index] = label
            train_index += 1
        elif week in VAL_WEEKS:
            X_val[val_index] = vector
            y_val[val_index] = label
            val_index += 1
        if rows % 100_000 == 0:
            elapsed = time.time() - started
            log(
                f"extract pass: {rows:,} rows, train={train_index:,}, "
                f"val={val_index:,}, {rows/elapsed:,.0f} rows/s"
            )

    if train_index != train_rows or val_index != val_rows:
        raise SystemExit(
            f"row allocation mismatch: train {train_index}/{train_rows}, "
            f"val {val_index}/{val_rows}"
        )
    log(
        f"matrices built in {time.time()-started:,.0f}s "
        f"({int(y_train.sum()):,} malicious train, {int(y_val.sum()):,} malicious val)"
    )
    return X_train, y_train, X_val, y_val, used


def build_test_matrix(train_shas: set[str]) -> tuple[np.ndarray, np.ndarray, dict]:
    """Build the frozen test matrix once, excluding any train SHA overlap."""
    test_shas: dict[str, None] = {}
    rows = 0
    for record in iter_test_records():
        if record.get("file_type") != "Win64":
            raise SystemExit(
                f"non-Win64 test row encountered: {record.get('file_type')!r}"
            )
        test_shas[str(record["sha256"])] = None
        rows += 1
    overlap = len(set(test_shas) & train_shas)
    log(
        f"test pass: {rows:,} rows, {len(test_shas):,} unique, "
        f"{overlap:,} overlap with train"
    )

    dim = len(EMBER_PE_FEATURE_NAMES)
    X_test = np.empty((len(test_shas), dim), dtype=np.float32)
    y_test = np.empty(len(test_shas), dtype=np.int8)
    seen: set[str] = set()
    index = 0
    for record in iter_test_records():
        sha = str(record["sha256"])
        if sha in seen or sha in train_shas:
            continue
        seen.add(sha)
        X_test[index] = raw_record_to_vector(record)
        y_test[index] = int(record["label"])
        index += 1
        if index % 50_000 == 0:
            log(f"test extraction: {index:,} rows")
    if index != len(test_shas) - overlap:
        raise SystemExit(
            f"test allocation mismatch: wrote {index}, expected "
            f"{len(test_shas) - overlap}"
        )
    stats = {
        "rows": rows,
        "unique": len(test_shas),
        "excluded_train_overlap": overlap,
        "evaluated": index,
        "malicious": int(y_test.sum()),
        "benign": int(index - y_test.sum()),
    }
    log(f"test matrix ready: {stats}")
    return X_test, y_test, stats


def binary_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = np.asarray(y_true).astype(np.int8)
    p = np.asarray(scores, dtype=np.float64)
    pred = (p >= threshold).astype(np.int8)
    tp = int(np.sum((pred == 1) & (y == 1)))
    fp = int(np.sum((pred == 1) & (y == 0)))
    tn = int(np.sum((pred == 0) & (y == 0)))
    fn = int(np.sum((pred == 0) & (y == 1)))
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision and recall
        else None
    )
    fpr = fp / (fp + tn) if (fp + tn) else None
    fnr = fn / (fn + tp) if (fn + tp) else None
    denominator = math.sqrt(
        (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    )
    mcc = (tp * tn - fp * fn) / denominator if denominator else 0.0
    return {
        "roc_auc": float(roc_auc_score(y, p)),
        "average_precision": float(average_precision_score(y, p)),
        "mcc": float(mcc),
        "f1": f1,
        "precision": precision,
        "recall": recall,
        "accuracy": (tp + tn) / len(y),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def select_threshold(y_true: np.ndarray, scores: np.ndarray) -> tuple[float, float]:
    best_threshold = 0.5
    best_mcc = -2.0
    for threshold in np.linspace(0.0, 1.0, 1001):
        mcc = binary_metrics(y_true, scores, float(threshold))["mcc"]
        if mcc > best_mcc + 1e-12:
            best_mcc = mcc
            best_threshold = float(threshold)
    return best_threshold, best_mcc


def build_dmatrices(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    *,
    max_bin: int = 64,
):
    """Quantise the dense matrices once, then release the caller's arrays.

    ``QuantileDMatrix`` copies the data it needs.  Building it here and returning
    only the matrices lets :func:`main` drop the ~5 GB dense arrays *before*
    boosting starts, instead of holding both copies through training.
    """
    import xgboost as xgb

    log("building QuantileDMatrix for train/validation")
    dtrain = xgb.QuantileDMatrix(X_train, label=y_train, max_bin=max_bin, nthread=-1)
    dval = xgb.QuantileDMatrix(
        X_val, label=y_val, ref=dtrain, max_bin=max_bin, nthread=-1
    )
    return dtrain, dval


def train_booster(dtrain, dval, *, rounds: int, early_stop: int):
    import xgboost as xgb

    params = {
        "objective": "binary:logistic",
        "eval_metric": ["auc", "logloss"],
        "tree_method": "hist",
        "max_bin": 64,
        "max_depth": 8,
        "eta": 0.08,
        "subsample": 0.8,
        "colsample_bytree": 0.5,
        "min_child_weight": 2,
        "lambda": 1.0,
        "seed": SEED,
        "nthread": -1,
    }
    log(f"boosting up to {rounds} rounds (early stop {early_stop})")
    booster = xgb.train(
        params,
        dtrain,
        num_boost_round=rounds,
        evals=[(dtrain, "train"), (dval, "validation")],
        early_stopping_rounds=early_stop,
        verbose_eval=25,
    )
    return booster


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=600)
    parser.add_argument("--early-stop", type=int, default=40)
    parser.add_argument("--skip-test", action="store_true")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    identity = dataset_identity()
    log(f"corpus digest {identity['digest']}")

    unique_per_week = count_unique_train()
    missing = [week for week in range(0, 52) if week not in unique_per_week]
    if missing:
        raise SystemExit(f"train corpus is missing weeks: {missing}")

    X_train, y_train, X_val, y_val, train_shas = build_train_matrices(unique_per_week)

    # Capture values needed for the split manifest before releasing arrays.
    rows_train = int(len(y_train))
    rows_val = int(len(y_val))
    train_malicious = int(y_train.sum())
    train_benign = rows_train - train_malicious
    val_malicious = int(y_val.sum())
    val_benign = rows_val - val_malicious

    # Free the count-pass structures; only SHA decisions are needed later.
    del unique_per_week
    gc.collect()

    dtrain, dval = build_dmatrices(X_train, y_train, X_val, y_val)
    # The dense arrays are no longer needed: QuantileDMatrix owns its copy.
    # But we need y_val for validation metrics, so keep it.
    del X_train, y_train, X_val
    gc.collect()

    booster = train_booster(dtrain, dval, rounds=args.rounds, early_stop=args.early_stop)
    best_iteration = int(getattr(booster, "best_iteration", args.rounds - 1))
    # xgboost keeps every tree it built. Score -- and later serve -- only the
    # trees up to the early-stopping best round, so the published metrics and the
    # artifact describe the same model.
    iteration_range = (0, best_iteration + 1)
    log(f"best iteration {best_iteration} (scoring trees {iteration_range})")

    val_scores = np.asarray(
        booster.predict(dval, iteration_range=iteration_range), dtype=np.float64
    )
    threshold, val_mcc = select_threshold(y_val, val_scores)
    val_metrics = binary_metrics(y_val, val_scores, threshold)
    log(
        f"validation: threshold={threshold:.4f} mcc={val_mcc:.6f} "
        f"auc={val_metrics['roc_auc']:.6f}"
    )

    test_metrics = None
    test_stats = None
    test_scores = None
    if not args.skip_test:
        del dval
        gc.collect()
        X_test, y_test, test_stats = build_test_matrix(train_shas)
        import xgboost as xgb

        dtest = xgb.DMatrix(X_test, nthread=-1)
        del X_test
        gc.collect()
        test_scores = np.asarray(
            booster.predict(dtest, iteration_range=iteration_range),
            dtype=np.float64,
        )
        test_metrics = binary_metrics(y_test, test_scores, threshold)
        log(
            f"test: mcc={test_metrics['mcc']:.6f} auc={test_metrics['roc_auc']:.6f} "
            f"fnr={test_metrics['false_negative_rate']:.6f} "
            f"fpr={test_metrics['false_positive_rate']:.6f}"
        )

    model = EmberPEModel(
        booster,
        EMBER_PE_FEATURE_NAMES,
        threshold=threshold,
        best_iteration=best_iteration,
    )

    import joblib

    artifact_path = OUT_DIR / f"{MODEL_NAME}_v{MODEL_VERSION}.joblib"
    if artifact_path.exists():
        raise SystemExit(f"refusing to overwrite existing artifact {artifact_path}")
    joblib.dump(model, str(artifact_path), compress=3)
    artifact_digest = sha256_file(artifact_path)
    log(f"artifact {artifact_path.name} sha256={artifact_digest}")

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    split_manifest = {
        "strategy": "temporal by week_id",
        "weeks_available_train": 52,
        "train_weeks": [min(TRAIN_WEEKS), max(TRAIN_WEEKS)],
        "validation_weeks": [min(VAL_WEEKS), max(VAL_WEEKS)],
        "test_weeks": [min(TEST_WEEKS), max(TEST_WEEKS)],
        "rows_train": rows_train,
        "rows_validation": rows_val,
        "rows_test": int(test_stats["evaluated"]) if test_stats else 0,
        "train_malicious": train_malicious,
        "train_benign": train_benign,
        "validation_malicious": val_malicious,
        "validation_benign": val_benign,
        "test_malicious": int(test_stats["malicious"]) if test_stats else 0,
        "test_benign": int(test_stats["benign"]) if test_stats else 0,
        "deduplicated_by": "sha256",
        "cross_split_overlap": {
            "test__train": int(test_stats["excluded_train_overlap"]) if test_stats else None,
        },
    }
    split_bytes = json.dumps(
        split_manifest, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    split_digest = hashlib.sha256(split_bytes).hexdigest()

    training_record = {
        "model": f"{MODEL_NAME} v{MODEL_VERSION}",
        "created_utc": now,
        "seed": SEED,
        "feature_schema_id": EMBER_PE_SCHEMA_ID,
        "feature_schema_version": EMBER_PE_SCHEMA_VERSION,
        "n_features": len(EMBER_PE_FEATURE_NAMES),
        "dataset_identity": identity,
        "split_manifest": split_manifest,
        "split_manifest_digest": split_digest,
        "booster": {
            "best_iteration": best_iteration,
            "iterations_used": best_iteration + 1,
            "prediction_iteration_range": [0, best_iteration + 1],
            "note": (
                "the saved booster retains every tree xgboost built, but the "
                "model scores with iteration_range (0, best_iteration+1), so "
                "the artifact and these metrics use the same trees"
            ),
            "parameters": {
                "tree_method": "hist",
                "max_bin": 64,
                "max_depth": 8,
                "eta": 0.08,
                "subsample": 0.8,
                "colsample_bytree": 0.5,
                "min_child_weight": 2,
                "lambda": 1.0,
            },
        },
        "threshold": threshold,
        "threshold_source": "validation argmax MCC; chosen once and applied unchanged to test",
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "test_stats": test_stats,
        "artifact_sha256": artifact_digest,
    }
    record_path = WORK_DIR / "training_record.json"
    record_path.write_text(json.dumps(training_record, indent=2), encoding="utf-8")
    record_digest = sha256_file(record_path)

    feature_schema_sha256 = hashlib.sha256(
        "\n".join(EMBER_PE_FEATURE_NAMES).encode("utf-8")
    ).hexdigest()

    def evidence(value, scope):
        return {
            "value": value,
            "evidence_class": "A",
            "scope": scope,
            "evidence": "experiments/win64_v030/training_record.json",
            "note": (
                "recomputed in this repository by scripts/training/train_win64_v030.py "
                "from the frozen EMBER2024 split and the digest-bound artifact; "
                "reproduction needs the external corpus whose digest is recorded"
            ),
        }

    metric_block = {}
    if test_metrics:
        for key in (
            "roc_auc",
            "average_precision",
            "mcc",
            "f1",
            "precision",
            "recall",
            "accuracy",
            "false_positive_rate",
            "false_negative_rate",
        ):
            metric_block[f"test_{key}"] = evidence(
                test_metrics[key],
                "frozen EMBER2024 Win64 test weeks 52-63; threshold fixed on validation",
            )
    for key in (
        "roc_auc",
        "average_precision",
        "mcc",
        "f1",
        "precision",
        "recall",
        "accuracy",
        "false_positive_rate",
        "false_negative_rate",
    ):
        metric_block[f"validation_{key}"] = evidence(
            val_metrics[key],
            "temporal validation weeks 44-51 of the EMBER2024 Win64 train partition",
        )

    sidecar = {
        "name": MODEL_NAME,
        "version": MODEL_VERSION,
        "model_type": "xgboost",
        # A distinct feature-contract label, not "pe": the Win64 artifact is
        # fitted on the 2,568-column EMBER2024 PE v3 vector, while the Win32
        # candidate is fitted on the 373-column MalGuard PE contract. Sharing
        # the label would let the engine bind either model to the wrong schema.
        "target_analyzer": "win64",
        "is_active": False,
        "experimental": True,
        "experimental_candidate": True,
        "created_utc": now,
        "seed": SEED,
        "threshold": threshold,
        "threshold_source": "validation argmax MCC; selected on weeks 44-51 and never re-chosen",
        "feature_names": list(EMBER_PE_FEATURE_NAMES),
        "schema_id": FEATURE_NAMES_ID,
        "contract_schema_id": EMBER_PE_SCHEMA_ID,
        "schema_version": EMBER_PE_SCHEMA_VERSION,
        "n_features": len(EMBER_PE_FEATURE_NAMES),
        "supported_format": "pe",
        "trained_subtypes": ["win64"],
        "supported_pe_subtypes": ["win64"],
        "training_formats": ["pe"],
        "trained_formats": ["pe"],
        "evaluation_formats": ["pe"],
        "evaluation_subtypes": ["win64"],
        "training_datasets": [
            f"EMBER2024 Win64 train weeks {min(TRAIN_WEEKS)}-{max(TRAIN_WEEKS)}"
        ],
        "dataset": identity,
        "split_manifest": split_manifest,
        "metrics": {
            "validation": {k: v for k, v in val_metrics.items() if k != "confusion_matrix"},
            "test": (
                {k: v for k, v in test_metrics.items() if k != "confusion_matrix"}
                if test_metrics
                else None
            ),
            "test_confusion_matrix": (
                test_metrics["confusion_matrix"] if test_metrics else None
            ),
            "scope": (
                "frozen EMBER2024 Win64 test weeks 52-63; threshold selected on "
                "validation weeks 44-51 only and applied unchanged"
            ),
        },
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": (
                "Experimental candidate. Activation requires explicit owner "
                "authorisation after review; this run did not activate it and did "
                "not write to models/."
            ),
        },
        "provenance": {
            "milestone": "M50",
            "artifact_sha256": artifact_digest,
            "artifact_filename": artifact_path.name,
            "training_record_sha256": record_digest,
            "split_manifest_digest": split_digest,
            "dataset_digest": identity["digest"],
            "schema_id": FEATURE_NAMES_ID,
            "contract_schema_id": EMBER_PE_SCHEMA_ID,
            "schema_id_kind": (
                "schema_id is the digest of the ordered feature-name list; "
                "contract_schema_id is the order-sensitive schema contract"
            ),
            "n_features": len(EMBER_PE_FEATURE_NAMES),
            "random_seed": SEED,
            "trained_at": now,
            "split_description": (
                "chronological by week_id: train 0-43, validation 44-51, "
                "official test 52-63; duplicates removed by sha256"
            ),
            "test_row_count": int(test_stats["evaluated"]) if test_stats else 0,
            "trained_subtypes": ["win64"],
            "evaluation_subtypes": ["win64"],
            "training_datasets": [
                f"EMBER2024 Win64 train weeks {min(TRAIN_WEEKS)}-{max(TRAIN_WEEKS)}"
            ],
            "trained_formats": ["pe"],
            "evaluation_formats": ["pe"],
            "evaluation_evidence": "experiments/win64_v030/training_record.json",
            "dataset_manifest_digest": identity["digest"],
            "feature_schema_sha256": feature_schema_sha256,
            "training_config": {
                "script": "scripts/training/train_win64_v030.py",
                "feature_source": "EMBER2024 pre-extracted Win64 JSONL rows",
                "extractor": "thrember.features.PEFeatureExtractor",
                "seed": SEED,
                "booster": training_record["booster"],
            },
            "evaluation_report": {
                "dataset_identity": identity["digest"],
                "path": "experiments/win64_v030/training_record.json",
                "metrics": {
                    "validation": val_metrics,
                    "test": test_metrics,
                },
            },
            "worst_evidence_class": "A",
            "metrics": metric_block,
            "defects": [
                "no independent external holdout was measured for this candidate",
                "the corpus is external by necessity; its digest is recorded in-repo",
                "the candidate is experimental and inactive",
            ],
            "notes": [
                "supported_pe_subtypes is 'win64' so PE routing can "
                "distinguish it from the Win32 and DotNet candidates",
                "provenance.artifact_sha256 binds the sidecar to the exact joblib bytes",
                "no Win32, ELF, APK, PDF or DotNet rows were used",
                "no model in models/ was modified and no activation was performed",
            ],
        },
        "safety": {
            "replaces_existing": False,
            "activation": "not performed by this script",
            "active_model_touched": False,
            "production_dir_written": False,
        },
    }
    sidecar_path = OUT_DIR / f"{MODEL_NAME}_v{MODEL_VERSION}.json"
    if sidecar_path.exists():
        raise SystemExit(f"refusing to overwrite existing sidecar {sidecar_path}")
    sidecar_path.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")
    log(f"sidecar written: {sidecar_path}")
    log(f"training record: {record_path} (sha256={record_digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

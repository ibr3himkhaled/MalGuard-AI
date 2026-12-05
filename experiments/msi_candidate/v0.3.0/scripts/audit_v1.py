"""Audit the frozen v0.2.0 97-feature contract on development data.

Read-only analysis.  The 28-sample frozen test partition is loaded only to be
excluded from every computation; it is never scored, fitted, or used for
selection here.

Outputs:
  experiments/msi_candidate/v0.3.0/audit/v1_feature_audit.json
  experiments/msi_candidate/v0.3.0/audit/v1_source_probe.json
  experiments/msi_candidate/v0.3.0/audit/v1_cv.json
"""

from __future__ import annotations

import json
import math
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import numpy as np  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score,
    confusion_matrix,
    matthews_corrcoef,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold  # noqa: E402
from sklearn.pipeline import Pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

V020 = REPO / "experiments" / "msi_candidate" / "v0.2.0"
OUT = REPO / "experiments" / "msi_candidate" / "v0.3.0" / "audit"
OUT.mkdir(parents=True, exist_ok=True)
SEED = 20261119
N_FOLDS = 5
N_REPEATS = 3


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_json(name: str, payload: Any) -> None:
    (OUT / name).write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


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


def summarize_folds(folds: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ["mcc", "roc_auc", "average_precision", "recall", "false_positive_rate"]
    return {
        "folds": folds,
        "mean": {key: float(np.mean([row[key] for row in folds])) for key in keys},
        "std": {key: float(np.std([row[key] for row in folds])) for key in keys},
    }


def load_primary() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str], dict[str, str]]:
    data = np.load(V020 / "datasets" / "features_primary.npz", allow_pickle=True)
    X = data["X"].astype(np.float64)
    y = data["y"].astype(int)
    groups = data["group"].astype(str)
    sha = data["sha256"].astype(str)
    names = [str(name) for name in data["feature_names"]]
    split = {}
    for line in (V020 / "splits" / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            split[row["sha256"].lower()] = row["split"]
    return X, y, groups, sha, names, split


def load_local_benign(names: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
    inventory = [
        json.loads(line)
        for line in (REPO / "experiments/msi_candidate/v0.3.0/datasets/local_benign_inventory.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    auth = {
        row["sha256"]: row
        for row in [
            json.loads(line)
            for line in (
                REPO / "experiments/msi_candidate/v0.3.0/datasets/local_benign_authenticode.jsonl"
            )
            .read_text(encoding="utf-8-sig")
            .splitlines()
            if line.strip()
        ]
    }
    # One record per SHA-256.  Every accepted local benign record must have a
    # valid Authenticode signature and a structurally confirmed, in-window
    # package; otherwise it is not used in any probe.
    chosen: dict[str, dict[str, Any]] = {}
    for row in inventory:
        if row.get("error") or "structure" not in row:
            continue
        digest = row["sha256"]
        if auth.get(digest, {}).get("status") != "Valid":
            continue
        if not row["structure"].get("confirmed") or row["structure"].get("window_truncated"):
            continue
        if not row["features"].get("finite"):
            continue
        chosen.setdefault(digest, row)
    rows = sorted(chosen.values(), key=lambda item: item["sha256"])
    X = np.asarray([row["features"]["vector"] for row in rows], dtype=np.float64)
    # Group by signer subject where available, otherwise by manufacturer or a
    # stable per-file group so no two copies of the same package can leak.
    groups = []
    for row in rows:
        digest = row["sha256"]
        signer = (auth.get(digest, {}).get("signer_subject") or "").strip()
        manufacturer = (row.get("properties", {}).get("Manufacturer") or "").strip()
        group = signer or manufacturer or f"local:{digest[:16]}"
        groups.append(group)
    y = np.zeros(len(rows), dtype=int)
    return X, y, np.asarray(groups), [row["sha256"] for row in rows]


def feature_stats(X: np.ndarray, y: np.ndarray, names: list[str]) -> dict[str, Any]:
    rows = []
    for index, name in enumerate(names):
        values = X[:, index]
        unique = np.unique(values)
        benign = values[y == 0]
        malicious = values[y == 1]
        if len(unique) == 1:
            auc = 0.5
            direction = "constant"
        else:
            auc = float(roc_auc_score(y, values))
            direction = "higher_malicious" if auc >= 0.5 else "higher_benign"
            auc = max(auc, 1.0 - auc)
        rows.append(
            {
                "feature": name,
                "unique_count": int(len(unique)),
                "variance": float(np.var(values)),
                "min": float(np.min(values)),
                "max": float(np.max(values)),
                "nonzero": int(np.count_nonzero(values)),
                "benign_mean": float(np.mean(benign)) if len(benign) else 0.0,
                "malicious_mean": float(np.mean(malicious)) if len(malicious) else 0.0,
                "benign_nonzero": int(np.count_nonzero(benign)),
                "malicious_nonzero": int(np.count_nonzero(malicious)),
                "auc": auc,
                "direction": direction,
            }
        )
    constant = [row["feature"] for row in rows if row["unique_count"] == 1]
    binary = [row["feature"] for row in rows if row["unique_count"] == 2]
    # Exact duplicate columns.
    signatures: dict[bytes, list[str]] = {}
    for index, name in enumerate(names):
        signatures.setdefault(X[:, index].astype("<f8").tobytes(), []).append(name)
    duplicate_columns = [
        group for group in signatures.values() if len(group) > 1
    ]
    # Highly correlated non-constant pairs.
    correlated = []
    for i in range(len(names)):
        if np.var(X[:, i]) == 0:
            continue
        for j in range(i + 1, len(names)):
            if np.var(X[:, j]) == 0:
                continue
            corr = float(np.corrcoef(X[:, i], X[:, j])[0, 1])
            if math.isfinite(corr) and abs(corr) >= 0.95:
                correlated.append(
                    {
                        "left": names[i],
                        "right": names[j],
                        "correlation": corr,
                    }
                )
    correlated.sort(key=lambda item: -abs(item["correlation"]))
    return {
        "feature_count": len(names),
        "constant_count": len(constant),
        "binary_count": len(binary),
        "constant_features": constant,
        "binary_features": binary,
        "duplicate_columns": sorted(duplicate_columns),
        "highly_correlated_pairs": correlated,
        "features": rows,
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


def cv_model(
    model_factory,
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    repeats: int = N_REPEATS,
) -> dict[str, Any]:
    folds: list[dict[str, Any]] = []
    for repeat in range(repeats):
        splitter = StratifiedGroupKFold(
            n_splits=N_FOLDS, shuffle=True, random_state=SEED + repeat
        )
        for fold_index, (fit_idx, eval_idx) in enumerate(
            splitter.split(X, y, groups)
        ):
            model = model_factory()
            model.fit(X[fit_idx], y[fit_idx])
            probabilities = model.predict_proba(X[eval_idx])[:, 1]
            row = metrics_at(y[eval_idx], probabilities, 0.5)
            row["repeat"] = repeat
            row["fold"] = fold_index
            row["eval_benign"] = int((y[eval_idx] == 0).sum())
            row["eval_malicious"] = int((y[eval_idx] == 1).sum())
            folds.append(row)
    return summarize_folds(folds)


def main() -> int:
    started = now()
    X, y, groups, sha, names, split = load_primary()
    dev_mask = np.asarray([split.get(item) in {"train", "validation"} for item in sha])
    test_mask = np.asarray([split.get(item) == "test" for item in sha])
    X_dev, y_dev, g_dev = X[dev_mask], y[dev_mask], groups[dev_mask]
    X_test = X[test_mask]
    print(
        f"primary={len(y)} development={len(y_dev)} "
        f"(benign={int((y_dev == 0).sum())}, malicious={int((y_dev == 1).sum())}) "
        f"frozen_test={len(X_test)}"
    )

    stats = feature_stats(X_dev, y_dev, names)
    stream_index = names.index("msi_stream_count")
    stream = X_dev[:, stream_index]
    stream_stats = {
        "feature": "msi_stream_count",
        "benign": {
            "min": float(stream[y_dev == 0].min()),
            "max": float(stream[y_dev == 0].max()),
            "mean": float(stream[y_dev == 0].mean()),
            "median": float(np.median(stream[y_dev == 0])),
            "unique": sorted(float(value) for value in np.unique(stream[y_dev == 0])),
        },
        "malicious": {
            "min": float(stream[y_dev == 1].min()),
            "max": float(stream[y_dev == 1].max()),
            "mean": float(stream[y_dev == 1].mean()),
            "median": float(np.median(stream[y_dev == 1])),
            "unique": sorted(float(value) for value in np.unique(stream[y_dev == 1])),
        },
        "auc": float(roc_auc_score(y_dev, stream)),
        "correlation_with_file_size": None,
    }
    file_size = np.asarray(
        [
            json.loads(line)["file_size_bytes"]
            for line in (
                V020 / "datasets" / "dataset_manifest_canonical.jsonl"
            ).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    )
    # The canonical manifest is sorted by SHA-256, matching the npz order.
    canonical = [
        json.loads(line)
        for line in (V020 / "datasets" / "dataset_manifest_canonical.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    size_by_sha = {row["sha256"].lower(): int(row["file_size_bytes"]) for row in canonical}
    sizes_dev = np.asarray([size_by_sha[item] for item in sha[dev_mask]], dtype=float)
    stream_stats["correlation_with_file_size"] = float(
        np.corrcoef(stream, sizes_dev)[0, 1]
    )
    stats["stream_count"] = stream_stats
    write_json("v1_feature_audit.json", {"generated_at": started, **stats})

    # Development-only CV.  The frozen test rows are excluded above.
    cv = {
        "generated_at": started,
        "development_samples": int(len(y_dev)),
        "folds": N_FOLDS,
        "repeats": N_REPEATS,
        "feature_sets": {},
    }
    stream_zero = X_dev.copy()
    stream_zero[:, stream_index] = 0.0
    for feature_name, matrix in (
        ("v1_all", X_dev),
        ("v1_without_stream_count", stream_zero),
    ):
        cv["feature_sets"][feature_name] = {
            "logistic_C1": cv_model(lambda: make_logistic(1.0), matrix, y_dev, g_dev),
            "xgboost_shallow": cv_model(make_xgb, matrix, y_dev, g_dev),
        }
    # Simple baseline: stream count alone, logistic.
    cv["feature_sets"]["stream_count_only"] = {
        "logistic_C1": cv_model(
            lambda: make_logistic(1.0), X_dev[:, [stream_index]], y_dev, g_dev
        )
    }
    write_json("v1_cv.json", cv)

    # Source probe: WinGet benign (development only) vs local Authenticode-valid
    # installed packages.  This is a source classifier, not a malware model.
    X_local, y_local, g_local, sha_local = load_local_benign(names)
    X_winget_benign = X_dev[y_dev == 0]
    g_winget_benign = g_dev[y_dev == 0]
    X_source = np.vstack([X_winget_benign, X_local])
    y_source = np.concatenate(
        [np.zeros(len(X_winget_benign), dtype=int), np.ones(len(X_local), dtype=int)]
    )
    g_source = np.concatenate([g_winget_benign, g_local])
    source_stats = feature_stats(X_source, y_source, names)
    source_cv = {
        "winget_benign": int(len(X_winget_benign)),
        "local_benign": int(len(X_local)),
        "local_unique_sha256": len(set(sha_local)),
        "local_groups": int(len(set(g_local))),
        "logistic_C1": cv_model(lambda: make_logistic(1.0), X_source, y_source, g_source),
        "xgboost_shallow": cv_model(make_xgb, X_source, y_source, g_source),
    }
    write_json(
        "v1_source_probe.json",
        {
            "generated_at": started,
            "probe": "WinGet benign vs local Authenticode-valid installed MSI",
            "note": (
                "A high source-classification AUC means the 97-feature contract "
                "encodes provenance/source structure that is not malware semantics."
            ),
            "cv": source_cv,
            "feature_stats": source_stats,
        },
    )
    print(json.dumps({
        "constant_features": stats["constant_count"],
        "duplicate_columns": len(stats["duplicate_columns"]),
        "highly_correlated_pairs": len(stats["highly_correlated_pairs"]),
        "stream_count_auc": stream_stats["auc"],
        "stream_count_corr_file_size": stream_stats["correlation_with_file_size"],
        "cv": {
            key: {name: value["mean"] for name, value in models.items()}
            for key, models in cv["feature_sets"].items()
        },
        "source_probe": {
            "counts": [source_cv["winget_benign"], source_cv["local_benign"]],
            "logistic_auc": source_cv["logistic_C1"]["mean"]["roc_auc"],
            "xgboost_auc": source_cv["xgboost_shallow"]["mean"]["roc_auc"],
        },
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

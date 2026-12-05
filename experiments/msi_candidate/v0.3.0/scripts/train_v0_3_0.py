"""Reproducible v0.3.0 model comparison on v0.2.0 development data only.

Read-only with respect to the deployed model and the frozen test partition.
The 28-sample frozen v0.2.0 test set is loaded ONLY to confirm membership and
then excluded from every fit, selection, and evaluation step.

Compares:
  * regularized Logistic Regression (C in {0.1, 1.0, 10.0})
  * regularized XGBoost (shallow, L1/L2)
  * simple baseline (stream_count threshold + majority class)

On schema v1 (97) and schema v2 (104, adds 7 derived features), with and
without msi_stream_count (ablation), using StratifiedGroupKFold grouped by
manifest group / family on the development partition only.

Outputs:
  experiments/msi_candidate/v0.3.0/training/v0_3_0_comparison.json
  experiments/msi_candidate/v0.3.0/training/v0_3_0_threshold_selection.json
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
import time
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

from malguard.ml.msi_document_schema import (  # noqa: E402
    DERIVED_FEATURE_NAMES,
    MSI_FEATURE_NAMES_V2,
)

V020 = REPO / "experiments" / "msi_candidate" / "v0.2.0"
OUT = REPO / "experiments" / "msi_candidate" / "v0.3.0" / "training"
OUT.mkdir(parents=True, exist_ok=True)
SEED = 20261119
N_FOLDS = 5
FPR_CAP = 1.0 / 9.0


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_json(name: str, payload: Any) -> None:
    (OUT / name).write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
    """Validation-only threshold selection: max MCC subject to FPR <= 1/9."""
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
        "table": rows,
    }


def load_primary_dev() -> dict[str, Any]:
    """Load primary development rows (train + validation), excluding frozen test."""
    data = np.load(V020 / "datasets" / "features_primary.npz", allow_pickle=True)
    X = data["X"].astype(np.float64)
    y = data["y"].astype(int)
    groups = data["group"].astype(str)
    sha = data["sha256"].astype(str)
    names = [str(n) for n in data["feature_names"]]
    split = {}
    for line in (V020 / "splits" / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            split[row["sha256"].lower()] = row["split"]
    dev_mask = np.asarray([split.get(s) in {"train", "validation"} for s in sha])
    test_mask = np.asarray([split.get(s) == "test" for s in sha])
    return {
        "X": X[dev_mask],
        "y": y[dev_mask],
        "groups": groups[dev_mask],
        "sha": sha[dev_mask],
        "names": names,
        "frozen_test_sha": set(sha[test_mask]),
        "n_dev": int(dev_mask.sum()),
        "n_frozen_test": int(test_mask.sum()),
    }


def load_v2_features(shas: np.ndarray) -> np.ndarray:
    """Extract v2 features for the given primary SHA-256s (bounded inspection)."""
    from malguard.analyzers.msi.package import inspect_msi_file  # noqa: F401
    from malguard.ml.msi_document_features import extract_msi_ml_features_v2  # noqa: E402

    prov = {}
    for p in [
        REPO / "experiments/msi_candidate/real_world_dataset/benign_manifest.jsonl",
        REPO / "experiments/msi_candidate/real_world_dataset/combined_malicious_manifest.jsonl",
    ]:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                prov[row["sha256"].lower()] = row

    rows = []
    for digest in shas:
        path = Path(prov[str(digest)]["local_path"])
        features = extract_msi_ml_features_v2(path)
        rows.append([float(features[name]) for name in MSI_FEATURE_NAMES_V2])
    return np.asarray(rows, dtype=np.float64)


def load_local_benign_v2(names_v1: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """Local Authenticode-valid installed MSI as v2 benign candidates.

    Every record must have Authenticode == Valid, a structurally confirmed
    in-window package, and finite features.  These are candidate labels:
    genuine system installers on the local host, not part of the verified 266.
    """
    from malguard.ml.msi_document_features import extract_msi_ml_features_v2  # noqa: E402

    inventory = [
        json.loads(line)
        for line in (
            REPO / "experiments/msi_candidate/v0.3.0/datasets/local_benign_inventory.jsonl"
        )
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

    X_rows, y_rows, g_rows, sha_rows = [], [], [], []
    for digest in sorted(chosen):
        row = chosen[digest]
        path = Path(row["path"])
        features = extract_msi_ml_features_v2(path)
        X_rows.append([float(features[name]) for name in MSI_FEATURE_NAMES_V2])
        y_rows.append(0)  # benign candidate
        signer = (auth.get(digest, {}).get("signer_subject") or "").strip()
        manufacturer = (row.get("properties", {}).get("Manufacturer") or "").strip()
        g_rows.append(signer or manufacturer or f"local:{digest[:16]}")
        sha_rows.append(digest)

    if not X_rows:
        empty = np.zeros((0, len(MSI_FEATURE_NAMES_V2)), dtype=np.float64)
        return empty, np.asarray([], dtype=int), np.asarray([], dtype=str), []
    return (
        np.asarray(X_rows, dtype=np.float64),
        np.asarray(y_rows, dtype=int),
        np.asarray(g_rows),
        sha_rows,
    )


def cv_model(
    model_factory,
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    n_folds: int = N_FOLDS,
    n_repeats: int = 3,
) -> dict[str, Any]:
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
            row["eval_benign"] = int((y[eval_idx] == 0).sum())
            row["eval_malicious"] = int((y[eval_idx] == 1).sum())
            folds.append(row)
    keys = ["mcc", "roc_auc", "average_precision", "recall", "false_positive_rate"]
    return {
        "folds": folds,
        "mean": {key: float(np.mean([row[key] for row in folds])) for key in keys},
        "std": {key: float(np.std([row[key] for row in folds])) for key in keys},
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


def stream_count_threshold_baseline(stream_values: np.ndarray, y_true: np.ndarray) -> dict[str, Any]:
    """Simple baseline: predict malicious when stream count <= t (benign has more streams)."""
    best = None
    scores = -stream_values  # higher score = more likely malicious
    auc = float(roc_auc_score(y_true, scores)) if len(set(y_true)) > 1 else 0.5
    for t in sorted(set(stream_values.tolist())):
        pred = (stream_values <= t).astype(int)
        m = metrics_at(y_true, pred.astype(float), 0.5)
        m["roc_auc"] = auc
        m["threshold_stream_count"] = float(t)
        if best is None or m["mcc"] > best["mcc"]:
            best = m
    return best or {"mcc": 0.0, "roc_auc": 0.5, "threshold_stream_count": None}


def main() -> int:
    started = now()
    dev = load_primary_dev()
    print(
        f"primary dev={dev['n_dev']} "
        f"(benign={int((dev['y'] == 0).sum())}, malicious={int((dev['y'] == 1).sum())}) "
        f"frozen_test_excluded={dev['n_frozen_test']}"
    )
    print(f"frozen test SHA-256 count (excluded): {len(dev['frozen_test_sha'])}")

    # --- Extract v2 features for primary dev samples (bounded inspection) ---
    X_v2 = load_v2_features(dev["sha"])
    print(f"v2 features extracted: {X_v2.shape}")
    assert np.all(np.isfinite(X_v2)), "v2 features must be finite"

    v1_names = dev["names"]
    n_v1 = len(v1_names)
    X_v1 = X_v2[:, :n_v1]
    stream_idx = v1_names.index("msi_stream_count")

    configs: list[dict[str, Any]] = []

    def add_config(name, X, y, groups, model_factory, feature_set, stream_ablated):
        cv = cv_model(model_factory, X, y, groups)
        entry = {
            "name": name,
            "feature_set": feature_set,
            "stream_count_ablated": stream_ablated,
            "samples": int(len(y)),
            "cv": cv,
        }
        configs.append(entry)
        print(
            f"  {name:<50} feat={feature_set} stream_ablated={stream_ablated} "
            f"n={len(y)} CV ROC-AUC={cv['mean']['roc_auc']:.4f} "
            f"MCC={cv['mean']['mcc']:.4f} "
            f"recall={cv['mean']['recall']:.4f} FPR={cv['mean']['false_positive_rate']:.4f}"
        )

    # --- Baseline: stream count threshold (dev only) ---
    stream_dev = dev["X"][:, stream_idx]
    baseline = stream_count_threshold_baseline(stream_dev, dev["y"])
    print(
        f"BASELINE stream_count_threshold: MCC={baseline['mcc']:.4f} "
        f"ROC-AUC={baseline['roc_auc']:.4f} threshold<={baseline.get('threshold_stream_count')}"
    )

    # --- V1 schema, primary dev only ---
    print("\nSchema v1 (97 features), primary dev only:")
    for C in (0.1, 1.0, 10.0):
        add_config(
            f"logistic_C{C}_v1_primary",
            X_v1,
            dev["y"],
            dev["groups"],
            lambda C=C: make_logistic(C),
            "v1",
            False,
        )
    add_config(
        "xgboost_shallow_v1_primary",
        X_v1,
        dev["y"],
        dev["groups"],
        make_xgb,
        "v1",
        False,
    )
    X_v1_no_stream = X_v1.copy()
    X_v1_no_stream[:, stream_idx] = 0.0
    add_config(
        "xgboost_shallow_v1_primary_no_stream",
        X_v1_no_stream,
        dev["y"],
        dev["groups"],
        make_xgb,
        "v1",
        True,
    )

    # --- V2 schema, primary dev only ---
    print("\nSchema v2 (104 features), primary dev only:")
    for C in (0.1, 1.0, 10.0):
        add_config(
            f"logistic_C{C}_v2_primary",
            X_v2,
            dev["y"],
            dev["groups"],
            lambda C=C: make_logistic(C),
            "v2",
            False,
        )
    add_config(
        "xgboost_shallow_v2_primary",
        X_v2,
        dev["y"],
        dev["groups"],
        make_xgb,
        "v2",
        False,
    )
    X_v2_no_stream = X_v2.copy()
    X_v2_no_stream[:, stream_idx] = 0.0
    add_config(
        "xgboost_shallow_v2_primary_no_stream",
        X_v2_no_stream,
        dev["y"],
        dev["groups"],
        make_xgb,
        "v2",
        True,
    )

    # --- V2 schema, primary dev + local benign ---
    print("\nSchema v2 (104 features), primary dev + local benign:")
    X_local, y_local, g_local, sha_local = load_local_benign_v2(v1_names)
    print(
        f"  local benign candidates: {len(X_local)} "
        f"(unique groups={len(set(g_local))})"
    )
    if len(X_local) > 0:
        X_combined = np.vstack([X_v2, X_local])
        y_combined = np.concatenate([dev["y"], y_local])
        g_combined = np.concatenate([dev["groups"], g_local])
        for C in (0.1, 1.0, 10.0):
            add_config(
                f"logistic_C{C}_v2_primary_plus_local",
                X_combined,
                y_combined,
                g_combined,
                lambda C=C: make_logistic(C),
                "v2+local_benign",
                False,
            )
        add_config(
            "xgboost_shallow_v2_primary_plus_local",
            X_combined,
            y_combined,
            g_combined,
            make_xgb,
            "v2+local_benign",
            False,
        )

    # --- Threshold selection on validation split only (for the best config) ---
    split_map = {}
    for line in (V020 / "splits" / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            split_map[row["sha256"].lower()] = row["split"]
    val_mask = np.asarray([split_map.get(s) == "validation" for s in dev["sha"]])
    train_mask = np.asarray([split_map.get(s) == "train" for s in dev["sha"]])
    print(
        f"\nvalidation split: {int(val_mask.sum())} samples "
        f"(frozen test NOT used for tuning)"
    )

    best = max(configs, key=lambda c: (c["cv"]["mean"]["roc_auc"], c["cv"]["mean"]["mcc"]))
    print(f"\nBest CV config: {best['name']} (ROC-AUC={best['cv']['mean']['roc_auc']:.4f})")

    if "logistic" in best["name"]:
        C = float(best["name"].split("C")[1].split("_")[0])
        best_factory = lambda: make_logistic(C)
    else:
        best_factory = make_xgb

    if best["feature_set"] == "v1":
        X_dev_model = X_v1
    else:
        X_dev_model = X_v2

    if best["stream_count_ablated"]:
        X_dev_model = X_dev_model.copy()
        X_dev_model[:, stream_idx] = 0.0

    model = best_factory()
    model.fit(X_dev_model[train_mask], dev["y"][train_mask])
    val_probabilities = model.predict_proba(X_dev_model[val_mask])[:, 1]
    threshold_result = select_threshold(dev["y"][val_mask], val_probabilities)
    threshold = float(threshold_result["selected"]["threshold"])

    print(
        f"Threshold selected on validation: {threshold:.6f} "
        f"(val MCC={threshold_result['selected']['mcc']:.4f}, "
        f"FPR={threshold_result['selected']['false_positive_rate']:.4f}, "
        f"recall={threshold_result['selected']['recall']:.4f}, "
        f"cap_met={threshold_result['fpr_cap_met']})"
    )

    result = {
        "generated_at": started,
        "schema_v1_feature_count": n_v1,
        "schema_v2_feature_count": len(MSI_FEATURE_NAMES_V2),
        "derived_feature_names": list(DERIVED_FEATURE_NAMES),
        "n_dev": dev["n_dev"],
        "n_dev_benign": int((dev["y"] == 0).sum()),
        "n_dev_malicious": int((dev["y"] == 1).sum()),
        "n_frozen_test_excluded": dev["n_frozen_test"],
        "frozen_test_sha256": sorted(dev["frozen_test_sha"]),
        "baseline_stream_count_threshold": baseline,
        "configs": configs,
        "best_config": best["name"],
        "threshold_selection": {
            "method": threshold_result["method"],
            "fpr_cap": threshold_result["fpr_cap"],
            "fpr_cap_met": threshold_result["fpr_cap_met"],
            "selected": threshold_result["selected"],
            "note": "threshold selected on validation split only; frozen test excluded",
        },
        "selected_threshold": threshold,
        "local_benign_candidates": int(len(X_local)),
    }
    write_json("v0_3_0_comparison.json", result)
    write_json("v0_3_0_threshold_selection.json", threshold_result)

    print(f"\nWrote {OUT / 'v0_3_0_comparison.json'}")
    print(f"Wrote {OUT / 'v0_3_0_threshold_selection.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

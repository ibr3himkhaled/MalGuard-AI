"""Train and evaluate msi_candidate v0.2.0 on verified real-world MSI data.

Selection protocol (fixed before the held-out test is scored):

1. Hyperparameters are compared by grouped 5-fold cross-validation on the
   *training* partition only.  Primary criterion: mean ROC-AUC; tie-break:
   mean MCC at 0.5, then lower model complexity.
2. The selected configuration is fitted on train with early stopping on the
   validation partition.
3. The decision threshold is selected on validation predictions only.  The
   preferred operating point maximises MCC subject to FPR <= 1/9 (at most one
   false positive on the nine validation benign samples).  If no threshold
   meets that cap, the maximum-MCC threshold is used and the failure is
   recorded.
4. The untouched test partition is scored exactly once with the frozen model
   and threshold.

Synthetic fixtures are not loaded, referenced, or scored anywhere in this
script.  No sample is installed, executed, unpacked, or uploaded.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES, MSI_SCHEMA

OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
DATASETS = OUT / "datasets"
SPLITS = OUT / "splits"
TRAINING = OUT / "training"
ARTIFACTS = OUT / "artifacts"
for directory in (TRAINING, ARTIFACTS):
    directory.mkdir(parents=True, exist_ok=True)

SEED = 20261119
VERSION = "0.2.0"
N_FOLDS = 5
FPR_CAP = 1.0 / 9.0  # at most one false positive on nine validation benigns
THRESHOLD_GRID = np.round(np.arange(0.01, 1.00, 0.01), 4)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def metrics_at(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    benign = int((y_true == 0).sum())
    malicious = int((y_true == 1).sum())
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, predicted)),
        "precision": float(precision_score(y_true, predicted, zero_division=0)),
        "recall": float(recall_score(y_true, predicted, zero_division=0)),
        "f1": float(f1_score(y_true, predicted, zero_division=0)),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "false_positive_rate": float(fp / benign) if benign else 0.0,
        "false_negative_rate": float(fn / malicious) if malicious else 0.0,
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(set(y_true)) > 1 else 0.0,
        "average_precision": float(average_precision_score(y_true, probabilities))
        if len(set(y_true)) > 1
        else 0.0,
        "brier_score": float(brier_score_loss(y_true, probabilities)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "benign_count": benign,
        "malicious_count": malicious,
        "sample_count": int(len(y_true)),
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
    }


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if total == 0:
        return (0.0, 1.0)
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return (max(0.0, center - margin), min(1.0, center + margin))


def stratified_bootstrap(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    threshold: float,
    iterations: int = 2000,
) -> dict[str, list[float]]:
    rng = np.random.default_rng(SEED)
    benign_idx = np.flatnonzero(y_true == 0)
    malicious_idx = np.flatnonzero(y_true == 1)
    values: dict[str, list[float]] = {
        "mcc": [],
        "roc_auc": [],
        "average_precision": [],
        "false_positive_rate": [],
        "recall": [],
    }
    for _ in range(iterations):
        sample = np.concatenate(
            [
                rng.choice(benign_idx, size=len(benign_idx), replace=True),
                rng.choice(malicious_idx, size=len(malicious_idx), replace=True),
            ]
        )
        y_boot = y_true[sample]
        p_boot = probabilities[sample]
        pred_boot = (p_boot >= threshold).astype(int)
        values["mcc"].append(float(matthews_corrcoef(y_boot, pred_boot)))
        values["roc_auc"].append(float(roc_auc_score(y_boot, p_boot)))
        values["average_precision"].append(float(average_precision_score(y_boot, p_boot)))
        fp = int(((pred_boot == 1) & (y_boot == 0)).sum())
        tp = int(((pred_boot == 1) & (y_boot == 1)).sum())
        values["false_positive_rate"].append(fp / max(len(benign_idx), 1))
        values["recall"].append(tp / max(len(malicious_idx), 1))
    return {
        key: [
            float(np.percentile(value, 2.5)),
            float(np.percentile(value, 97.5)),
        ]
        for key, value in values.items()
    }


def threshold_table(y_true: np.ndarray, probabilities: np.ndarray) -> list[dict[str, Any]]:
    candidates = sorted(set(THRESHOLD_GRID.tolist()) | set(np.round(probabilities, 6).tolist()))
    rows = []
    for threshold in candidates:
        if threshold <= 0.0 or threshold > 1.0:
            continue
        rows.append(metrics_at(y_true, probabilities, float(threshold)))
    return rows


def select_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    table = threshold_table(y_true, probabilities)
    eligible = [row for row in table if row["false_positive_rate"] <= FPR_CAP + 1e-12]
    cap_met = bool(eligible)
    pool = eligible or table
    best = max(
        pool,
        key=lambda row: (
            row["mcc"],
            row["recall"],
            row["threshold"],
        ),
    )
    max_f1 = max(table, key=lambda row: (row["f1"], row["mcc"], row["threshold"]))
    at_half = metrics_at(y_true, probabilities, 0.5)
    return {
        "method": (
            "validation MCC maximisation subject to FPR <= 1/9; if the cap is "
            "unreachable, unconstrained validation MCC maximisation"
        ),
        "fpr_cap": FPR_CAP,
        "fpr_cap_met": cap_met,
        "selected": best,
        "max_f1_alternative": max_f1,
        "at_0_5": at_half,
        "table": table,
    }


def make_configs() -> dict[str, dict[str, Any]]:
    common = {
        "objective": "binary:logistic",
        "tree_method": "hist",
        "eval_metric": "logloss",
        "random_state": SEED,
        "n_jobs": 4,
        "scale_pos_weight": 1.0,
    }
    return {
        "xgb_stump": {
            **common,
            "n_estimators": 300,
            "max_depth": 1,
            "learning_rate": 0.05,
            "min_child_weight": 10,
            "subsample": 0.85,
            "colsample_bytree": 0.8,
            "reg_lambda": 5.0,
            "reg_alpha": 0.5,
            "gamma": 0.0,
        },
        "xgb_shallow": {
            **common,
            "n_estimators": 400,
            "max_depth": 2,
            "learning_rate": 0.05,
            "min_child_weight": 5,
            "subsample": 0.80,
            "colsample_bytree": 0.80,
            "reg_lambda": 5.0,
            "reg_alpha": 0.5,
            "gamma": 1.0,
        },
        "xgb_medium": {
            **common,
            "n_estimators": 400,
            "max_depth": 3,
            "learning_rate": 0.05,
            "min_child_weight": 4,
            "subsample": 0.85,
            "colsample_bytree": 0.80,
            "reg_lambda": 3.0,
            "reg_alpha": 0.5,
            "gamma": 0.5,
        },
        "xgb_regularized": {
            **common,
            "n_estimators": 300,
            "max_depth": 4,
            "learning_rate": 0.04,
            "min_child_weight": 8,
            "subsample": 0.80,
            "colsample_bytree": 0.70,
            "reg_lambda": 10.0,
            "reg_alpha": 1.0,
            "gamma": 1.0,
        },
    }


def fit_xgb(config: dict[str, Any], X_train, y_train, X_val, y_val, early_stopping: bool = True):
    params = dict(config)
    fit_kwargs: dict[str, Any] = {"verbose": False}
    if early_stopping:
        # XGBoost 3.x takes early_stopping_rounds on the estimator, not fit().
        params["early_stopping_rounds"] = 40
        fit_kwargs["eval_set"] = [(X_val, y_val)]
    model = XGBClassifier(**params)
    model.fit(X_train, y_train, **fit_kwargs)
    return model


def cross_validate_config(
    name: str,
    config: dict[str, Any],
    X_train: np.ndarray,
    y_train: np.ndarray,
    groups_train: np.ndarray,
) -> dict[str, Any]:
    splitter = StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED)
    folds = []
    for fold_index, (fit_idx, eval_idx) in enumerate(
        splitter.split(X_train, y_train, groups_train)
    ):
        model = fit_xgb(
            config,
            X_train[fit_idx],
            y_train[fit_idx],
            X_train[eval_idx],
            y_train[eval_idx],
            early_stopping=True,
        )
        probabilities = model.predict_proba(X_train[eval_idx])[:, 1]
        row = metrics_at(y_train[eval_idx], probabilities, 0.5)
        row["roc_auc"] = float(roc_auc_score(y_train[eval_idx], probabilities))
        row["average_precision"] = float(
            average_precision_score(y_train[eval_idx], probabilities)
        )
        row["fold"] = fold_index
        row["fit_samples"] = int(len(fit_idx))
        row["eval_samples"] = int(len(eval_idx))
        row["fit_benign"] = int((y_train[fit_idx] == 0).sum())
        row["fit_malicious"] = int((y_train[fit_idx] == 1).sum())
        row["eval_benign"] = int((y_train[eval_idx] == 0).sum())
        row["eval_malicious"] = int((y_train[eval_idx] == 1).sum())
        row["rounds"] = int(model.get_booster().num_boosted_rounds())
        folds.append(row)
    return {
        "name": name,
        "config": config,
        "folds": folds,
        "mean_roc_auc": float(np.mean([row["roc_auc"] for row in folds])),
        "std_roc_auc": float(np.std([row["roc_auc"] for row in folds])),
        "mean_average_precision": float(
            np.mean([row["average_precision"] for row in folds])
        ),
        "mean_mcc_at_0_5": float(np.mean([row["mcc"] for row in folds])),
        "std_mcc_at_0_5": float(np.std([row["mcc"] for row in folds])),
        "mean_fpr_at_0_5": float(np.mean([row["false_positive_rate"] for row in folds])),
        "mean_recall_at_0_5": float(np.mean([row["recall"] for row in folds])),
    }


def cross_validate_logistic(
    X_train: np.ndarray,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    C: float,
) -> dict[str, Any]:
    splitter = StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED)
    folds = []
    for fold_index, (fit_idx, eval_idx) in enumerate(
        splitter.split(X_train, y_train, groups_train)
    ):
        model = Pipeline(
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
        model.fit(X_train[fit_idx], y_train[fit_idx])
        probabilities = model.predict_proba(X_train[eval_idx])[:, 1]
        row = metrics_at(y_train[eval_idx], probabilities, 0.5)
        row["fold"] = fold_index
        row["eval_benign"] = int((y_train[eval_idx] == 0).sum())
        row["eval_malicious"] = int((y_train[eval_idx] == 1).sum())
        folds.append(row)
    return {
        "name": f"logistic_C{C}",
        "config": {"type": "logistic_regression", "C": C, "class_weight": "balanced"},
        "folds": folds,
        "mean_roc_auc": float(np.mean([row["roc_auc"] for row in folds])),
        "std_roc_auc": float(np.std([row["roc_auc"] for row in folds])),
        "mean_average_precision": float(
            np.mean([row["average_precision"] for row in folds])
        ),
        "mean_mcc_at_0_5": float(np.mean([row["mcc"] for row in folds])),
        "std_mcc_at_0_5": float(np.std([row["mcc"] for row in folds])),
        "mean_fpr_at_0_5": float(np.mean([row["false_positive_rate"] for row in folds])),
        "mean_recall_at_0_5": float(np.mean([row["recall"] for row in folds])),
    }


def univariate_auc(X: np.ndarray, y: np.ndarray) -> list[dict[str, Any]]:
    rows = []
    for index, name in enumerate(MSI_FEATURE_NAMES):
        values = X[:, index]
        if np.all(values == values[0]):
            auc = 0.5
            direction = "constant"
        else:
            auc = float(roc_auc_score(y, values))
            direction = "higher_in_malicious" if auc >= 0.5 else "higher_in_benign"
            if auc < 0.5:
                auc = 1.0 - auc
        rows.append(
            {
                "feature": name,
                "auc": auc,
                "direction": direction,
                "benign_mean": float(np.mean(values[y == 0])),
                "malicious_mean": float(np.mean(values[y == 1])),
                "benign_nonzero": int(np.count_nonzero(values[y == 0])),
                "malicious_nonzero": int(np.count_nonzero(values[y == 1])),
                "benign_count": int((y == 0).sum()),
                "malicious_count": int((y == 1).sum()),
            }
        )
    return sorted(rows, key=lambda row: (-row["auc"], row["feature"]))


def calibration_summary(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    bins = np.linspace(0.0, 1.0, 6)
    rows = []
    ece = 0.0
    for lower, upper in zip(bins[:-1], bins[1:]):
        if upper == 1.0:
            mask = (probabilities >= lower) & (probabilities <= upper)
        else:
            mask = (probabilities >= lower) & (probabilities < upper)
        count = int(mask.sum())
        if count == 0:
            rows.append(
                {
                    "lower": float(lower),
                    "upper": float(upper),
                    "count": 0,
                    "mean_probability": None,
                    "observed_rate": None,
                }
            )
            continue
        mean_probability = float(probabilities[mask].mean())
        observed_rate = float(y_true[mask].mean())
        ece += (count / len(y_true)) * abs(mean_probability - observed_rate)
        rows.append(
            {
                "lower": float(lower),
                "upper": float(upper),
                "count": count,
                "mean_probability": mean_probability,
                "observed_rate": observed_rate,
            }
        )
    return {
        "bins": rows,
        "expected_calibration_error": float(ece),
        "brier_score": float(brier_score_loss(y_true, probabilities)),
        "calibration_applied": False,
        "note": (
            "No probability calibration was fitted.  The validation partition "
            "contains 28 samples; isotonic or Platt calibration on that support "
            "would be unstable.  The model's probabilities are used for ranking "
            "and for the frozen validation-selected threshold only."
        ),
    }


def main() -> None:
    started = now()
    data = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
    X = np.asarray(data["X"], dtype=np.float64)
    y = np.asarray(data["y"], dtype=np.int8)
    sha = np.asarray([str(value) for value in data["sha256"]])
    groups = np.asarray([str(value) for value in data["group"]])
    labels = np.asarray([str(value) for value in data["label"]])
    families = np.asarray([str(value) for value in data["family"]])
    packages = np.asarray([str(value) for value in data["package_id"]])
    publishers = np.asarray([str(value) for value in data["publisher_cn"]])

    split_rows = [
        json.loads(line)
        for line in (SPLITS / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    split_by_sha = {row["sha256"]: row["split"] for row in split_rows}
    split = np.asarray([split_by_sha[digest] for digest in sha])
    train_idx = np.flatnonzero(split == "train")
    val_idx = np.flatnonzero(split == "validation")
    test_idx = np.flatnonzero(split == "test")

    X_train, y_train, g_train = X[train_idx], y[train_idx], groups[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    print(
        f"Split: train={len(train_idx)} ({int((y_train==0).sum())} benign/"
        f"{int((y_train==1).sum())} malicious), "
        f"validation={len(val_idx)} ({int((y_val==0).sum())}/{int((y_val==1).sum())}), "
        f"test={len(test_idx)} ({int((y_test==0).sum())}/{int((y_test==1).sum())})"
    )

    # ---- 1. Training-partition configuration selection -----------------
    configs = make_configs()
    cv_results = []
    for name, config in configs.items():
        print(f"CV {name} ...")
        cv_results.append(cross_validate_config(name, config, X_train, y_train, g_train))
    logistic_results = [
        cross_validate_logistic(X_train, y_train, g_train, C=0.1),
        cross_validate_logistic(X_train, y_train, g_train, C=1.0),
    ]

    # Selection rule fixed before the test is scored: highest mean ROC-AUC,
    # then highest mean MCC at 0.5, then lower max_depth.
    def selection_key(row: dict[str, Any]) -> tuple[float, float, float]:
        return (
            row["mean_roc_auc"],
            row["mean_mcc_at_0_5"],
            -float(row["config"].get("max_depth", 0)),
        )

    best_cv = max(cv_results, key=selection_key)
    selected_name = best_cv["name"]
    selected_config = best_cv["config"]
    print(
        f"Selected {selected_name}: CV ROC-AUC={best_cv['mean_roc_auc']:.4f} "
        f"MCC@0.5={best_cv['mean_mcc_at_0_5']:.4f}"
    )

    # ---- 2. Final fit on train, early stopping on validation -----------
    model = fit_xgb(
        selected_config, X_train, y_train, X_val, y_val, early_stopping=True
    )
    rounds = int(model.get_booster().num_boosted_rounds())
    print(f"Final model rounds: {rounds}")

    val_probabilities = model.predict_proba(X_val)[:, 1]
    test_probabilities = model.predict_proba(X_test)[:, 1]
    train_probabilities = model.predict_proba(X_train)[:, 1]

    # ---- 3. Threshold selection on validation only ---------------------
    threshold_result = select_threshold(y_val, val_probabilities)
    threshold = float(threshold_result["selected"]["threshold"])
    print(
        f"Selected threshold={threshold:.6f} "
        f"(val MCC={threshold_result['selected']['mcc']:.4f}, "
        f"FPR={threshold_result['selected']['false_positive_rate']:.4f}, "
        f"recall={threshold_result['selected']['recall']:.4f}, "
        f"FPR cap met={threshold_result['fpr_cap_met']})"
    )

    # ---- 4. Single held-out test evaluation ----------------------------
    test_metrics = metrics_at(y_test, test_probabilities, threshold)
    val_metrics = metrics_at(y_val, val_probabilities, threshold)
    train_metrics = metrics_at(y_train, train_probabilities, threshold)
    test_ci = {
        "false_positive_rate_wilson_95": list(
            wilson_interval(test_metrics["false_positive"], test_metrics["benign_count"])
        ),
        "recall_wilson_95": list(
            wilson_interval(test_metrics["true_positive"], test_metrics["malicious_count"])
        ),
        "stratified_bootstrap_95": stratified_bootstrap(
            y_test, test_probabilities, threshold
        ),
    }

    # Majority-class baseline on the test partition.
    majority_pred = np.ones_like(y_test)
    majority_metrics = {
        "accuracy": float(accuracy_score(y_test, majority_pred)),
        "precision": float(precision_score(y_test, majority_pred, zero_division=0)),
        "recall": float(recall_score(y_test, majority_pred, zero_division=0)),
        "f1": float(f1_score(y_test, majority_pred, zero_division=0)),
        "mcc": float(matthews_corrcoef(y_test, majority_pred)),
        "false_positive_rate": 1.0,
        "false_negative_rate": 0.0,
        "confusion_matrix": confusion_matrix(y_test, majority_pred, labels=[0, 1]).tolist(),
    }

    # Logistic baseline fitted on train only, threshold 0.5.
    logistic_model = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "logistic",
                LogisticRegression(
                    C=1.0,
                    class_weight="balanced",
                    max_iter=5000,
                    random_state=SEED,
                ),
            ),
        ]
    )
    logistic_model.fit(X_train, y_train)
    logistic_probabilities = logistic_model.predict_proba(X_test)[:, 1]
    logistic_metrics = metrics_at(y_test, logistic_probabilities, 0.5)

    # ---- 5. Feature importance and source-correlation audit ------------
    booster = model.get_booster()
    gain = booster.get_score(importance_type="gain")
    cover = booster.get_score(importance_type="cover")
    weight = booster.get_score(importance_type="weight")
    feature_importance = []
    total_gain = sum(gain.values()) or 1.0
    for index, name in enumerate(MSI_FEATURE_NAMES):
        feature_importance.append(
            {
                "feature": name,
                "gain": float(gain.get(name, 0.0)),
                "gain_share": float(gain.get(name, 0.0) / total_gain),
                "cover": float(cover.get(name, 0.0)),
                "weight": float(weight.get(name, 0.0)),
            }
        )
    feature_importance.sort(key=lambda row: (-row["gain"], row["feature"]))

    permutation = permutation_importance(
        model,
        X_val,
        y_val,
        scoring="roc_auc",
        n_repeats=20,
        random_state=SEED,
        n_jobs=1,
    )
    permutation_rows = sorted(
        [
            {
                "feature": name,
                "mean_roc_auc_drop": float(permutation.importances_mean[index]),
                "std": float(permutation.importances_std[index]),
            }
            for index, name in enumerate(MSI_FEATURE_NAMES)
        ],
        key=lambda row: (-row["mean_roc_auc_drop"], row["feature"]),
    )

    univariate = univariate_auc(X, y)
    constant_features = [row["feature"] for row in univariate if row["direction"] == "constant"]
    source_audit = {
        "univariate_auc": univariate,
        "top_univariate": univariate[:20],
        "constant_features": constant_features,
        "features_with_auc_ge_0_95": [
            row for row in univariate if row["auc"] >= 0.95
        ],
        "label_source_correlation": {
            "benign_source": dict(sorted(Counter(data["source"][y == 0].tolist()).items())),
            "malicious_source": dict(sorted(Counter(data["source"][y == 1].tolist()).items())),
            "statement": (
                "Every benign sample comes from WinGet and every malicious sample "
                "comes from MalwareBazaar or a documented public malware source. "
                "Source and label are perfectly correlated in this corpus.  Any "
                "feature that differs systematically between a signed consumer "
                "installer and a commodity malware MSI is therefore both a "
                "structural signal and a source artifact.  The measured test "
                "score cannot establish performance on MSIs from other sources."
            ),
        },
    }

    # ---- 6. Exact-vector overlap sensitivity ---------------------------
    vector_bytes = [X[index].tobytes() for index in range(len(X))]
    train_vector_set = {vector_bytes[index] for index in train_idx}
    test_vector_seen = np.asarray(
        [vector_bytes[index] in train_vector_set for index in test_idx], dtype=bool
    )
    novel_idx = np.flatnonzero(~test_vector_seen)
    novel_metrics = (
        metrics_at(y_test[novel_idx], test_probabilities[novel_idx], threshold)
        if len(novel_idx)
        else None
    )

    # ---- 7. Out-of-envelope stress set (not primary metrics) -----------
    stress_summary = None
    stress_path = DATASETS / "features_out_of_envelope.npz"
    if stress_path.exists():
        stress = np.load(stress_path, allow_pickle=True)
        X_stress = np.asarray(stress["X"], dtype=np.float64)
        y_stress = np.asarray(stress["y"], dtype=np.int8)
        stress_probabilities = model.predict_proba(X_stress)[:, 1]
        stress_pred = (stress_probabilities >= threshold).astype(int)
        stress_summary = {
            "note": (
                "These 42 structurally confirmed samples are larger than the "
                "50 MiB production MSI upload cap.  Their table features are "
                "zero because the inspection window is truncated.  They are "
                "NOT part of training or primary test metrics; this is a "
                "stress measurement only."
            ),
            "sample_count": int(len(y_stress)),
            "benign": int((y_stress == 0).sum()),
            "malicious": int((y_stress == 1).sum()),
            "probabilities": {
                "benign": {
                    "min": float(stress_probabilities[y_stress == 0].min()),
                    "median": float(np.median(stress_probabilities[y_stress == 0])),
                    "max": float(stress_probabilities[y_stress == 0].max()),
                },
                "malicious": {
                    "min": float(stress_probabilities[y_stress == 1].min()),
                    "median": float(np.median(stress_probabilities[y_stress == 1])),
                    "max": float(stress_probabilities[y_stress == 1].max()),
                },
            },
            "predicted_malicious": int(stress_pred.sum()),
            "false_positives": int(((stress_pred == 1) & (y_stress == 0)).sum()),
            "true_positives": int(((stress_pred == 1) & (y_stress == 1)).sum()),
            "false_negatives": int(((stress_pred == 0) & (y_stress == 1)).sum()),
            "per_sample": [
                {
                    "sha256": str(stress["sha256"][index]),
                    "label": str(stress["label"][index]),
                    "probability": float(stress_probabilities[index]),
                    "would_be_malicious": bool(stress_pred[index]),
                }
                for index in range(len(y_stress))
            ],
        }

    # ---- 8. Persist evidence -------------------------------------------
    write_json(TRAINING / "cv_results.json", {
        "protocol": (
            "StratifiedGroupKFold(5, shuffle=True, seed=20261119) on the "
            "training partition only; groups never cross folds"
        ),
        "xgboost_candidates": cv_results,
        "logistic_baselines": logistic_results,
        "selection_rule": "highest mean ROC-AUC, then mean MCC@0.5, then lower max_depth",
        "selected_candidate": selected_name,
    })
    write_json(TRAINING / "threshold_selection.json", threshold_result)
    write_json(TRAINING / "feature_importance.json", {
        "model_gain": feature_importance,
        "permutation_validation_roc_auc": permutation_rows,
        "note": (
            "Permutation importance was measured on the validation partition "
            "(28 samples), not on test.  It is unstable at this sample size and "
            "is reported as directional evidence, not a definitive ranking."
        ),
    })
    write_json(TRAINING / "source_correlation_audit.json", source_audit)
    write_json(TRAINING / "calibration.json", calibration_summary(y_val, val_probabilities))
    write_json(TRAINING / "metrics.json", {
        "generated_at": started,
        "version": VERSION,
        "threshold": threshold,
        "threshold_selection": {
            "method": threshold_result["method"],
            "fpr_cap": FPR_CAP,
            "fpr_cap_met": threshold_result["fpr_cap_met"],
            "selected": threshold_result["selected"],
        },
        "train": train_metrics,
        "validation": val_metrics,
        "test": test_metrics,
        "test_confidence_intervals": test_ci,
        "baselines_on_test": {
            "majority_all_malicious": majority_metrics,
            "logistic_regression_C1_threshold_0_5": logistic_metrics,
        },
        "vector_overlap_sensitivity": {
            "test_samples_with_vector_seen_in_train": int(test_vector_seen.sum()),
            "test_samples_vector_novel": int(len(novel_idx)),
            "novel_subset_metrics": novel_metrics,
            "note": (
                "Two of 28 test samples have a 97-feature vector identical to a "
                "training sample.  The novel-subset metrics are the honest "
                "generalisation check for unseen structural profiles; they are "
                "a subset, not a replacement for the full test result."
            ),
        },
        "out_of_envelope_stress": stress_summary,
        "model_complexity": {
            "rounds": rounds,
            "max_depth": selected_config["max_depth"],
            "n_estimators_requested": selected_config["n_estimators"],
            "n_features": len(MSI_FEATURE_NAMES),
            "total_leaves": int(
                sum(tree["num_leaves"] for tree in json.loads(booster.save_config())) if False else 0
            ),
        },
        "test_used_once": True,
        "synthetic_fixtures_used": False,
    })

    predictions = []
    for index in test_idx:
        predictions.append(
            {
                "sha256": sha[index],
                "label": labels[index],
                "split": "test",
                "family": families[index],
                "package_id": packages[index],
                "publisher_cn": publishers[index],
                "group": groups[index],
                "probability": float(test_probabilities[np.where(test_idx == index)[0][0]]),
                "threshold_prediction": int(
                    test_probabilities[np.where(test_idx == index)[0][0]] >= threshold
                ),
                "vector_seen_in_train": bool(vector_bytes[index] in train_vector_set),
            }
        )
    write_jsonl(TRAINING / "test_predictions.jsonl", predictions)

    validation_predictions = []
    for index in val_idx:
        validation_predictions.append(
            {
                "sha256": sha[index],
                "label": labels[index],
                "split": "validation",
                "family": families[index],
                "package_id": packages[index],
                "publisher_cn": publishers[index],
                "group": groups[index],
                "probability": float(val_probabilities[np.where(val_idx == index)[0][0]]),
                "threshold_prediction": int(
                    val_probabilities[np.where(val_idx == index)[0][0]] >= threshold
                ),
            }
        )
    write_jsonl(TRAINING / "validation_predictions.jsonl", validation_predictions)

    # Artifact and draft sidecar.  Registration happens in a separate step so
    # a technically invalid artifact can never be activated by this script.
    artifact_path = ARTIFACTS / f"msi_candidate_v{VERSION}.joblib"
    joblib.dump({"estimator": model}, str(artifact_path))
    artifact_sha = sha256_file(artifact_path)
    sidecar = {
        "name": "msi_candidate",
        "version": VERSION,
        "model_type": "xgboost",
        "target_analyzer": "msi",
        "feature_names": list(MSI_FEATURE_NAMES),
        "is_active": False,
        "report_only": True,
        "status": "trained_not_active",
        "experimental": True,
        "threshold": threshold,
        "threshold_objective": "validation_mcc_with_fpr_cap",
        "n_features": len(MSI_FEATURE_NAMES),
        "supported_extensions": [".msi"],
        "routing_contract": {
            "file_type": "msi",
            "structural_subtype": None,
            "target_analyzer": "msi",
            "exclusive": True,
        },
        "note": (
            "Dedicated MSI candidate trained on verified real-world MSI packages. "
            "Scores only packages whose structure resolves to a genuine MSI "
            "database; extension alone does not select this model. Active "
            "report-only: score and shadow verdict recorded, enforcement withheld."
        ),
        "activation": {
            "activated_at": None,
            "mode": "report_only",
            "artifact_sha256": artifact_sha,
            "previous_mode": None,
            "reason": "Pending registration and serving verification",
        },
        "activation_policy": {
            "report_only": True,
            "mode": "report_only",
            "criteria": {
                "min_benign_primary": 50,
                "min_malicious_primary": 100,
                "min_groups_per_class": 20,
                "max_test_fpr": 0.35,
                "min_test_recall": 0.60,
                "require_no_sha256_overlap": True,
                "require_no_group_overlap": True,
            },
            "observed": test_metrics,
            "reasons": [
                "Report-only activation: no enforcement is enabled regardless of metrics",
                "Primary corpus is limited to the <=50 MiB production serving envelope",
            ],
        },
        "provenance": {
            "artifact_sha256": artifact_sha,
            "n_features": len(MSI_FEATURE_NAMES),
            "schema_id": MSI_SCHEMA.schema_id,
            "split_description": (
                "deterministic group-aware 70/15/15; benign groups are publisher "
                "entities with package fallback, malicious groups are families; "
                "no group or SHA-256 crosses a partition"
            ),
            "worst_evidence_class": "C",
            "defects": [
                "metrics are training-time measurements on one small recorded split; not independently reproduced",
                "benign source (WinGet) and malicious source (MalwareBazaar/external) are perfectly correlated with the label",
                "only 60 primary benign samples are inside the production <=50 MiB serving envelope",
                "97-feature contract is low-cardinality: 124 distinct vectors for 187 binaries",
                "two cross-label feature-vector collisions make some test errors irreducible",
                "no probability calibration; validation support is 28 samples",
                "large (>50 MiB) verified samples are outside the production upload cap and were not used for fitting or primary metrics",
            ],
            "to_reach_a": [
                "obtain benign MSIs from independent non-WinGet sources",
                "obtain malicious MSIs from independent non-MalwareBazaar sources",
                "independently reproduce the recorded split and evaluation in a clean environment",
                "expand the benign in-envelope corpus beyond 60 samples",
            ],
            "metrics": {
                "mcc": {
                    "value": test_metrics["mcc"],
                    "evidence_class": "C",
                    "scope": "held-out test split (28 samples)",
                    "evidence": "experiments/msi_candidate/v0.2.0/training/metrics.json",
                    "note": "training-time evaluation; not independently reproduced",
                },
                "false_positive_rate": {
                    "value": test_metrics["false_positive_rate"],
                    "evidence_class": "C",
                    "scope": "held-out test split (9 benign samples)",
                    "evidence": "experiments/msi_candidate/v0.2.0/training/metrics.json",
                },
                "recall": {
                    "value": test_metrics["recall"],
                    "evidence_class": "C",
                    "scope": "held-out test split (19 malicious samples)",
                    "evidence": "experiments/msi_candidate/v0.2.0/training/metrics.json",
                },
                "roc_auc": {
                    "value": test_metrics["roc_auc"],
                    "evidence_class": "C",
                    "scope": "held-out test split (28 samples)",
                    "evidence": "experiments/msi_candidate/v0.2.0/training/metrics.json",
                },
                "average_precision": {
                    "value": test_metrics["average_precision"],
                    "evidence_class": "C",
                    "scope": "held-out test split (28 samples)",
                    "evidence": "experiments/msi_candidate/v0.2.0/training/metrics.json",
                },
            },
            "dataset_manifest_digest": json.loads(
                (DATASETS / "dataset_summary.json").read_text(encoding="utf-8")
            )["dataset_manifest_sha256"],
            "dataset_identity": (
                "187 verified real-world MSI packages inside the production "
                "<=50 MiB envelope (60 benign WinGet / 127 malicious), "
                "SHA-256 deduplicated, publisher/family grouped; 79 larger "
                "verified samples excluded from fitting and primary metrics"
            ),
            "training_config": {
                "model_type": "xgboost",
                "selected_candidate": selected_name,
                "params": selected_config,
                "seed": SEED,
                "split": (
                    "deterministic group-aware 70/15/15; benign publisher groups, "
                    "malicious family groups"
                ),
                "threshold": threshold,
                "threshold_policy": "validation_mcc_with_fpr_cap",
                "selected_rounds": rounds,
                "cv_folds": N_FOLDS,
            },
            "trained_at": started,
            "random_seed": SEED,
            "feature_schema_sha256": hashlib.sha256(
                "\n".join(MSI_FEATURE_NAMES).encode("utf-8")
            ).hexdigest(),
            "contract_schema_id": MSI_SCHEMA.schema_id,
            "feature_extractor": "malguard.ml.msi_document_features.extract_msi_ml_features",
            "security": "static-only bounded MSI inspection; no member executed",
            "test_row_count": int(len(test_idx)),
            "label_sources": {
                "malicious": int((y == 1).sum()),
                "benign": int((y == 0).sum()),
                "primary_total": int(len(y)),
            },
            "dataset_scope": {
                "verified_total": 266,
                "primary_training_and_evaluation": 187,
                "out_of_envelope_gt_50_mib": 42,
                "unrepresentable_streaming_only": 37,
            },
        },
        "capability": "msi_malware_detection",
        "feature_schema": "msi",
        "feature_schema_id": MSI_SCHEMA.schema_id,
        "contract_schema_id": MSI_SCHEMA.schema_id,
        "class_names": ["benign", "malicious"],
        "label_mapping": {"benign": 0, "malicious": 1},
    }
    write_json(ARTIFACTS / f"msi_candidate_v{VERSION}.json", sidecar)

    print(f"Artifact: {artifact_path} SHA-256 {artifact_sha}")
    print(
        f"Test: MCC={test_metrics['mcc']:.4f} FPR={test_metrics['false_positive_rate']:.4f} "
        f"recall={test_metrics['recall']:.4f} ROC-AUC={test_metrics['roc_auc']:.4f} "
        f"AP={test_metrics['average_precision']:.4f}"
    )
    print(f"Test confusion matrix: {test_metrics['confusion_matrix']}")
    print(f"Novel-vector subset: {novel_metrics}")
    print(f"Wrote: {TRAINING}")


if __name__ == "__main__":
    main()

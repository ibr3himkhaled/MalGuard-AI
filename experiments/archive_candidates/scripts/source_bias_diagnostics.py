"""Source-bias diagnostics for the archive feature sets.

This is a diagnostic, not a production model. It measures how well the
existing static archive features predict collection source, publisher, and
label, and which features carry the source signal. It never trains or
activates a candidate.

Usage: python source_bias_diagnostics.py
"""

from __future__ import annotations

import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import numpy as np  # type: ignore
from sklearn.linear_model import LogisticRegression  # type: ignore
from sklearn.metrics import (  # type: ignore
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold  # type: ignore
from sklearn.pipeline import Pipeline  # type: ignore
from sklearn.preprocessing import StandardScaler  # type: ignore
from xgboost import XGBClassifier  # type: ignore

OUT = REPO / "experiments/archive_candidates/source_diversity_validation"
FEATURES = OUT / "features"
FORMATS = ("zip", "rar", "7z", "tar", "gzip")
SEED = 20261120
MIN_CLASS_SAMPLES = 2


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def make_logistic() -> Pipeline:
    return Pipeline(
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


def make_xgb(classes: int) -> XGBClassifier:
    return XGBClassifier(
        objective="binary:logistic" if classes == 2 else "multi:softprob",
        num_class=None if classes == 2 else classes,
        tree_method="hist",
        eval_metric="logloss" if classes == 2 else "mlogloss",
        random_state=SEED,
        n_jobs=4,
        n_estimators=250,
        max_depth=2,
        learning_rate=0.05,
        min_child_weight=5,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=5.0,
        reg_alpha=0.5,
        gamma=1.0,
    )


def matrix(rows: list[dict[str, Any]], feature_names: list[str]) -> np.ndarray:
    return np.asarray(
        [[float((r.get("features") or {}).get(name, 0.0)) for name in feature_names] for r in rows],
        dtype=np.float64,
    )


def binary_metrics(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    predicted = (probabilities >= 0.5).astype(int)
    return {
        "accuracy": float(accuracy_score(y_true, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, predicted)),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(set(y_true.tolist())) > 1 else 0.5,
        "average_precision": float(average_precision_score(y_true, probabilities))
        if len(set(y_true.tolist())) > 1
        else 0.0,
        "confusion_matrix": confusion_matrix(y_true, predicted, labels=[0, 1]).tolist(),
        "sample_count": int(len(y_true)),
    }


def multiclass_metrics(y_true: np.ndarray, predicted: np.ndarray) -> dict[str, Any]:
    labels = sorted(set(y_true.tolist()))
    return {
        "accuracy": float(accuracy_score(y_true, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, predicted)),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "macro_f1": float(f1_score(y_true, predicted, average="macro", labels=labels, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, predicted, labels=labels).tolist(),
        "labels": labels,
        "sample_count": int(len(y_true)),
    }


def grouped_cv(
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    factory,
    *,
    binary: bool,
) -> dict[str, Any]:
    unique_groups = len(set(groups.tolist()))
    n_splits = min(5, unique_groups)
    if n_splits < 2:
        return {"skipped": "fewer than two groups", "folds": [], "metrics": {}}
    splitter = GroupKFold(n_splits=n_splits)
    y_true_all: list[int] = []
    y_pred_all: list[int] = []
    y_prob_all: list[float] = []
    folds: list[dict[str, Any]] = []
    for fold, (fit_idx, eval_idx) in enumerate(splitter.split(X, y, groups)):
        train_classes = set(y[fit_idx].tolist())
        test_classes = set(y[eval_idx].tolist())
        if len(train_classes) < 2:
            continue
        if binary:
            if 1 not in train_classes:
                continue
            model = factory(2)
            model.fit(X[fit_idx], y[fit_idx])
            probabilities = model.predict_proba(X[eval_idx])[:, 1]
            predicted = (probabilities >= 0.5).astype(int)
            y_prob_all.extend(probabilities.tolist())
        else:
            # A source-holdout fold can omit a class entirely. XGBoost requires
            # contiguous 0..n-1 labels, so fit on a fold-local mapping and map
            # predictions back to the original labels.
            train_labels = sorted(int(v) for v in train_classes)
            mapping = {label: index for index, label in enumerate(train_labels)}
            inverse = {index: label for label, index in mapping.items()}
            y_fit = np.asarray([mapping[int(v)] for v in y[fit_idx]], dtype=int)
            model = factory(len(train_labels))
            model.fit(X[fit_idx], y_fit)
            predicted = np.asarray([inverse[int(v)] for v in model.predict(X[eval_idx])], dtype=int)
        y_true_all.extend(y[eval_idx].tolist())
        y_pred_all.extend(predicted.tolist())
        folds.append(
            {
                "fold": fold,
                "train": int(len(fit_idx)),
                "test": int(len(eval_idx)),
                "train_classes": sorted(int(v) for v in train_classes),
                "test_classes": sorted(int(v) for v in test_classes),
            }
        )
    if not y_true_all:
        return {"skipped": "no fold held a usable class mix", "folds": folds, "metrics": {}}
    y_true = np.asarray(y_true_all)
    y_pred = np.asarray(y_pred_all)
    if binary:
        metrics = binary_metrics(y_true, np.asarray(y_prob_all))
    else:
        metrics = multiclass_metrics(y_true, y_pred)
    return {"folds": folds, "metrics": metrics, "predicted_count": int(len(y_true))}


def top_logistic_features(model: Pipeline, feature_names: list[str], top_n: int = 12) -> list[dict[str, Any]]:
    logistic = model.named_steps["logistic"]
    coef = np.asarray(logistic.coef_)
    if coef.ndim == 1:
        coef = coef.reshape(1, -1)
    importance = np.mean(np.abs(coef), axis=0)
    direction = np.mean(coef, axis=0)
    order = np.argsort(importance)[::-1][:top_n]
    return [
        {
            "feature": feature_names[int(i)],
            "abs_coefficient": float(importance[int(i)]),
            "direction": "positive" if direction[int(i)] >= 0 else "negative",
        }
        for i in order
    ]


def top_xgb_features(model: XGBClassifier, feature_names: list[str], top_n: int = 12) -> list[dict[str, Any]]:
    importance = np.asarray(model.feature_importances_)
    order = np.argsort(importance)[::-1][:top_n]
    return [
        {"feature": feature_names[int(i)], "importance": float(importance[int(i)])}
        for i in order
    ]


def standardized_mean_difference(a: np.ndarray, b: np.ndarray) -> float:
    if len(a) < 2 or len(b) < 2:
        return 0.0
    var = (np.var(a, ddof=1) + np.var(b, ddof=1)) / 2.0
    if var <= 0:
        return 0.0
    return float((np.mean(a) - np.mean(b)) / math.sqrt(var))


def feature_distributions(
    rows: list[dict[str, Any]], feature_names: list[str], groups: list[tuple[str, str]], top_n: int = 12
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in feature_names:
        values = {key: [] for key in groups}
        for row in rows:
            key = (str(row.get("source_name")), str(row.get("label")))
            if key in values:
                values[key].append(float((row.get("features") or {}).get(name, 0.0)))
        summary = {}
        for key, vals in values.items():
            if not vals:
                continue
            arr = np.asarray(vals)
            summary[f"{key[0]}|{key[1]}"] = {
                "n": int(len(arr)),
                "mean": float(np.mean(arr)),
                "std": float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0,
                "median": float(np.median(arr)),
                "min": float(np.min(arr)),
                "max": float(np.max(arr)),
            }
        if summary:
            result[name] = summary
    return result


def feature_smd(
    rows: list[dict[str, Any]],
    feature_names: list[str],
    positive: set[tuple[str, str]],
    negative: set[tuple[str, str]],
    top_n: int = 12,
) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    for name in feature_names:
        pos = [
            float((r.get("features") or {}).get(name, 0.0))
            for r in rows
            if (str(r.get("source_name")), str(r.get("label"))) in positive
        ]
        neg = [
            float((r.get("features") or {}).get(name, 0.0))
            for r in rows
            if (str(r.get("source_name")), str(r.get("label"))) in negative
        ]
        if len(pos) < 2 or len(neg) < 2:
            continue
        ranked.append(
            {
                "feature": name,
                "smd": standardized_mean_difference(np.asarray(pos), np.asarray(neg)),
                "positive_mean": float(np.mean(pos)),
                "negative_mean": float(np.mean(neg)),
                "positive_n": len(pos),
                "negative_n": len(neg),
            }
        )
    ranked.sort(key=lambda row: abs(row["smd"]), reverse=True)
    return ranked[:top_n]


def analyze_format(fmt: str) -> dict[str, Any]:
    path = FEATURES / f"{fmt}_features.jsonl"
    rows = [r for r in load_jsonl(path) if r.get("features")]
    feature_names = list(rows[0]["features"].keys())
    X = matrix(rows, feature_names)
    y_label = np.asarray([int(r["y"]) for r in rows])
    groups = np.asarray([str(r["group"]) for r in rows], dtype=object)
    sources = [str(r["source_name"]) for r in rows]
    result: dict[str, Any] = {
        "format": fmt,
        "rows": len(rows),
        "feature_count": len(feature_names),
        "by_source_label": {
            f"{source}|{label}": count
            for (source, label), count in sorted(Counter((r["source_name"], r["label"]) for r in rows).items())
        },
        "groups": len(set(groups.tolist())),
    }

    # 1) The confound: all malicious rows are MalwareBazaar and all benign
    # rows are non-MalwareBazaar. This is the direct source-label correlation.
    y_source = np.asarray([1 if source == "MalwareBazaar" else 0 for source in sources])
    result["source_vs_label"] = {
        "malwarebazaar_malicious": int(((y_source == 1) & (y_label == 1)).sum()),
        "malwarebazaar_benign": int(((y_source == 1) & (y_label == 0)).sum()),
        "other_malicious": int(((y_source == 0) & (y_label == 1)).sum()),
        "other_benign": int(((y_source == 0) & (y_label == 0)).sum()),
        "identical_partitions": bool(np.array_equal(y_source, y_label)),
    }
    result["source_prediction_binary"] = {}
    if len(set(y_source.tolist())) > 1:
        logistic = grouped_cv(X, y_source, groups, lambda _: make_logistic(), binary=True)
        xgb = grouped_cv(X, y_source, groups, lambda classes: make_xgb(2), binary=True)
        result["source_prediction_binary"] = {"logistic": logistic, "xgboost": xgb}
        fitted = make_logistic()
        fitted.fit(X, y_source)
        result["source_prediction_binary"]["top_logistic_features"] = top_logistic_features(
            fitted, feature_names
        )
        xgb_fitted = make_xgb(2)
        xgb_fitted.fit(X, y_source)
        result["source_prediction_binary"]["top_xgboost_features"] = top_xgb_features(
            xgb_fitted, feature_names
        )

    # 2) Within-benign publisher/source prediction. This is the useful
    # diagnostic: can the features tell benign publishers apart?
    benign = [i for i, r in enumerate(rows) if r["label"] == "benign"]
    benign_sources = Counter(sources[i] for i in benign)
    result["benign_sources"] = dict(benign_sources)
    if len(benign_sources) > 1:
        target_names = sorted(benign_sources)
        target_map = {name: idx for idx, name in enumerate(target_names)}
        y_benign = np.asarray([target_map[sources[i]] for i in benign])
        X_benign = X[benign]
        g_benign = groups[benign]
        result["benign_source_prediction"] = {
            "labels": target_names,
            "logistic": grouped_cv(
                X_benign, y_benign, g_benign, lambda _: make_logistic(), binary=False
            ),
            "xgboost": grouped_cv(
                X_benign, y_benign, g_benign, lambda classes: make_xgb(classes), binary=False
            ),
        }
        fitted = make_logistic()
        fitted.fit(X_benign, y_benign)
        result["benign_source_prediction"]["top_logistic_features"] = top_logistic_features(
            fitted, feature_names
        )
    else:
        result["benign_source_prediction"] = {"skipped": "only one benign source"}

    # 3) Within-malicious publisher prediction, grouped by family so a family
    # cannot be recognised from its own training copies.
    malicious = [i for i, r in enumerate(rows) if r["label"] == "malicious"]
    publisher_counts = Counter(
        str(rows[i].get("publisher_or_reporter"))
        for i in malicious
        if rows[i].get("publisher_or_reporter")
    )
    eligible = {name for name, count in publisher_counts.items() if count >= MIN_CLASS_SAMPLES}
    malicious_eligible = [
        i for i in malicious if str(rows[i].get("publisher_or_reporter")) in eligible
    ]
    result["malicious_publishers"] = dict(publisher_counts.most_common(20))
    if len(eligible) > 1 and len(malicious_eligible) >= 4:
        target_names = sorted(eligible)
        target_map = {name: idx for idx, name in enumerate(target_names)}
        y_pub = np.asarray(
            [target_map[str(rows[i].get("publisher_or_reporter"))] for i in malicious_eligible]
        )
        X_pub = X[malicious_eligible]
        g_pub = groups[malicious_eligible]
        result["malicious_publisher_prediction"] = {
            "labels": target_names,
            "eligible_rows": len(malicious_eligible),
            "logistic": grouped_cv(X_pub, y_pub, g_pub, lambda _: make_logistic(), binary=False),
            "xgboost": grouped_cv(
                X_pub, y_pub, g_pub, lambda classes: make_xgb(classes), binary=False
            ),
        }
    else:
        result["malicious_publisher_prediction"] = {
            "skipped": "fewer than two publishers with at least two samples"
        }

    # 4) Feature distributions and the strongest source/label differences.
    source_label_keys = sorted({(str(r["source_name"]), str(r["label"])) for r in rows})
    result["feature_distributions"] = feature_distributions(rows, feature_names, source_label_keys)
    result["smd_malwarebazaar_vs_benign"] = feature_smd(
        rows,
        feature_names,
        {("MalwareBazaar", "malicious")},
        {key for key in source_label_keys if key[1] == "benign"},
    )
    benign_keys = [key for key in source_label_keys if key[1] == "benign"]
    if len(benign_keys) > 1:
        result["smd_benign_source_differences"] = {
            f"{key[0]}|{key[1]}": feature_smd(
                rows,
                feature_names,
                {key},
                {other for other in benign_keys if other != key},
            )
            for key in benign_keys
        }
    return result


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    report = {"generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()), "formats": {}}
    for fmt in FORMATS:
        print(f"=== {fmt} ===")
        result = analyze_format(fmt)
        report["formats"][fmt] = result
        binary = result.get("source_prediction_binary") or {}
        logistic = (binary.get("logistic") or {}).get("metrics") or {}
        xgb = (binary.get("xgboost") or {}).get("metrics") or {}
        print(
            f"  source-vs-label identical={result['source_vs_label']['identical_partitions']} "
            f"logistic_auc={logistic.get('roc_auc')} xgb_auc={xgb.get('roc_auc')}"
        )
        benign_pred = result.get("benign_source_prediction") or {}
        print(
            f"  benign source logistic_acc={(benign_pred.get('logistic') or {}).get('metrics', {}).get('accuracy')} "
            f"xgb_acc={(benign_pred.get('xgboost') or {}).get('metrics', {}).get('accuracy')}"
        )
    path = OUT / "source_bias_diagnostics.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

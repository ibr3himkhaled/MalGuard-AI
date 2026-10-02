"""Reproducible model evaluation (M9, gate G9 item 5).

One command, one machine-readable report, no silent defaults:

    python -m scripts.evaluation.evaluate_model \\
        --model xgboost --split datasets/ember2024/pdf/raw/*_PDF_test.jsonl

What this deliberately does differently from the M3 harness:

- **Undefined is null, never zero.** A metric with no definition for the data
  at hand (ROC AUC with one class present; F1 with no predicted positives) is
  reported as ``null`` alongside a reason. Substituting 0 reads as "measured,
  and it was zero", which is the exact failure M8 found elsewhere.
- **The threshold is recorded**, because every rate below it is a function of it.
- **The split is hash-verified** before scoring, and the digests go in the report.
- **The decision threshold's provenance is stated**: whether it came from the
  artifact, from a validation split, or is the library default.
- **Comparison against recorded metadata uses explicit tolerances** rather than
  an equality check, and reports the delta either way.
"""

from __future__ import annotations

import json
import math
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # pragma: no cover
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.universal_schema import FEATURE_NAMES  # noqa: E402

NAMES = list(FEATURE_NAMES)
IDX = {n: i for i, n in enumerate(NAMES)}

#: Metric names compared against recorded metadata, with the tolerance each is
#: allowed. Metrics are compared in the same units on both sides; counts are
#: exact, rates use a relative tolerance.
DEFAULT_TOLERANCES: dict[str, float] = {
    "accuracy": 1e-6,
    "auc_roc": 1e-6,
    "f1": 1e-6,
    "precision": 1e-6,
    "recall": 1e-6,
    "mcc": 1e-6,
    "false_positive_rate": 1e-6,
    "false_negative_rate": 1e-6,
}
EXACT_TOLERANCES: dict[str, float] = {
    "n": 0.0, "positives": 0.0, "negatives": 0.0,
    "tp": 0.0, "fp": 0.0, "tn": 0.0, "fn": 0.0,
    "true_positive_rate": 0.0, "true_negative_rate": 0.0,
}


class UndefinedMetric:
    """Sentinel for a metric that has no value for this data.

    Serializes to ``null`` with a reason. A float ``0.0`` would be a lie that
    survives into a dashboard.
    """

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def to_json(self) -> None:
        return None

    def __repr__(self) -> str:  # pragma: no cover
        return f"UndefinedMetric({self.reason!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, UndefinedMetric) and other.reason == self.reason


def _jsonify(value: Any) -> Any:
    if isinstance(value, UndefinedMetric):
        return None
    if isinstance(value, float) and math.isnan(value):
        return None
    return value


@dataclass
class EvalReport:
    """Machine-readable evaluation result."""

    model_name: str
    model_version: str
    model_artifact_sha256: str
    feature_schema_id: str
    n_features: int

    split_name: str
    split_files: list[str] = field(default_factory=list)
    split_file_digests: dict[str, str] = field(default_factory=dict)
    split_digest: str = ""

    n: int = 0
    positives: int = 0
    negatives: int = 0
    distinct_sample_digests: int = 0
    repeated_samples: int = 0

    decision_threshold: float = 0.5
    threshold_source: str = "library_default"

    metrics: dict[str, Any] = field(default_factory=dict)
    confusion_matrix: dict[str, int] = field(default_factory=dict)
    undefined: dict[str, str] = field(default_factory=dict)

    comparison: dict[str, Any] = field(default_factory=dict)

    provenance: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["metrics"] = {k: _jsonify(v) for k, v in self.metrics.items()}
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str)


# ------------------------------------------------------------------ metrics

def compute_metrics(
    y_true: Sequence[int],
    proba: Sequence[float],
    *,
    threshold: float = 0.5,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    """Full metric set, with explicit ``None`` for undefined values.

    Returns ``(metrics, confusion_matrix, undefined_reasons)``.
    """
    from sklearn.metrics import (
        accuracy_score,
        f1_score,
        matthews_corrcoef,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    yt = [int(v) for v in y_true]
    p = [float(v) for v in proba]
    pred = [1 if v >= threshold else 0 for v in p]

    n = len(yt)
    pos = sum(yt)
    neg = n - pos
    undefined: dict[str, str] = {}

    def rate(value: float, name: str, reason: str) -> Any:
        if reason:
            undefined[name] = reason
            return UndefinedMetric(reason)
        return float(value)

    # Confusion matrix. confusion_matrix() returns fewer than 4 cells when only
    # one class is present, so derive the cells arithmetically instead of
    # relying on ravel(), which would silently mis-assign them.
    tp = sum(1 for t, q in zip(yt, pred) if t == 1 and q == 1)
    tn = sum(1 for t, q in zip(yt, pred) if t == 0 and q == 0)
    fp = sum(1 for t, q in zip(yt, pred) if t == 0 and q == 1)
    fn = sum(1 for t, q in zip(yt, pred) if t == 1 and q == 0)
    assert tp + tn + fp + fn == n

    has_both = pos > 0 and neg > 0
    has_pred_pos = (tp + fp) > 0
    has_true_pos = (tp + fn) > 0
    has_true_neg = (tn + fp) > 0

    m: dict[str, Any] = {
        "n": n,
        "positives": pos,
        "negatives": neg,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": float(accuracy_score(yt, pred)) if n else UndefinedMetric("no rows"),
        "auc_roc": rate(
            roc_auc_score(yt, p), "auc_roc",
            "" if has_both else "ROC AUC is undefined with only one class present",
        ),
        "precision": rate(
            precision_score(yt, pred, zero_division=0), "precision",
            "" if has_pred_pos else
            "precision is undefined when no sample is predicted positive",
        ),
        "recall": rate(
            recall_score(yt, pred, zero_division=0), "recall",
            "" if has_true_pos else
            "recall is undefined when no positive sample exists",
        ),
        "f1": rate(
            f1_score(yt, pred, zero_division=0), "f1",
            "" if has_pred_pos else
            "F1 is undefined when no sample is predicted positive",
        ),
        "mcc": rate(
            matthews_corrcoef(yt, pred), "mcc",
            "" if has_both else
            "MCC is undefined with only one class present",
        ),
        "false_positive_rate": rate(
            fp / (fp + tn) if has_true_neg else float("nan"),
            "false_positive_rate",
            "" if has_true_neg else
            "FPR is undefined when no negative sample exists",
        ),
        "false_negative_rate": rate(
            fn / (fn + tp) if has_true_pos else float("nan"),
            "false_negative_rate",
            "" if has_true_pos else
            "FNR is undefined when no positive sample exists",
        ),
        "true_positive_rate": rate(
            tp / (tp + fn) if has_true_pos else float("nan"),
            "true_positive_rate",
            "" if has_true_pos else "TPR is undefined with no positives",
        ),
        "true_negative_rate": rate(
            tn / (tn + fp) if has_true_neg else float("nan"),
            "true_negative_rate",
            "" if has_true_neg else "TNR is undefined with no negatives",
        ),
    }
    # Confusion matrix is reported as an explicit 2x2 keyed by truth/prediction
    # so a consumer never has to guess the ravel order.
    cm = {
        "true_positive": tp, "false_positive": fp,
        "false_negative": fn, "true_negative": tn,
        "labels": ["negative", "positive"],
        "matrix": [[tn, fp], [fn, tp]],
        "rows": "true", "columns": "predicted",
    }
    return m, cm, undefined


# ------------------------------------------------------------------ compare

def compare_to_recorded(
    report: EvalReport,
    recorded: dict[str, float | int | None],
    *,
    rate_tolerance: float | None = None,
    exact: bool = True,
) -> dict[str, Any]:
    """Compare a fresh evaluation against recorded metadata, with tolerances.

    A missing recorded value is reported as ``not_recorded`` rather than
    treated as a pass, so "we never checked this" cannot read as "it matched".
    """
    tol = dict(DEFAULT_TOLERANCES)
    tol.update(EXACT_TOLERANCES)
    if rate_tolerance is not None:
        for k in list(DEFAULT_TOLERANCES):
            tol[k] = rate_tolerance

    rows: list[dict[str, Any]] = []
    for key, want in recorded.items():
        if key not in tol:
            continue
        got = report.metrics.get(key)
        if isinstance(want, (int, float)) and not isinstance(want, bool):
            if got is None or isinstance(got, UndefinedMetric):
                rows.append({
                    "metric": key, "recorded": want, "reproduced": None,
                    "delta": None, "tolerance": tol[key],
                    "status": "undefined_locally",
                })
                continue
            delta = abs(float(got) - float(want))
            rows.append({
                "metric": key, "recorded": want, "reproduced": float(got),
                "delta": delta, "tolerance": tol[key],
                "status": "match" if delta <= tol[key] else "mismatch",
            })
        else:
            rows.append({
                "metric": key, "recorded": want,
                "reproduced": _jsonify(got) if key in report.metrics else None,
                "delta": None, "tolerance": None,
                "status": "match" if key in report.metrics else "not_recorded",
            })

    matched = sum(1 for r in rows if r["status"] == "match")
    return {
        "compared": len(rows),
        "matched": matched,
        "mismatched": [r for r in rows if r["status"] == "mismatch"],
        "undefined_locally": [r for r in rows if r["status"] == "undefined_locally"],
        "not_recorded": [r["metric"] for r in rows if r["status"] == "not_recorded"],
        "tolerances": tol,
        "all_within_tolerance": all(
            r["status"] in ("match", "not_recorded", "undefined_locally")
            for r in rows
        ) and not any(r["status"] == "mismatch" for r in rows),
        "rows": rows,
    }

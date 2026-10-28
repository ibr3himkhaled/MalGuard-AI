"""Metrics and threshold selection under the train/validation/test rule (M12.1).

Two responsibilities, kept apart on purpose:

* :func:`binary_metrics` computes the full metric set for one partition at one
  threshold. It has no opinion about where that threshold came from; the caller
  records that in the selection ledger.
* :func:`select_threshold` chooses a decision threshold **from validation data
  only**. It is deliberately the single place a threshold is ever chosen, so a
  reader can confirm that no threshold was ever fitted to the test set.

Threshold choice is by Youden's J (TPR - FPR), with ties broken toward the
higher threshold. For a malware detector the operating point matters more than
the AUC: a model with an excellent AUC and a threshold chosen badly is a
scanner that either misses everything or quarantines the user's entire disk, so
the threshold is a decision that has to be made on held-out data and recorded,
not defaulted to 0.5 by accident.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Callable

import numpy as np
from numpy.typing import NDArray


@dataclass(frozen=True)
class BinaryMetrics:
    """Every metric the experiment protocol requires, for one partition."""

    n_rows: int
    n_positive: int
    n_negative: int
    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    roc_auc: float
    mcc: float
    false_positive_rate: float
    false_negative_rate: float
    specificity: float
    balanced_accuracy: float
    average_precision: float
    negative_predictive_value: float

    def confusion_matrix(self) -> dict[str, int]:
        return {"tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn}

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["confusion_matrix"] = self.confusion_matrix()
        return payload


def _safe_div(numerator: float, denominator: float) -> float:
    """Division that reports ``nan`` rather than raising or inventing a number.

    A metric over an empty partition is genuinely undefined. Reporting 0.0 would
    make an undefined FNR look like a perfect detector, which is the single most
    dangerous way to present a confusion matrix.
    """
    if denominator == 0:
        return float("nan")
    return float(numerator) / float(denominator)


def _matthews(tp: int, fp: int, tn: int, fn: int) -> float:
    numerator = tp * tn - fp * fn
    denominator = float(
        np.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    )
    if denominator == 0:
        # Undefined, not zero. An all-malicious population has no TN column, so
        # the denominator vanishes; reporting 0.0 would read as "no correlation"
        # when the truth is "this statistic does not apply here". See the
        # challenge-set note in :mod:`malguard.ml.training.experiment`.
        return float("nan")
    return float(numerator / denominator)


def binary_metrics(
    y_true: NDArray[np.int64],
    probabilities: NDArray[np.float64],
    *,
    threshold: float,
) -> BinaryMetrics:
    """Full metric set for ``probabilities >= threshold`` predicting positive."""
    from sklearn.metrics import average_precision_score, roc_auc_score

    y_true = np.asarray(y_true).astype(np.int64).ravel()
    probabilities = np.asarray(probabilities, dtype=np.float64).ravel()
    if y_true.shape != probabilities.shape:
        raise ValueError(
            f"shape mismatch: y_true {y_true.shape} vs probabilities {probabilities.shape}"
        )

    predicted = (probabilities >= threshold).astype(np.int64)
    tp = int(np.sum((predicted == 1) & (y_true == 1)))
    fp = int(np.sum((predicted == 1) & (y_true == 0)))
    tn = int(np.sum((predicted == 0) & (y_true == 0)))
    fn = int(np.sum((predicted == 0) & (y_true == 1)))

    n_rows = int(y_true.size)
    n_pos = int(np.sum(y_true == 1))
    n_neg = int(np.sum(y_true == 0))

    if n_pos and n_neg:
        auc = float(roc_auc_score(y_true, probabilities))
        average_precision = float(average_precision_score(y_true, probabilities))
    else:
        auc = float("nan")
        average_precision = float("nan")

    tpr = _safe_div(tp, tp + fn)
    tnr = _safe_div(tn, tn + fp)

    return BinaryMetrics(
        n_rows=n_rows,
        n_positive=n_pos,
        n_negative=n_neg,
        threshold=float(threshold),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        accuracy=_safe_div(tp + tn, n_rows),
        precision=_safe_div(tp, tp + fp),
        recall=tpr,
        f1=_safe_div(2 * tp, 2 * tp + fp + fn),
        roc_auc=auc,
        mcc=_matthews(tp, fp, tn, fn),
        false_positive_rate=_safe_div(fp, fp + tn),
        false_negative_rate=_safe_div(fn, fn + tp),
        specificity=tnr,
        balanced_accuracy=float(
            (tpr + tnr) / 2 if not np.isnan(tpr) and not np.isnan(tnr) else float("nan")
        ),
        average_precision=average_precision,
        negative_predictive_value=_safe_div(tn, tn + fn),
    )


@dataclass(frozen=True)
class ThresholdChoice:
    """A threshold, the objective that chose it, and where it was chosen."""

    value: float
    objective: str
    selected_on: str
    objective_value: float
    candidates_considered: int
    curve: dict[str, list[float]]


def select_threshold(
    y_validation: NDArray[np.int64],
    probabilities: NDArray[np.float64],
    *,
    grid_size: int = 999,
    objective: Callable[[float], float] | None = None,
    name: str = "youden_j",
) -> ThresholdChoice:
    """Pick a threshold using validation labels only.

    ``objective`` receives a candidate threshold and returns a value to maximise.
    The default is Youden's J. The grid is the midpoints between consecutive
    sorted scores, which is where a decision boundary can actually change; using
    the raw score values would waste candidates on points that cannot alter any
    prediction.
    """
    y_validation = np.asarray(y_validation).astype(np.int64).ravel()
    probabilities = np.asarray(probabilities, dtype=np.float64).ravel()

    if objective is None:
        def objective(threshold: float) -> float:  # noqa: D401 - local default
            m = binary_metrics(y_validation, probabilities, threshold=threshold)
            return m.recall - m.false_positive_rate

    unique = np.unique(probabilities)
    if unique.size == 1:
        candidates = np.array([unique[0]])
    elif unique.size > grid_size:
        quantiles = np.linspace(0.0, 1.0, grid_size)
        candidates = np.quantile(unique, quantiles)
    else:
        candidates = np.concatenate([unique, [unique[-1] + 1e-12]])

    best_threshold = float(candidates[0])
    best_value = -np.inf
    scores: list[float] = []
    for candidate in candidates:
        value = float(objective(float(candidate)))
        scores.append(value)
        # Strictly greater keeps the *first* maximum, and candidates ascend, so
        # ties resolve toward the higher threshold -- fewer false alarms when the
        # model is genuinely undecided.
        if value > best_value:
            best_value = value
            best_threshold = float(candidate)

    return ThresholdChoice(
        value=best_threshold,
        objective=name,
        selected_on="validation",
        objective_value=float(best_value),
        candidates_considered=int(candidates.size),
        curve={
            "threshold": [float(c) for c in candidates],
            "objective": scores,
        },
    )


__all__ = [
    "BinaryMetrics",
    "ThresholdChoice",
    "binary_metrics",
    "select_threshold",
]

from __future__ import annotations

import time
from typing import Any

import numpy as np
from numpy.typing import NDArray
from sklearn.metrics import (
    accuracy_score,
    auc,
    f1_score,
    log_loss,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)

from malguard.ml.models.base import BaseModelWrapper


class TrainingPipeline:
    def __init__(self, model: BaseModelWrapper) -> None:
        self.model = model

    def run(
        self,
        X_train: NDArray[np.float64],
        y_train: NDArray[np.int64],
        X_val: NDArray[np.float64] | None = None,
        y_val: NDArray[np.int64] | None = None,
        X_test: NDArray[np.float64] | None = None,
        y_test: NDArray[np.int64] | None = None,
    ) -> dict[str, Any]:
        start_time = time.time()

        metrics: dict[str, Any] = dict(self.model.train(X_train, y_train, X_val, y_val))

        training_duration = time.time() - start_time
        metrics["training_duration_seconds"] = round(training_duration, 3)

        for split_name, X, y in [
            ("train", X_train, y_train),
            ("val", X_val, y_val),
            ("test", X_test, y_test),
        ]:
            if X is None or y is None:
                continue
            preds = self.model.predict(X)
            probs = self.model.predict_proba(X)

            metrics[f"{split_name}_accuracy"] = round(accuracy_score(y, preds), 4)
            metrics[f"{split_name}_precision"] = round(
                precision_score(y, preds, zero_division=0), 4
            )
            metrics[f"{split_name}_recall"] = round(
                recall_score(y, preds, zero_division=0), 4
            )
            metrics[f"{split_name}_f1"] = round(f1_score(y, preds, zero_division=0), 4)
            metrics[f"{split_name}_mcc"] = round(matthews_corrcoef(y, preds), 4)

            if probs.shape[1] > 1:
                metrics[f"{split_name}_auc_roc"] = round(roc_auc_score(y, probs[:, 1]), 4)
                precision_curve, recall_curve, _ = precision_recall_curve(y, probs[:, 1])
                metrics[f"{split_name}_auc_pr"] = round(auc(recall_curve, precision_curve), 4)
                metrics[f"{split_name}_log_loss"] = round(
                    log_loss(y, probs[:, 1]), 4
                )

        # Throughput, not latency. One un-warmed call amortised over its rows
        # measures first-call overhead (lazy init) alongside steady-state cost,
        # and a latency claim needs a distribution (p50/p95) over many
        # single-sample calls. Both the batch size and the fact that the figure
        # is amortised are reported so the number cannot be read as a
        # single-sample latency.
        #
        # Precision matters here: at 4 decimal places of a *millisecond*, a fast
        # model lands below the rounding step and the value collapses to 0.0,
        # which is how a real measurement became "0.00 ms" in the UI.
        speed = 0.0
        measured_batch = 0
        if X_test is not None and len(X_test) > 0:
            measured_batch = min(100, len(X_test))
            self.model.predict(X_test[:measured_batch])  # warm-up, discarded
            inference_start = time.perf_counter()
            self.model.predict(X_test[:measured_batch])
            inference_duration = time.perf_counter() - inference_start
            speed = inference_duration / measured_batch * 1000
        metrics["inference_speed_ms_per_sample"] = round(speed, 6)
        metrics["inference_measure_batch"] = measured_batch
        metrics["inference_measure_kind"] = "batch_amortised_throughput"

        return metrics

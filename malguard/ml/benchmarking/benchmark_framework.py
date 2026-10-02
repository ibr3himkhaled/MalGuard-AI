from __future__ import annotations

import time

import numpy as np
from numpy.typing import NDArray
from sklearn.model_selection import StratifiedKFold

from malguard.common.types import BenchmarkResult
from malguard.ml.models.base import BaseModelWrapper
from malguard.ml.training.pipeline import TrainingPipeline


class BenchmarkFramework:
    def __init__(self, n_folds: int = 5) -> None:
        self.n_folds = n_folds

    def run(
        self,
        model: BaseModelWrapper,
        model_name: str,
        model_version: str,
        X_train: NDArray[np.float64],
        y_train: NDArray[np.int64],
        X_test: NDArray[np.float64] | None = None,
        y_test: NDArray[np.int64] | None = None,
        dataset_name: str = "",
        dataset_version: str = "",
    ) -> BenchmarkResult:
        start_time = time.time()
        pipeline = TrainingPipeline(model)

        cv_scores = self._cross_validate(model, X_train, y_train)
        training_duration = time.time() - start_time

        # Keyword arguments are load-bearing here. ``TrainingPipeline.run`` takes
        # (X_train, y_train, X_val, y_val, X_test, y_test); the previous
        # positional call ``pipeline.run(X_train, y_train, X_test, y_test)`` bound
        # the test split to X_val/y_val and left X_test None, which meant no
        # test_* metrics were ever emitted, the test split was used as the
        # validation set during training, and inference speed was always 0.0.
        metrics = pipeline.run(
            X_train=X_train,
            y_train=y_train,
            X_test=X_test,
            y_test=y_test,
        )

        inference_speed = metrics.pop("inference_speed_ms_per_sample", 0.0)
        metrics["cv_mean_accuracy"] = round(float(np.mean(cv_scores["accuracy"])), 4)
        metrics["cv_std_accuracy"] = round(float(np.std(cv_scores["accuracy"])), 4)
        metrics["cv_mean_f1"] = round(float(np.mean(cv_scores["f1"])), 4)
        metrics["cv_std_f1"] = round(float(np.std(cv_scores["f1"])), 4)

        return BenchmarkResult(
            dataset_name=dataset_name,
            dataset_version=dataset_version,
            model_name=model_name,
            model_version=model_version,
            metrics=metrics,
            cv_scores=cv_scores,
            training_duration=round(training_duration, 3),
            inference_speed=inference_speed,
            rank=0,
            is_best=False,
        )

    def _cross_validate(
        self,
        model: BaseModelWrapper,
        X: NDArray[np.float64],
        y: NDArray[np.int64],
    ) -> dict[str, list[float]]:
        from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

        skf = StratifiedKFold(n_splits=self.n_folds, shuffle=True, random_state=42)
        scores: dict[str, list[float]] = {
            "accuracy": [],
            "precision": [],
            "recall": [],
            "f1": [],
        }

        for train_idx, val_idx in skf.split(X, y):
            X_fold_train, X_fold_val = X[train_idx], X[val_idx]
            y_fold_train, y_fold_val = y[train_idx], y[val_idx]

            fold_model = model.__class__()
            fold_model.train(X_fold_train, y_fold_train)

            preds = fold_model.predict(X_fold_val)
            scores["accuracy"].append(float(accuracy_score(y_fold_val, preds)))
            scores["precision"].append(float(precision_score(y_fold_val, preds, zero_division=0)))
            scores["recall"].append(float(recall_score(y_fold_val, preds, zero_division=0)))
            scores["f1"].append(float(f1_score(y_fold_val, preds, zero_division=0)))

        return scores

    @staticmethod
    def rank_results(results: list[BenchmarkResult]) -> list[BenchmarkResult]:
        sorted_results = sorted(
            results, key=lambda r: r.metrics.get("val_f1", 0), reverse=True
        )
        for i, result in enumerate(sorted_results):
            result.rank = i + 1
            result.is_best = i == 0
        return sorted_results

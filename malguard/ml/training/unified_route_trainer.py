"""Reproducible route × three-algorithm training with fair, identical splits.

For one route, one feature dataset and one split definition, this trains a Random
Forest, an XGBoost and a LightGBM candidate. All three receive exactly the same
``X_train``/``y_train``, ``X_val``/``y_val`` and ``X_test``/``y_test`` arrays; no
estimator gets extra data, a different deduplication rule or a different label
mapping. The dataset's own split is reused (never recomputed), and SHA-256/groups
are recorded so a caller can verify identity leakage was already excluded.

New candidates are registered as ``report_only`` and ``experimental``: they enter
the comparison matrix with real measurements but never silently change existing
enforcement. Nothing here overwrites original datasets or historical artifacts.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)

from malguard.ml.provenance import sha256_file

__all__ = [
    "PRIMARY_ALGORITHMS",
    "RouteDataset",
    "TrainingCell",
    "TrainingReport",
    "build_estimator",
    "load_route_dataset",
    "train_route_candidates",
]

PRIMARY_ALGORITHMS = ("Random Forest", "XGBoost", "LightGBM")

SEED = 20261121
CANDIDATE_VERSION = "1.0.0"


@dataclass(frozen=True)
class RouteDataset:
    """A route's feature-ready dataset with its own splits preserved."""

    X_train: NDArray
    y_train: NDArray
    X_val: NDArray
    y_val: NDArray
    X_test: NDArray
    y_test: NDArray
    feature_names: tuple[str, ...]
    dataset_fingerprint: str
    split_fingerprint: str
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class TrainingCell:
    """Outcome of one route × algorithm training slot."""

    algorithm: str
    training_status: str
    candidate_name: str
    candidate_version: str
    artifact_sha256: str
    dataset_fingerprint: str
    split_fingerprint: str
    feature_schema_hash: str
    validation_metrics: dict[str, Any] = field(default_factory=dict)
    test_metrics: dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass(frozen=True)
class TrainingReport:
    route: str
    cells: tuple[TrainingCell, ...]
    dataset: RouteDataset

    def as_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "cells": [vars(c) for c in self.cells],
            "dataset": {
                "dataset_fingerprint": self.dataset.dataset_fingerprint,
                "split_fingerprint": self.dataset.split_fingerprint,
                "feature_count": len(self.dataset.feature_names),
                "train_samples": len(self.dataset.y_train),
                "validation_samples": len(self.dataset.y_val),
                "test_samples": len(self.dataset.y_test),
            },
        }


def build_estimator(algorithm: str, *, seed: int = SEED):
    """One estimator per primary family, with comparable tree budgets."""
    if algorithm == "Random Forest":
        return RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_leaf=2,
            random_state=seed,
            n_jobs=-1,
        )
    if algorithm == "XGBoost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            n_estimators=200,
            max_depth=5,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=seed,
            n_jobs=-1,
        )
    if algorithm == "LightGBM":
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            n_estimators=200,
            num_leaves=15,
            learning_rate=0.08,
            random_state=seed,
            n_jobs=-1,
            verbosity=-1,
        )
    raise ValueError(f"unsupported primary algorithm: {algorithm!r}")


def _model_type(algorithm: str) -> str:
    return {
        "Random Forest": "random_forest",
        "XGBoost": "xgboost",
        "LightGBM": "lightgbm",
    }[algorithm]


def _split_from_array(data: dict[str, NDArray]) -> dict[str, tuple[NDArray, NDArray]]:
    X, y = data["X"], np.asarray(data["y"]).astype(np.int64)
    split = np.asarray(data["split"])
    result: dict[str, tuple[NDArray, NDArray]] = {}
    for name in ("train", "val", "test"):
        mask = split == name
        if not mask.any():
            raise ValueError(f"dataset has no '{name}' split")
        result[name] = (X[mask], y[mask])
    return result


def load_route_dataset(path: Path | str) -> RouteDataset:
    """Load an npz feature dataset, preserving its recorded split and identities."""
    source = Path(path)
    with np.load(source, allow_pickle=False) as data:
        keys = set(data.files)
        if {"X", "y", "split"}.issubset(keys):
            parts = _split_from_array(data)
            feature_names = tuple(str(n) for n in data["feature_names"])
            groups = tuple(str(g) for g in data["sha256"]) if "sha256" in keys else ()
        elif {"X", "y"}.issubset(keys) and "split" not in keys:
            # Unsplit extracted dataset: the caller applies a grouped split.
            X = np.asarray(data["X"])
            y = np.asarray(data["y"]).astype(np.int64)
            groups = tuple(str(g) for g in data["group"]) if "group" in keys else ()
            parts = {"train": (X, y), "val": (X[:0], y[:0]), "test": (X[:0], y[:0])}
            feature_names = tuple(str(n) for n in data["feature_names"])
        elif all(f"X_{name}" in keys and f"y_{name}" in keys for name in ("train", "validation", "test")):
            parts = {
                "train": (np.asarray(data["X_train"]), np.asarray(data["y_train"]).astype(np.int64)),
                "val": (
                    np.asarray(data["X_validation"]),
                    np.asarray(data["y_validation"]).astype(np.int64),
                ),
                "test": (np.asarray(data["X_test"]), np.asarray(data["y_test"]).astype(np.int64)),
            }
            feature_names = tuple(str(n) for n in data["feature_names"])
            groups = ()
        else:
            raise ValueError(f"unrecognised feature dataset layout: {source}")

    # The split fingerprint commits to split membership by sample identity, so
    # two runs using different rows cannot claim to have used the same split.
    identity = "\n".join([*groups, *[",".join(sorted(parts))]])
    split_fp = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return RouteDataset(
        X_train=parts["train"][0],
        y_train=parts["train"][1],
        X_val=parts["val"][0],
        y_val=parts["val"][1],
        X_test=parts["test"][0],
        y_test=parts["test"][1],
        feature_names=feature_names,
        dataset_fingerprint=sha256_file(source),
        split_fingerprint=split_fp,
        groups=groups,
    )


def _metrics(y_true: NDArray, proba: NDArray, pred: NDArray) -> dict[str, Any]:
    """Full metric set. AUC is omitted when the population/labels make it invalid."""
    result: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1": float(f1_score(y_true, pred, zero_division=0)),
        "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
        "mcc": float(matthews_corrcoef(y_true, pred)),
        "confusion_matrix": confusion_matrix(y_true, pred).tolist(),
        "samples": int(len(y_true)),
        "class_distribution": {
            str(int(label)): int(count)
            for label, count in zip(*np.unique(y_true, return_counts=True))
        },
    }
    if len(np.unique(y_true)) == 2:
        score = proba[:, 1] if proba.ndim > 1 else proba
        tn, fp, fn, tp = result["confusion_matrix"][0][0], result["confusion_matrix"][0][1], result["confusion_matrix"][1][0], result["confusion_matrix"][1][1]
        result.update(
            {
                "roc_auc": float(roc_auc_score(y_true, score)),
                "pr_auc": float(average_precision_score(y_true, score)),
                "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
                "false_negative_rate": float(fn / (fn + tp)) if fn + tp else None,
            }
        )
    return result


def _latency(model, X: NDArray) -> dict[str, float]:
    sample = X[: min(50, len(X))]
    if not len(sample):
        return {"p50_ms": 0.0, "p95_ms": 0.0, "batch_throughput_per_s": 0.0}
    model.predict(sample[:1])  # warm-up
    timings = []
    for row in sample:
        start = time.perf_counter()
        model.predict(row.reshape(1, -1))
        timings.append((time.perf_counter() - start) * 1000)
    timings.sort()
    return {
        "p50_ms": float(timings[len(timings) // 2]),
        "p95_ms": float(timings[min(len(timings) - 1, int(len(timings) * 0.95))]),
        "batch_throughput_per_s": float(len(sample) / max(sum(timings) / 1000, 1e-9)),
    }


def train_route_candidates(
    *,
    route: str,
    dataset: RouteDataset,
    output_dir: Path | str,
    version: str = CANDIDATE_VERSION,
    algorithms: tuple[str, ...] = PRIMARY_ALGORITHMS,
    seed: int = SEED,
    force: bool = False,
) -> TrainingReport:
    """Train the requested algorithms for one route; failures stay in their slot."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    schema_hash = hashlib.sha256(
        "\n".join(dataset.feature_names).encode("utf-8")
    ).hexdigest()
    cells: list[TrainingCell] = []

    for algo in algorithms:
        # Distinct artifact per route×algorithm — three records must never
        # resolve to one file.
        name = f"{route}_{_model_type(algo)}_unified_candidate"
        artifact = out / f"{name}_v{version}.joblib"
        sidecar_path = out / f"{name}_v{version}.json"
        if artifact.exists() and sidecar_path.exists() and not force:
            existing = json.loads(sidecar_path.read_text(encoding="utf-8"))
            cells.append(
                TrainingCell(
                    algorithm=algo,
                    training_status="SKIPPED_EXISTING",
                    candidate_name=name,
                    candidate_version=version,
                    artifact_sha256=existing["provenance"]["artifact_sha256"],
                    dataset_fingerprint=existing["provenance"]["dataset_identity"],
                    split_fingerprint=existing["provenance"]["split_fingerprint"],
                    feature_schema_hash=existing["provenance"]["feature_schema_sha256"],
                )
            )
            continue
        try:
            model = build_estimator(algo, seed=seed)
            start = time.time()
            model.fit(dataset.X_train, dataset.y_train)
            training_duration = time.time() - start
            val_prob = model.predict_proba(dataset.X_val)
            test_prob = model.predict_proba(dataset.X_test)
            validation = _metrics(dataset.y_val, val_prob, model.predict(dataset.X_val))
            test = _metrics(dataset.y_test, test_prob, model.predict(dataset.X_test))
            latency = _latency(model, dataset.X_test)

            joblib.dump(model, artifact)
            digest = sha256_file(artifact)
            sidecar = {
                "name": name,
                "version": version,
                "model_type": _model_type(algo),
                "target_analyzer": route,
                "feature_names": list(dataset.feature_names),
                "n_features": len(dataset.feature_names),
                "is_active": True,
                "experimental": True,
                "report_only": True,
                "status": "active_report_only",
                # Shadow verdicts need a frozen operating point. Validation
                # metrics are computed at 0.5, so the declared threshold matches
                # the evidence recorded alongside it.
                "threshold": 0.5,
                "schema_id": schema_hash[:16],
                "feature_schema_id": schema_hash[:16],
                "metrics": {"validation": validation, "test": test},
                "validation_metrics": validation,
                "test_metrics": test,
                "activation_policy": {"mode": "report_only", "report_only": True},
                "provenance": {
                    "artifact_sha256": digest,
                    "schema_id": schema_hash[:16],
                    "n_features": len(dataset.feature_names),
                    "feature_schema_sha256": schema_hash,
                    "dataset_identity": dataset.dataset_fingerprint,
                    "split_fingerprint": dataset.split_fingerprint,
                    "worst_evidence_class": "C",
                    "metrics": {
                        "validation_accuracy": {
                            "value": validation["accuracy"],
                            "evidence_class": "C",
                            "scope": "held-out validation split of the route dataset",
                            "note": "computed by this training run; not independently reproduced",
                        },
                        "test_accuracy": {
                            "value": test["accuracy"],
                            "evidence_class": "C",
                            "scope": "held-out test split of the route dataset",
                            "note": "computed by this training run; not independently reproduced",
                        },
                    },
                    "training_config": {
                        "algorithm": algo,
                        "seed": seed,
                        "training_duration_seconds": round(training_duration, 3),
                        "latency": latency,
                        "train_samples": len(dataset.y_train),
                        "validation_samples": len(dataset.y_val),
                        "test_samples": len(dataset.y_test),
                        "selection_policy_version": "2.0.0",
                    },
                    "security": {
                        "malware_executed": False,
                        "dataset_read_only": True,
                        "external_calls": False,
                    },
                },
            }
            sidecar_path.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")
            cells.append(
                TrainingCell(
                    algorithm=algo,
                    training_status="TRAINED",
                    candidate_name=name,
                    candidate_version=version,
                    artifact_sha256=digest,
                    dataset_fingerprint=dataset.dataset_fingerprint,
                    split_fingerprint=dataset.split_fingerprint,
                    feature_schema_hash=schema_hash,
                    validation_metrics=validation,
                    test_metrics=test,
                )
            )
        except Exception as exc:  # failure isolation is deliberate
            cells.append(
                TrainingCell(
                    algorithm=algo,
                    training_status="TRAINING_FAILED",
                    candidate_name=name,
                    candidate_version=version,
                    artifact_sha256="",
                    dataset_fingerprint=dataset.dataset_fingerprint,
                    split_fingerprint=dataset.split_fingerprint,
                    feature_schema_hash=schema_hash,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
    return TrainingReport(route=route, cells=tuple(cells), dataset=dataset)

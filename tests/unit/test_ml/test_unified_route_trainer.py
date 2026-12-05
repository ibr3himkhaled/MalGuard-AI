"""Route-specific three-algorithm trainer — fairness, artifacts, failure isolation."""

from __future__ import annotations

import json

import numpy as np
import pytest

from malguard.ml.training.unified_route_trainer import (
    PRIMARY_ALGORITHMS,
    build_estimator,
    load_route_dataset,
    train_route_candidates,
)


def _write_dataset(path, *, n=90, features=6):
    rng = np.random.default_rng(7)
    X = rng.normal(size=(n, features))
    y = np.array([0, 1] * (n // 2), dtype=np.int64)
    split = np.array(
        ["train"] * int(n * 0.6) + ["val"] * int(n * 0.2) + ["test"] * (n - int(n * 0.6) - int(n * 0.2))
    )
    sha256 = np.array([f"{i:064x}" for i in range(n)])
    np.savez(
        path,
        X=X,
        y=y,
        split=split,
        sha256=sha256,
        feature_names=np.array([f"f{i}" for i in range(features)]),
    )
    return path


@pytest.fixture
def dataset_path(tmp_path):
    return _write_dataset(tmp_path / "demo_features.npz")


def test_all_three_estimators_are_available():
    for algo in PRIMARY_ALGORITHMS:
        assert build_estimator(algo, seed=42) is not None


def test_trainer_creates_one_artifact_per_primary_algorithm(tmp_path, dataset_path):
    report = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    for algo in PRIMARY_ALGORITHMS:
        cell = next(c for c in report.cells if c.algorithm == algo)
        assert cell.artifact_sha256
        assert (tmp_path / "models" / f"{cell.candidate_name}_v{cell.candidate_version}.joblib").exists()
        assert (tmp_path / "models" / f"{cell.candidate_name}_v{cell.candidate_version}.json").exists()


def test_all_algorithms_share_the_same_split_fingerprint(tmp_path, dataset_path):
    report = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    assert len({c.split_fingerprint for c in report.cells}) == 1
    assert len({c.dataset_fingerprint for c in report.cells}) == 1


def test_sidecars_record_validation_and_test_metrics(tmp_path, dataset_path):
    report = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    for cell in report.cells:
        path = tmp_path / "models" / f"{cell.candidate_name}_v{cell.candidate_version}.json"
        sidecar = json.loads(path.read_text(encoding="utf-8"))
        assert sidecar["metrics"]["validation"]
        assert sidecar["metrics"]["test"]
        assert sidecar["provenance"]["artifact_sha256"] == cell.artifact_sha256
        assert sidecar["provenance"]["split_fingerprint"] == cell.split_fingerprint


def test_artifacts_reload_and_predict(tmp_path, dataset_path):
    import joblib

    report = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    for cell in report.cells:
        artifact = tmp_path / "models" / f"{cell.candidate_name}_v{cell.candidate_version}.joblib"
        model = joblib.load(artifact)
        assert model.predict(np.zeros((1, 6))).shape == (1,)


def test_one_algorithm_failure_does_not_block_others(tmp_path, dataset_path, monkeypatch):
    import malguard.ml.training.unified_route_trainer as trainer

    original = trainer.build_estimator

    def failing(algo, *, seed):
        if algo == "XGBoost":
            raise RuntimeError("synthetic xgboost failure")
        return original(algo, seed=seed)

    monkeypatch.setattr(trainer, "build_estimator", failing)
    report = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    states = {c.algorithm: c.training_status for c in report.cells}
    assert states["XGBoost"] == "TRAINING_FAILED"
    assert states["Random Forest"] == "TRAINED"
    assert states["LightGBM"] == "TRAINED"


def test_resume_skips_existing_candidates(tmp_path, dataset_path):
    first = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    second = train_route_candidates(
        route="demo_route",
        dataset=load_route_dataset(dataset_path),
        output_dir=tmp_path / "models",
        version="0.1.0",
    )
    assert all(c.training_status == "SKIPPED_EXISTING" for c in second.cells)
    assert {c.artifact_sha256 for c in first.cells} == {
        c.artifact_sha256 for c in second.cells
    }

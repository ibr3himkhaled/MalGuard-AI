"""Focused tests for PSI-based drift detection.

The production Win64 sidecar carries no ``provenance.drift_reference`` (neither
does any other shipped sidecar), so drift detection is disabled for the live
deployment. These tests therefore exercise the framework with a synthetic
sidecar in a temporary directory. They never write to ``models/`` or
``experiments/`` and never claim that a production reference exists.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from config.settings import settings as app_settings
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.monitoring import drift
from malguard.monitoring.drift import DriftDetector, StreamingStats

REFERENCE_FEATURE = {
    "count": 500,
    "mean": 0.0,
    "variance": 1.0,
    "std": 1.0,
}
REFERENCE_SCORE = {
    "count": 500,
    "mean": 0.2,
    "variance": 1.0,
    "std": 1.0,
}
_UNSET = object()


def _write_sidecar(
    tmp_path: Path,
    *,
    drift_reference=_UNSET,
    name: str = "drift_model",
    version: str = "1.0",
    is_active: bool = False,
) -> Path:
    provenance = {"artifact_sha256": "0" * 64, "n_features": 1}
    if drift_reference is not _UNSET:
        provenance["drift_reference"] = drift_reference
    payload = {
        "name": name,
        "version": version,
        "model_type": "test",
        "target_analyzer": "pe",
        "feature_names": ["f1"],
        "is_active": is_active,
        "provenance": provenance,
    }
    path = tmp_path / f"{name}_v{version}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _features_reference() -> dict:
    return {"features": {"f1": REFERENCE_FEATURE}}


def _registry(tmp_path: Path) -> ModelRegistry:
    return ModelRegistry(tmp_path, production=False, create=False)


def test_streaming_stats_round_trip_is_aggregate_only() -> None:
    stats = StreamingStats()
    stats.update_batch([1.0, 2.0, 3.0])
    restored = StreamingStats.from_dict(stats.to_dict())

    assert restored.count == 3
    assert restored.mean == pytest.approx(2.0)
    assert restored.variance == pytest.approx(1.0)
    assert set(restored.to_dict()) == {"count", "mean", "variance", "std"}


def test_matching_distribution_reports_no_drift(tmp_path: Path) -> None:
    _write_sidecar(tmp_path, drift_reference=_features_reference())
    detector = DriftDetector("drift_model", "1.0", _registry(tmp_path))
    values = np.random.default_rng(7).normal(0.0, 1.0, 200)

    for value in values:
        detector.observe_feature("f1", float(value))

    assert detector.check_drift() == []
    assert detector.get_status()["reference_loaded"] is True


def test_shifted_distribution_reports_alert(tmp_path: Path) -> None:
    _write_sidecar(tmp_path, drift_reference=_features_reference())
    detector = DriftDetector("drift_model", "1.0", _registry(tmp_path))
    values = np.random.default_rng(11).normal(1.2, 1.0, 200)

    for value in values:
        detector.observe_feature("f1", float(value))

    results = detector.check_drift()

    assert len(results) == 1
    result = results[0]
    assert result.feature_name == "f1"
    assert result.drift_level == "alert"
    assert result.psi_value > drift.DEFAULT_PSI_ALERT
    assert result.sample_count == 200


def test_insufficient_samples_suppresses_drift_until_forced(tmp_path: Path) -> None:
    _write_sidecar(tmp_path, drift_reference=_features_reference())
    detector = DriftDetector("drift_model", "1.0", _registry(tmp_path), min_samples=100)
    values = np.random.default_rng(13).normal(1.2, 1.0, 50)

    for value in values:
        detector.observe_feature("f1", float(value))

    assert detector.check_drift() == []
    assert detector.get_status()["recent_drift"] == []

    forced = detector.check_drift(force=True)
    assert len(forced) == 1
    assert forced[0].sample_count == 50


def test_prediction_score_drift_is_reported(tmp_path: Path) -> None:
    _write_sidecar(
        tmp_path,
        drift_reference={"prediction_score": REFERENCE_SCORE},
    )
    detector = DriftDetector("drift_model", "1.0", _registry(tmp_path))

    for _ in range(200):
        detector.observe_prediction_score(2.0)

    results = detector.check_drift()

    assert [r.feature_name for r in results] == ["prediction_score"]
    assert results[0].drift_level == "alert"


def test_missing_reference_disables_drift_instead_of_inventing_a_baseline(
    tmp_path: Path,
) -> None:
    _write_sidecar(tmp_path, drift_reference=_UNSET)
    detector = DriftDetector("drift_model", "1.0", _registry(tmp_path))

    for _ in range(200):
        detector.observe_feature("f1", 5.0)

    assert detector.check_drift() == []
    status = detector.get_status()
    assert status["reference_loaded"] is False
    assert status["recent_drift"] == []


def test_status_reports_aggregate_statistics_only_and_leaves_model_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sidecar = _write_sidecar(tmp_path, drift_reference=_features_reference(), is_active=False)
    original_bytes = sidecar.read_bytes()
    original_sha = hashlib.sha256(original_bytes).hexdigest()
    files_before = {path.name for path in tmp_path.iterdir()}

    registry = _registry(tmp_path)

    def must_not_load(*args, **kwargs):
        raise AssertionError("drift detection must not deserialize a model artifact")

    monkeypatch.setattr(registry, "load", must_not_load)

    detector = DriftDetector("drift_model", "1.0", registry)
    sentinel = 987654.321
    detector.observe_feature("f1", sentinel)
    for value in np.random.default_rng(17).normal(1.2, 1.0, 200):
        detector.observe_feature("f1", float(value))

    results = detector.check_drift()
    serialised = json.dumps(detector.get_status(), sort_keys=True) + json.dumps(
        [r.to_dict() for r in results], sort_keys=True
    )

    # Aggregate statistics only: the raw observation is not retained anywhere
    # the detector exposes, and no raw-vector key exists.
    assert str(sentinel) not in serialised

    forbidden = {
        "features",
        "feature_values",
        "feature_vector",
        "raw_features",
        "observations",
        "samples",
        "values",
    }

    def all_keys(value):
        if isinstance(value, dict):
            for key, child in value.items():
                yield key
                yield from all_keys(child)
        elif isinstance(value, list):
            for child in value:
                yield from all_keys(child)

    assert forbidden.isdisjoint(set(all_keys(detector.get_status())))
    assert forbidden.isdisjoint(set(all_keys([r.to_dict() for r in results])))

    # Drift observation is read-only with respect to the deployment.
    assert sidecar.read_bytes() == original_bytes
    assert hashlib.sha256(sidecar.read_bytes()).hexdigest() == original_sha
    assert json.loads(sidecar.read_text(encoding="utf-8"))["is_active"] is False
    assert {path.name for path in tmp_path.iterdir()} == files_before


def test_check_model_drift_calls_the_detector_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0

    class FakeDetector:
        def check_drift(self):
            nonlocal calls
            calls += 1
            return []

    monkeypatch.setattr(app_settings, "model_dir", str(tmp_path))
    monkeypatch.setattr(drift, "_detectors", {"drift_model:1.0": FakeDetector()})

    assert drift.check_model_drift("drift_model", "1.0") == []
    assert calls == 1

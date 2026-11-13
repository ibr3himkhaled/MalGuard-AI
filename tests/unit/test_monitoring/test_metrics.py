"""Focused tests for the in-memory operational metrics collector.

These tests assert observable behaviour only: counters move when something is
recorded, failure counters distinguish the kind of failure, histograms bucket a
duration, the snapshot is aggregate-only, and a broken collector cannot break
the operation it is observing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from config.settings import settings as app_settings
from malguard.monitoring import metrics


@pytest.fixture(autouse=True)
def clean_metrics():
    """Every test starts and ends with a fresh collector."""
    metrics.reset_metrics()
    yield
    metrics.reset_metrics()


def test_analysis_counters_and_outcomes_are_recorded() -> None:
    metrics.record_analysis_request("pe")
    metrics.record_analysis_request("pe")
    metrics.record_analysis_request("pdf")
    metrics.record_analysis_completed(0.42)
    metrics.record_analysis_failed("worker_rejected")

    snapshot = metrics.get_metrics_snapshot()

    assert snapshot["analysis_requests"]["total"] == 3
    assert snapshot["analysis_requests"]["by_type"] == {"pe": 2, "pdf": 1}
    assert snapshot["analysis_outcomes"]["completed"] == 1
    assert snapshot["analysis_outcomes"]["failed"] == 1
    assert snapshot["analysis_outcomes"]["failed_by_kind"] == {"worker_rejected": 1}


def test_duration_histograms_bucket_observations() -> None:
    metrics.record_feature_extraction_duration(0.001)
    metrics.record_feature_extraction_duration(0.03)
    metrics.record_feature_extraction_duration(0.03)
    metrics.record_model_inference_duration(0.2, "win64_candidate", "0.3.0")

    snapshot = metrics.get_metrics_snapshot()

    extraction = snapshot["durations"]["feature_extraction_seconds"]
    assert extraction["le_0.001"] == 1
    assert extraction["le_0.050"] == 2
    inference = snapshot["durations"]["model_inference_seconds"]
    assert inference["le_0.250"] == 1
    # Recording an inference duration also records the model identity.
    assert snapshot["model_identity_used"] == {"win64_candidate:0.3.0": 1}


def test_failure_counters_distinguish_load_prediction_and_refresh() -> None:
    metrics.record_model_load_failure()
    metrics.record_model_load_failure()
    metrics.record_prediction_error("inference_unavailable")
    metrics.record_registry_refresh_failure()

    snapshot = metrics.get_metrics_snapshot()

    assert snapshot["model_failures"]["model_load_failures"] == 2
    assert snapshot["model_failures"]["registry_refresh_failures"] == 1
    assert snapshot["prediction_errors"]["total"] == 1
    assert snapshot["prediction_errors"]["by_type"] == {"inference_unavailable": 1}


def test_routing_counts_are_family_based_and_do_not_collide() -> None:
    metrics.record_routing("win64_candidate")
    metrics.record_routing("win32_candidate")
    metrics.record_routing("ember_elf_candidate")
    metrics.record_routing("xgboost_v1.0")
    metrics.record_routing("dotnet_candidate")
    metrics.record_routing("unknown")

    routing = metrics.get_metrics_snapshot()["routing"]

    assert routing == {
        "win64": 1,
        "win32": 1,
        "elf": 1,
        "universal": 1,
        "dotnet": 1,
        "unknown": 1,
    }


def test_refresh_generation_is_tracked() -> None:
    metrics.record_refresh_generation_change(4)
    metrics.record_refresh_generation_change(5)

    refresh = metrics.get_metrics_snapshot()["refresh"]

    assert refresh == {"generation_changes": 2, "current_generation": 5}


def test_snapshot_is_aggregate_only_and_contains_no_raw_input() -> None:
    sentinel = "RAW-FILE-CONTENT-9f4c1a"
    metrics.record_analysis_request("pe")
    metrics.record_analysis_completed(0.1)
    metrics.record_prediction_error("inference_unavailable")

    snapshot = metrics.get_metrics_snapshot()
    serialised = json.dumps(snapshot, sort_keys=True)

    assert sentinel not in serialised

    forbidden = {
        "features",
        "feature_values",
        "feature_vector",
        "file_name",
        "filename",
        "sha256",
        "content",
        "password",
        "token",
        "secret",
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

    assert forbidden.isdisjoint(set(all_keys(snapshot)))


def test_broken_collector_never_breaks_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Telemetry is secondary: an exception inside it is logged and swallowed."""

    def explode():
        raise RuntimeError("collector unavailable")

    logged: list[tuple] = []
    monkeypatch.setattr(metrics, "get_metrics_collector", explode)
    monkeypatch.setattr(
        metrics.logger,
        "exception",
        lambda *args, **kwargs: logged.append((args, kwargs)),
    )

    metrics.record_analysis_request("pe")
    metrics.record_model_load_failure()
    metrics.record_prediction_error("inference_unavailable")

    assert len(logged) == 3
    assert all("metrics recording failed" in entry[0][0] for entry in logged)


def test_refresh_models_records_success_and_advances_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from malguard.execution.executor import AnalysisExecutor
    from malguard.ml.model_refresh import read_generation

    generation_file = tmp_path / "model_refresh.gen"
    generation_file.write_text("7", encoding="utf-8")
    monkeypatch.setattr(app_settings, "refresh_generation_file", str(generation_file))

    executor = AnalysisExecutor(pool=object())
    try:
        executor.refresh_models()
    finally:
        executor._relay.shutdown(wait=False)

    assert read_generation() == 8
    snapshot = metrics.get_metrics_snapshot()
    assert snapshot["refresh"] == {"generation_changes": 1, "current_generation": 8}
    assert snapshot["model_failures"]["registry_refresh_failures"] == 0


def test_refresh_models_failure_is_visible_and_does_not_advance_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from malguard.execution.executor import AnalysisExecutor
    from malguard.ml.model_refresh import read_generation

    generation_file = tmp_path / "model_refresh.gen"
    generation_file.write_text("7", encoding="utf-8")
    monkeypatch.setattr(app_settings, "refresh_generation_file", str(generation_file))

    executor = AnalysisExecutor(pool=object())
    try:

        def fail() -> None:
            raise RuntimeError("registry unreadable")

        monkeypatch.setattr(executor.inference_service, "refresh", fail)
        with pytest.raises(RuntimeError, match="registry unreadable"):
            executor.refresh_models()
    finally:
        executor._relay.shutdown(wait=False)

    assert read_generation() == 7
    snapshot = metrics.get_metrics_snapshot()
    assert snapshot["model_failures"]["registry_refresh_failures"] == 1
    assert snapshot["refresh"] == {"generation_changes": 0, "current_generation": 0}

"""APK is a central route, not a special case bolted onto the executor.

These tests cover the discovery/selection contract with a synthetic verified
pair (always runs) and one real-artifact smoke test that skips when the
reviewed APK candidate is not staged on this machine.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import malguard.ml.model_selection as selection_module
from malguard.ml.apk_candidate import discover_apk_candidates
from malguard.ml.model_selection import ModelSelectionManager

SIDECAR = {
    "name": "apk_candidate",
    "version": "9.9.9",
    "model_type": "xgboost",
    "target_analyzer": "apk",
    "feature_names": ["permission:A", "permission:A", "api:B"],
    "n_features": 3,
    "is_active": True,
    "experimental": True,
    "threshold": 0.25,
    "train_years": [2019, 2020],
    "val_years": [2021],
    "test_years": [2022],
    "val_mcc": 0.9,
    "fdroid_fpr": 0.01,
    # Test evidence must never be read by selection.
    "test_metrics": {"mcc": 0.99, "recall": 0.99, "false_positive_rate": 0.0},
}


def _synthetic_pair(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    artifact = tmp_path / "apk_candidate_v9.9.9.joblib"
    artifact.write_bytes(b"not-a-real-booster")
    sidecar = tmp_path / "apk_candidate_v9.9.9.json"
    sidecar.write_text(json.dumps(SIDECAR), encoding="utf-8")

    import malguard.mobile.apk_model_loader as loader

    digests = {
        (
            hashlib.sha256(artifact.read_bytes()).hexdigest(),
            hashlib.sha256(sidecar.read_bytes()).hexdigest(),
        ): "synthetic"
    }
    monkeypatch.setattr(loader, "VERIFIED_ARTIFACT_PROFILES", digests)
    return artifact, sidecar


def test_discovery_derives_provenance_and_never_reads_test_metrics(
    tmp_path: Path, monkeypatch
) -> None:
    artifact, sidecar = _synthetic_pair(tmp_path, monkeypatch)
    found = discover_apk_candidates(tmp_path)

    assert len(found) == 1
    meta = found[0]
    assert meta["_artifact_path"] == str(artifact)
    assert meta["_artifact_sha256"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert meta["metrics"] == {"validation": {"mcc": 0.9, "false_positive_rate": 0.01}}
    assert meta["provenance"]["worst_evidence_class"] == "C"
    assert meta["provenance"]["n_features"] == 3
    assert meta["provenance"]["artifact_sha256"] == meta["_artifact_sha256"]
    assert "0.99" not in json.dumps(meta["provenance"])
    assert sidecar.is_file()


def test_unpinned_pair_is_ignored(tmp_path: Path, monkeypatch) -> None:
    _synthetic_pair(tmp_path, monkeypatch)
    import malguard.mobile.apk_model_loader as loader

    monkeypatch.setattr(loader, "VERIFIED_ARTIFACT_PROFILES", {})
    assert discover_apk_candidates(tmp_path) == []


def test_selection_is_provisional_and_resolves_the_discovered_artifact(
    tmp_path: Path, monkeypatch
) -> None:
    artifact, _sidecar = _synthetic_pair(tmp_path, monkeypatch)
    monkeypatch.setattr(selection_module, "load_manifest", lambda *a, **k: None)

    manager = ModelSelectionManager(tmp_path)
    result = manager.evaluate_candidates("apk")

    assert result.selection is not None
    assert result.selection.selected_candidate == "apk_candidate"
    assert result.selection.version == "9.9.9"
    assert result.selection.selection_tier == "provisional"
    assert result.selection.selection_status == "degraded"
    assert any(
        "recall" in failure for failure in result.selection.quality_gate_failures
    )
    # One candidate is a selection, not a contest: say so instead of calling
    # a single executable candidate a "winner among 1".
    assert "only executable same-route candidate" in result.selection.selection_reason
    assert "winner among 1" not in result.selection.selection_reason

    resolved = manager.resolve_for_inference("apk")
    assert resolved is not None
    assert resolved["model_name"] == "apk_candidate"
    assert resolved["artifact_path"] == str(artifact)
    assert resolved["artifact_sha256"] == hashlib.sha256(
        artifact.read_bytes()
    ).hexdigest()
    assert resolved["artifact_path"] == str(artifact)


def test_selection_survives_a_read_only_selection_store(
    tmp_path: Path, monkeypatch
) -> None:
    _synthetic_pair(tmp_path, monkeypatch)
    monkeypatch.setattr(selection_module, "load_manifest", lambda *a, **k: None)

    def _read_only(*_args, **_kwargs):
        raise PermissionError("models/ is mounted read-only")

    monkeypatch.setattr(selection_module.os, "replace", _read_only)

    manager = ModelSelectionManager(tmp_path)
    result = manager.evaluate_candidates("apk")

    assert result.selection is not None
    assert result.selection.selected_candidate == "apk_candidate"
    resolved = manager.resolve_for_inference("apk")
    assert resolved is not None and resolved["artifact_path"]


def test_worker_withholds_ml_without_a_selection(tmp_path: Path) -> None:
    from malguard.execution import worker
    from malguard.execution.contracts import AnalysisJob

    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"PK\x03\x04")
    job = AnalysisJob(
        analysis_id="exec-" + "a" * 32,
        storage_path=str(apk),
        file_name=apk.name,
        file_type="apk",
        sha256="0" * 64,
        file_size=4,
    )

    with pytest.raises(RuntimeError, match="no central APK inference selection"):
        worker._apk_result(job, apk)
    with pytest.raises(RuntimeError, match="artifact/sidecar is missing"):
        worker._apk_result(
            job,
            apk,
            inference={"artifact_path": str(tmp_path / "absent.joblib")},
        )


def test_real_apk_candidate_verifies_with_csr_inference(
    tmp_path: Path, monkeypatch
) -> None:
    from config.settings import settings
    from malguard.ml.unified_matrix import build_matrix
    from malguard.ml.verification import verify_candidate_execution

    candidates = discover_apk_candidates(Path(settings.model_dir))
    if not candidates:
        pytest.skip("reviewed APK candidate is not staged on this machine")

    monkeypatch.setattr(
        selection_module,
        "route_selections_path",
        lambda *a, **k: tmp_path / "route_selections.json",
    )
    monkeypatch.setattr(
        selection_module,
        "selection_history_path",
        lambda *a, **k: tmp_path / "selection_history.jsonl",
    )
    report = build_matrix(model_dir=Path(settings.model_dir), routes=("apk",))
    cell = next(c for c in report.cells if c.algorithm == "XGBoost")
    record = verify_candidate_execution(
        vars(cell), Path(settings.model_dir)
    )

    assert record.load_success is True
    assert record.schema_match is True
    assert record.inference_success is True
    assert record.feature_count == 4556
    assert record.artifact_sha256 == cell.artifact_sha256

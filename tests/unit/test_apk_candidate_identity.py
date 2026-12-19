"""One APK candidate, named once: selected == loaded == executed == persisted.

The candidate is named by its sidecar (``apk_candidate`` v0.3.0). The artifact
filename (``apk_candidate_v0.3.0.joblib``) is provenance, not a candidate id.
A selection that names ``apk_candidate`` and a payload that names
``apk_candidate_v0.3.0`` are two different candidates to a reader, so the
worker and the executor refuse to call that an executed prediction.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from malguard.common.types import MLResult
from malguard.execution.contracts import AnalysisJob
from malguard.execution.executor import AnalysisExecutor, _ml_governance
from malguard.execution.worker import _apk_result
from malguard.mobile.apk_model_loader import ApkModelHandle

SIDECAR = {
    "name": "apk_candidate",
    "version": "0.3.0",
    "threshold": 0.25,
    "n_features": 4556,
    "original_n_features": 4561,
    "is_active": True,
    "experimental": True,
}

SELECTION = {
    "model_name": "apk_candidate",
    "model_version": "0.3.0",
    "artifact_sha256": "b" * 64,
    "artifact_path": "/models/apk_candidate_v0.3.0.joblib",
}


def _write_pair(tmp_path: Path, *, name: str = "apk_candidate") -> tuple[Path, Path]:
    artifact = tmp_path / "apk_candidate_v0.3.0.joblib"
    artifact.write_bytes(b"not-a-real-booster")
    sidecar = tmp_path / "apk_candidate_v0.3.0.json"
    sidecar.write_text(json.dumps({**SIDECAR, "name": name}), encoding="utf-8")
    return artifact, sidecar


def _handle(tmp_path: Path, *, name: str = "apk_candidate") -> ApkModelHandle:
    artifact, sidecar = _write_pair(tmp_path, name=name)
    return ApkModelHandle(
        model=object(),
        sidecar={**SIDECAR, "name": name},
        artifact_path=artifact,
        sidecar_path=sidecar,
    )


def _payload(*, model: str = "apk_candidate") -> dict:
    return {
        "status": "completed",
        "prediction": "Likely Benign",
        "probability": 0.020618,
        "model": model,
        "model_version": "0.3.0",
        "active_features": 10,
        "feature_count": 4556,
        "threshold": 0.25,
        "governance": dict(SIDECAR),
    }


def test_the_loaded_handle_reports_the_candidate_name_and_keeps_the_artifact_label(
    tmp_path: Path,
) -> None:
    handle = _handle(tmp_path)

    assert handle.model_name == "apk_candidate"
    assert handle.model_label == "apk_candidate v0.3.0"
    assert handle.artifact_label == "apk_candidate_v0.3.0"
    assert handle.as_dict()["model_name"] == "apk_candidate"
    assert handle.as_dict()["artifact_label"] == "apk_candidate_v0.3.0"


def test_the_worker_refuses_a_loaded_candidate_that_differs_from_the_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import malguard.mobile.apk_model_loader as loader

    handle = loader.ApkModelHandle(
        model=object(),
        sidecar={**SIDECAR, "name": "other_candidate"},
        artifact_path=_write_pair(tmp_path, name="other_candidate")[0],
        sidecar_path=tmp_path / "apk_candidate_v0.3.0.json",
    )
    artifact = tmp_path / "apk_candidate_v0.3.0.joblib"
    monkeypatch.setattr(loader, "load_v030_model", lambda **_kwargs: handle)
    job = AnalysisJob(
        analysis_id="exec-" + "a" * 32,
        storage_path=str(artifact),
        file_name=artifact.name,
        file_type="apk",
        sha256="0" * 64,
        file_size=artifact.stat().st_size,
    )

    with pytest.raises(loader.ApkModelLoadError, match="selected candidate"):
        _apk_result(
            job,
            artifact,
            inference={
                "artifact_path": str(artifact),
                "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "model_name": "apk_candidate",
                "model_version": "0.3.0",
            },
        )


def test_the_executor_withholds_when_the_executed_identity_differs_from_selection() -> None:
    executor = object.__new__(AnalysisExecutor)

    result, error, outcome = executor._predict_apk(
        None,
        "Vortix.apk",
        apk_payload=_payload(model="apk_candidate_v0.3.0"),
        apk_selection=dict(SELECTION),
    )

    assert result is None
    assert outcome == "withheld"
    assert "selected" in str(error).lower()
    assert "apk_candidate" in str(error)


def test_the_executor_withholds_when_no_candidate_was_selected() -> None:
    executor = object.__new__(AnalysisExecutor)

    result, error, outcome = executor._predict_apk(
        None, "Vortix.apk", apk_payload=_payload(), apk_selection=None
    )

    assert result is None
    assert outcome == "withheld"
    assert "selection" in str(error).lower()


def test_a_matching_selection_and_payload_produce_one_canonical_identity() -> None:
    executor = object.__new__(AnalysisExecutor)

    result, error, outcome = executor._predict_apk(
        None,
        "Vortix.apk",
        apk_payload=_payload(),
        apk_selection=dict(SELECTION),
    )

    assert error is None
    assert outcome == "predicted"
    assert isinstance(result, MLResult)
    assert result.model_name == SELECTION["model_name"]
    assert result.model_version == SELECTION["model_version"]


def test_the_persisted_governance_records_the_same_identity_and_artifact() -> None:
    executed = MLResult(
        prediction=0,
        confidence=0.020618,
        model_name="apk_candidate",
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
    )

    governance = _ml_governance(executed, dict(SELECTION))

    assert governance is not None
    selection = governance["selection"]
    assert selection["selected_model"] == executed.model_name
    assert selection["selected_version"] == executed.model_version
    assert selection["artifact_sha256"] == SELECTION["artifact_sha256"]

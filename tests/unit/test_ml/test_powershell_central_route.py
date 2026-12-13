"""Lifecycle tests for the first-class ``powershell`` route.

The reviewed PowerShell candidate is discovered, verified, matrixed, selected
and served exactly like the APK candidate: the executor resolves the persisted
central selection and loads that artifact, never a hardcoded dedicated pair and
never another format's model. Discovery and verification are static only; an
uploaded script is never executed.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from malguard.execution.executor import AnalysisExecutor, _script_inference_service
from malguard.ml.model_selection import (
    PRODUCTION_ROUTES,
    ROUTE_FILE_TYPES,
    ModelSelectionManager,
)
from malguard.ml.powershell_candidate import (
    POWERSHELL_ARTIFACT_SHA256,
    discover_powershell_candidates,
)
from malguard.ml.script_schema import FEATURE_COUNT, SCHEMA_ID
from malguard.ml.unified_matrix import build_matrix
from malguard.ml.verification import load_manifest
from tests.conftest import requires_model_artifacts

REPO_ROOT = Path(__file__).resolve().parents[3]
_EXPERIMENT_DIR = REPO_ROOT / "experiments" / "exp-009-script-model"
#: The reviewed release is normally staged as the versioned name; a clean
#: checkout carries the byte-identical tracked experiment artifact instead.
ARTIFACT = next(
    (
        path
        for path in (
            _EXPERIMENT_DIR / "powershell_candidate_v0.1.0.joblib",
            _EXPERIMENT_DIR / "exp-009-script-model.joblib",
        )
        if path.is_file()
    ),
    _EXPERIMENT_DIR / "powershell_candidate_v0.1.0.joblib",
)
SIDECAR = _EXPERIMENT_DIR / "powershell_candidate_v0.1.0.sidecar.json"

needs_candidate = pytest.mark.skipif(
    not (ARTIFACT.is_file() and SIDECAR.is_file()),
    reason="the reviewed PowerShell candidate is not present in this checkout",
)


def _stage_candidate(directory: Path) -> ModelSelectionManager:
    """Copy the reviewed pair into an isolated model directory and select it."""
    shutil.copy2(ARTIFACT, directory / ARTIFACT.name)
    shutil.copy2(SIDECAR, directory / SIDECAR.name)
    manager = ModelSelectionManager(directory)
    selection = manager.evaluate_candidates("powershell")
    assert selection.selection is not None
    return manager


def _powershell_upload(directory: Path) -> Path:
    script = directory / "download.ps1"
    script.write_bytes(
        b"Invoke-Expression $payload; Start-Process calc.exe"
    )
    return script


def test_powershell_is_a_first_class_production_route() -> None:
    assert "powershell" in PRODUCTION_ROUTES
    assert "script" not in PRODUCTION_ROUTES
    assert ROUTE_FILE_TYPES["powershell"] == "script"


def test_api_exposes_powershell_as_a_script_route(client) -> None:
    routes = client.get("/api/v1/models/routes").json()["routes"]
    route = next(item for item in routes if item["route"] == "powershell")
    assert route["file_type"] == "script"


@needs_candidate
@requires_model_artifacts
def test_reviewed_candidate_is_discovered_with_its_contract() -> None:
    candidates = discover_powershell_candidates()
    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate["target_analyzer"] == "powershell"
    assert candidate["name"] == "powershell_candidate"
    assert candidate["version"] == "0.1.0"
    assert candidate["_artifact_sha256"] == POWERSHELL_ARTIFACT_SHA256
    assert candidate["provenance"]["artifact_sha256"] == POWERSHELL_ARTIFACT_SHA256
    assert candidate["provenance"]["schema_id"] == SCHEMA_ID
    assert candidate["provenance"]["n_features"] == FEATURE_COUNT
    assert candidate["provenance"]["worst_evidence_class"] == "C"


@needs_candidate
@requires_model_artifacts
def test_discovery_accepts_the_tracked_identical_experiment_artifact(
    tmp_path: Path,
) -> None:
    """A clean checkout carries the same bytes under the experiment's name."""
    shutil.copy2(
        REPO_ROOT / "experiments" / "exp-009-script-model" / "exp-009-script-model.joblib",
        tmp_path / "exp-009-script-model.joblib",
    )
    shutil.copy2(SIDECAR, tmp_path / SIDECAR.name)
    # The inactive legacy alias is the same artifact, not a second candidate.
    shutil.copy2(
        REPO_ROOT / "experiments" / "exp-009-script-model" / "script_candidate.sidecar.json",
        tmp_path / "script_candidate.sidecar.json",
    )

    candidates = discover_powershell_candidates(tmp_path)
    assert len(candidates) == 1
    assert candidates[0]["name"] == "powershell_candidate"
    assert Path(candidates[0]["_artifact_path"]) == tmp_path / "exp-009-script-model.joblib"


@needs_candidate
@requires_model_artifacts
def test_central_selection_persists_the_powershell_candidate(tmp_path: Path) -> None:
    manager = _stage_candidate(tmp_path)

    resolved = manager.resolve_for_inference("powershell")
    assert resolved is not None
    assert resolved["model_name"] == "powershell_candidate"
    assert resolved["model_version"] == "0.1.0"
    assert resolved["artifact_sha256"] == POWERSHELL_ARTIFACT_SHA256
    assert Path(resolved["artifact_path"]) == tmp_path / ARTIFACT.name
    assert Path(resolved["sidecar_path"]) == tmp_path / SIDECAR.name
    assert resolved["schema_id"] == SCHEMA_ID
    assert resolved["is_active"] is True
    # Operational selection is not quality approval: the candidate is
    # experimental, so enforcement stays report-only.
    assert resolved["enforcement_eligible"] is False
    assert resolved["effective_enforcement_mode"] == "report_only"

    import json

    persisted = json.loads((tmp_path / "route_selections.json").read_text())
    assert persisted["powershell"]["selected_candidate"] == "powershell_candidate"


@needs_candidate
@requires_model_artifacts
def test_matrix_and_manifest_prove_the_powershell_cell_executes() -> None:
    cell = next(
        c
        for c in build_matrix().cells
        if c.route == "powershell" and c.algorithm == "XGBoost"
    )
    assert cell.candidate_id == "powershell/XGBoost/powershell_candidate@v0.1.0"
    assert cell.feature_schema_hash == SCHEMA_ID
    assert cell.artifact_present is True
    assert cell.technical_availability is True
    assert cell.verification_status == "verified"
    assert cell.selected is True

    proof = load_manifest().record("powershell", "XGBoost")
    assert proof is not None
    assert proof.artifact_sha256 == POWERSHELL_ARTIFACT_SHA256
    assert proof.schema_id == SCHEMA_ID
    assert proof.load_success and proof.schema_match and proof.inference_success


@needs_candidate
@requires_model_artifacts
def test_executor_scores_with_the_centrally_selected_candidate(
    tmp_path: Path,
) -> None:
    manager = _stage_candidate(tmp_path)
    executor = AnalysisExecutor()
    executor.selection_manager = manager
    script = _powershell_upload(tmp_path)

    result, error, outcome = executor._predict_script(str(script), script.name)

    assert outcome == "predicted", error
    assert result is not None
    assert result.model_name == "powershell_candidate"
    assert result.model_version == "0.1.0"
    assert result.schema_id == SCHEMA_ID
    assert result.feature_count == FEATURE_COUNT
    assert result.confidence is not None
    assert result.enforcement_eligible is False


@needs_candidate
@requires_model_artifacts
def test_executor_withholds_when_no_candidate_is_selected(tmp_path: Path) -> None:
    executor = AnalysisExecutor()
    executor.selection_manager = SimpleNamespace(
        resolve_for_inference=lambda route: None
    )
    script = _powershell_upload(tmp_path)

    result, error, outcome = executor._predict_script(str(script), script.name)

    assert result is None
    assert outcome == "withheld"
    assert error and "no eligible PowerShell candidate" in error


@needs_candidate
@requires_model_artifacts
def test_executor_refuses_an_identity_that_does_not_match_selection(
    tmp_path: Path,
) -> None:
    """A changed selection must change inference; a sidecar swap is withheld."""
    script = _powershell_upload(tmp_path)
    executor = AnalysisExecutor()
    executor.selection_manager = SimpleNamespace(
        resolve_for_inference=lambda route: {
            "model_name": "some_other_candidate",
            "model_version": "9.9.9",
            "artifact_path": str(ARTIFACT),
            "sidecar_path": str(SIDECAR),
            "artifact_sha256": POWERSHELL_ARTIFACT_SHA256,
            "is_active": True,
        }
    )

    result, error, outcome = executor._predict_script(str(script), script.name)

    assert result is None
    assert outcome == "unavailable"
    assert error and "identity" in error.lower()


def test_service_is_bound_to_the_selection_not_a_global_default() -> None:
    first = _script_inference_service(
        {
            "model_name": "candidate_a",
            "model_version": "1.0.0",
            "artifact_path": "a.joblib",
            "artifact_sha256": "a" * 64,
        }
    )
    second = _script_inference_service(
        {
            "model_name": "candidate_b",
            "model_version": "2.0.0",
            "artifact_path": "b.joblib",
            "artifact_sha256": "b" * 64,
        }
    )
    assert first is not second
    assert first.model_name == "candidate_a"
    assert second.model_name == "candidate_b"
    assert _script_inference_service(
        {
            "model_name": "candidate_a",
            "model_version": "1.0.0",
            "artifact_path": "a.joblib",
            "artifact_sha256": "a" * 64,
        }
    ) is first

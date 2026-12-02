"""Serving acceptance for msi_candidate v0.2.0 on real held-out MSI files.

These tests use samples from the frozen v0.2.0 test split: one benign and one
malicious package that the model never trained on.  They prove the deployed
API path still reports the model's score as report-only:

* the API names msi_candidate v0.2.0,
* ``ml_prediction`` stays 0,
* the risk engine says the model score was not enforced,
* the would-be (shadow) verdict for the malicious sample is 1.

The shadow assertion is made through the same executor path, because the API
schema deliberately does not expose ``shadow_prediction``.  Nothing is
installed, executed, unpacked, or uploaded to a remote service.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import requires_model_artifacts, wait_for_analysis

REPO = Path(__file__).resolve().parents[2]
DATASET_ROOT = Path(r"D:\MalGuard_Datasets\MSI_Research")
MANIFEST_ROOT = REPO / "experiments" / "msi_candidate" / "real_world_dataset"
SPLIT_MANIFEST = REPO / "experiments" / "msi_candidate" / "v0.2.0" / "splits" / "split_manifest.jsonl"

#: Smallest held-out benign and malicious packages in the frozen test split.
BENIGN_SHA256 = "3bf602882b5f5e90dad73c87573bad1c341d77fdfe7f6fd5b3a698b5d0beed4f"
MALICIOUS_SHA256 = "bd9473af26d1b51858979f97eb5ade588e959b8f8759d77cb14344606b3dbe9e"
REPORT_ONLY_BASIS = (
    "static analysis indicators only; the model score is report-only "
    "and was not enforced"
)


def _load_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _sample(sha256: str) -> dict:
    if not DATASET_ROOT.is_dir():
        pytest.skip("REAL_SAMPLE_NOT_AVAILABLE: MSI research dataset root absent")
    rows = _load_jsonl(MANIFEST_ROOT / "benign_manifest.jsonl") + _load_jsonl(
        MANIFEST_ROOT / "combined_malicious_manifest.jsonl"
    )
    match = next((row for row in rows if row["sha256"] == sha256), None)
    if match is None:
        pytest.skip(f"REAL_SAMPLE_NOT_AVAILABLE: manifest has no {sha256[:12]}")
    path = Path(match["local_path"])
    if not path.is_file():
        pytest.skip(f"REAL_SAMPLE_NOT_AVAILABLE: {path.name}")
    split = {
        row["sha256"]: row["split"]
        for row in _load_jsonl(SPLIT_MANIFEST)
    }
    assert split.get(sha256) == "test", "sample is not in the held-out test split"
    return match


def _upload(client, path: Path) -> dict:
    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (path.name, path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    submitted = response.json()
    assert submitted["file_type"] == "msi"
    return wait_for_analysis(client, submitted["analysis_id"])


@requires_model_artifacts
class TestHeldOutRealServing:
    def test_held_out_benign_is_scored_but_not_enforced(self, client) -> None:
        sample = _sample(BENIGN_SHA256)
        done = _upload(client, Path(sample["local_path"]))
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["is_scored"] is True
        assert done["ml_prediction"] == 0
        assert done["risk_score_basis"] == REPORT_ONLY_BASIS
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert done["risk_score"] == 0.0

    def test_held_out_malicious_shadow_is_malicious_but_not_enforced(
        self, client
    ) -> None:
        sample = _sample(MALICIOUS_SHA256)

        # The API must report the file as unenforced: ml_prediction pinned to
        # zero and the risk basis explicitly saying so.
        done = _upload(client, Path(sample["local_path"]))
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["is_scored"] is True
        assert done["ml_prediction"] == 0
        assert done["risk_score_basis"] == REPORT_ONLY_BASIS
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert done["risk_score"] == 0.0

        # The same file through the executor exposes the would-be verdict.
        from malguard.execution.executor import AnalysisExecutor

        result, error, outcome = AnalysisExecutor()._predict(
            {}, "msi", Path(sample["local_path"]).name, sample["local_path"]
        )
        assert outcome == "predicted"
        assert error is None
        assert result is not None
        assert result.model_version == "0.2.0"
        assert result.report_only is True
        assert result.prediction == 0
        assert result.shadow_prediction == 1
        assert result.confidence >= result.threshold

    def test_non_msi_renamed_to_msi_is_refused_not_scored(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={
                "file": (
                    "not_an_installer.msi",
                    b"not an installer at all",
                    "application/octet-stream",
                )
            },
        )
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert "MSI" in detail or "CFB" in detail

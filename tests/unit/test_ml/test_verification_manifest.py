"""Contract tests for the persisted 54-cell execution verification manifest."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

from pathlib import Path

from config.settings import settings
from malguard.ml.unified_matrix import build_matrix
from malguard.ml.verification import (
    VerificationManifest,
    VerificationRecord,
    verify_candidate_execution,
)


def _real_record(cell) -> VerificationRecord:
    return verify_candidate_execution(vars(cell), Path(settings.model_dir))


def test_manifest_knows_every_cell_and_detects_stale_evidence() -> None:
    cells = build_matrix().cells
    records = [
        VerificationRecord(
            route=c.route,
            algorithm=c.algorithm,
            candidate_id=c.candidate_id,
            candidate_version=c.candidate_version,
            artifact_sha256=c.artifact_sha256,
            schema_id=c.feature_schema_hash,
            feature_count=0,
            schema_match=True,
            load_success=True,
            inference_success=True,
            verified_at="2026-11-21T00:00:00Z",
            failure_reason="",
        )
        for c in cells
    ]
    manifest = VerificationManifest(records, generated_at="2026-11-21T00:00:00Z")

    assert len(records) == 54
    assert manifest.is_stale(build_matrix()) is False
    assert manifest.record("zip", "XGBoost") is not None
    assert manifest.record("zip", "XGBoost").route == "zip"

    records[0].artifact_sha256 = "changed-digest"
    stale = VerificationManifest(records, generated_at="2026-11-21T00:00:00Z")
    assert stale.is_stale(build_matrix()) is True


def test_list_shaped_estimator_feature_names_are_accepted(tmp_path: Path) -> None:
    """XGBoost artifacts expose names as a list, not an n_features integer."""
    class _Estimator:
        feature_names = ["a", "b"]

        def predict(self, frame):
            return [0] * len(frame)

    class _FakeRegistry:
        def __init__(self, _dir):
            pass

        def load(self, _name, _version):
            from malguard.ml.registry.model_registry import ModelRecord

            return ModelRecord(
                name="fake", version="1.0.0", model_type="xgboost",
                target_analyzer="zip", model=_Estimator(),
                feature_names=["a", "b"],
            )

    import malguard.ml.registry.model_registry as registry_module

    original = registry_module.ModelRegistry
    registry_module.ModelRegistry = _FakeRegistry
    try:
        record = verify_candidate_execution(
            {
                "route": "zip", "algorithm": "XGBoost",
                "candidate_id": "zip/XGBoost/fake@v1.0.0",
                "candidate_name": "fake", "candidate_version": "1.0.0",
                "artifact_sha256": "x", "feature_schema_hash": "y",
            },
            tmp_path,
        )
    finally:
        registry_module.ModelRegistry = original

    assert record.schema_match is True
    assert record.inference_success is True


def test_real_candidate_loads_binds_and_executes_a_smoke_input() -> None:
    cell = next(
        c
        for c in build_matrix().cells
        if c.route == "zip" and c.algorithm == "XGBoost"
    )
    record = _real_record(cell)

    assert record.route == "zip"
    assert record.algorithm == "XGBoost"
    assert record.load_success is True
    assert record.schema_match is True
    assert record.inference_success is True
    assert record.failure_reason == ""
    assert record.feature_count > 0

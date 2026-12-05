"""Cached activation state and the explicit refresh contract.

Inference runs in the API process, so an in-process refresh is meaningful. The
test proves the stale-snapshot failure first, then the refresh, then that Win32,
ELF and universal sidecars were never touched.
"""

from __future__ import annotations

from pathlib import Path

from malguard.execution import executor as executor_module
from malguard.execution.executor import analysis_executor
from malguard.ml.engine import MLEngine
from malguard.ml.inference import InferenceService
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry
from tests.conftest import requires_model_artifacts
from tests.model_lifecycle_fixtures import (
    WIN64_ARTIFACT,
    WIN64_ARTIFACT_SHA256,
    WIN64_CONTRACT_SCHEMA_ID,
    WIN64_FEATURE_COUNT,
    WIN64_NAME,
    WIN64_SCHEMA_ID,
    WIN64_SIDECAR,
    WIN64_VERSION,
    build_isolated_deployment,
    copy_reviewed_candidate,
    read_sidecar,
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))

LABEL = f"{WIN64_NAME} v{WIN64_VERSION}"


def _identity() -> ModelIdentity:
    return ModelIdentity(
        name=WIN64_NAME,
        version=WIN64_VERSION,
        target_analyzer="win64",
        artifact_sha256=WIN64_ARTIFACT_SHA256,
        schema_id=WIN64_SCHEMA_ID,
        contract_schema_id=WIN64_CONTRACT_SCHEMA_ID,
        feature_count=WIN64_FEATURE_COUNT,
        supported_pe_subtypes=("win64",),
    )


def _service(tmp_path: Path) -> tuple[InferenceService, ModelRegistry, Path]:
    deployment = build_isolated_deployment(tmp_path)
    models = deployment["models"]
    experiments = deployment["experiments"]
    production = deployment["production"]
    experimental = deployment["experimental"]
    assert isinstance(models, Path)
    assert isinstance(experiments, Path)
    assert isinstance(production, ModelRegistry)
    assert isinstance(experimental, ModelRegistry)

    copy_reviewed_candidate(models)
    service = InferenceService(
        engine=MLEngine(registry=production),
        experimental_engine=MLEngine(registry=experimental),
    )
    return service, production, models


def test_refresh_makes_activation_visible_and_rollback_visible(tmp_path: Path):
    service, production, models = _service(tmp_path)
    win32_before = (models / "win32_candidate_v0.3.0.json").read_bytes()
    elf_before = (models / "elf_candidate_v0.2.0.json").read_bytes()
    universal_before = (models / "universal_model_v1.0.json").read_bytes()

    # 1. Initial inactive state is visible to the service snapshot.
    assert service._is_active_pe_model(LABEL) is False

    # 2. Controlled transition in the isolated registry.
    result = production.activate_exact(_identity())
    assert result.ok is True
    assert read_sidecar(models / f"{WIN64_NAME}_v{WIN64_VERSION}.json")[
        "is_active"
    ] is True

    # 3. The existing snapshot has not observed it -- the reported defect.
    assert service._is_active_pe_model(LABEL) is False

    # 4. Explicit refresh.
    service.refresh()
    assert service._is_active_pe_model(LABEL) is True

    # 5. Rollback, then the same stale/refresh pair in reverse.
    production.deactivate_exact(_identity())
    assert service._is_active_pe_model(LABEL) is True
    service.refresh()
    assert service._is_active_pe_model(LABEL) is False

    # 6. Cross-model isolation: lifecycle + refresh changed no sibling bytes.
    assert (models / "win32_candidate_v0.3.0.json").read_bytes() == win32_before
    assert (models / "elf_candidate_v0.2.0.json").read_bytes() == elf_before
    assert (models / "universal_model_v1.0.json").read_bytes() == universal_before


def test_refresh_clears_loaded_registry_cache(tmp_path: Path):
    service, _production, _models = _service(tmp_path)
    before = service.engine.registry._cache
    before["sentinel:1.0"] = object()  # type: ignore[assignment]

    service.refresh()

    assert service.engine.registry._cache == {}
    assert service._pe_models is None


def test_executor_refresh_delegates_to_the_inference_service(monkeypatch):
    calls: list[str] = []

    class _Spy:
        def refresh(self) -> None:
            calls.append("refresh")

    monkeypatch.setattr(analysis_executor, "inference_service", _Spy())
    analysis_executor.refresh_models()
    assert calls == ["refresh"]


def test_executor_module_exposes_the_same_service_instance():
    assert executor_module.analysis_executor is analysis_executor

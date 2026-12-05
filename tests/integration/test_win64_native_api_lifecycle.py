"""Native Windows API lifecycle using the FastAPI TestClient.

All lifecycle mutations use isolated temporary registries. The real Win64
candidate and all production models remain untouched.
"""

from __future__ import annotations

from pathlib import Path

from config.settings import settings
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
    copy_reviewed_candidate,
    register_synthetic,
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))


def _reviewed(**overrides: object) -> dict:
    payload: dict[str, object] = {
        "name": WIN64_NAME,
        "version": WIN64_VERSION,
        "target_analyzer": "win64",
        "artifact_sha256": WIN64_ARTIFACT_SHA256,
        "schema_id": WIN64_SCHEMA_ID,
        "contract_schema_id": WIN64_CONTRACT_SCHEMA_ID,
        "feature_count": WIN64_FEATURE_COUNT,
        "supported_pe_subtypes": ["win64"],
    }
    payload.update(overrides)
    return payload


class TestNativeWindowsApiLifecycle:
    def _stage(self, tmp_path: Path) -> tuple[ModelRegistry, Path]:
        models = tmp_path / "models"
        models.mkdir()
        copy_reviewed_candidate(models)
        return ModelRegistry(models, production=True), models

    def test_authenticated_admin_can_inspect_native_windows_candidate(
        self, tmp_path, monkeypatch, client
    ):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(
            models_route, "registry", ModelRegistry(tmp_path / "models", production=True)
        )
        monkeypatch.setattr(settings, "experimental_model_dir", str(experiments))

        response = client.get(
            f"/api/v1/models/candidates/{WIN64_NAME}/{WIN64_VERSION}"
            f"?target_analyzer=win64&artifact_sha256={WIN64_ARTIFACT_SHA256}"
            f"&schema_id={WIN64_SCHEMA_ID}&contract_schema_id={WIN64_CONTRACT_SCHEMA_ID}"
            f"&feature_count={WIN64_FEATURE_COUNT}"
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["identity"]["name"] == WIN64_NAME
        assert payload["identity"]["version"] == WIN64_VERSION
        assert payload["identity"]["target_analyzer"] == "win64"
        assert payload["identity"]["artifact_sha256"] == WIN64_ARTIFACT_SHA256
        assert payload["identity_matches"] is True
        assert payload["is_active"] is False
        assert payload["experimental"] is True
        assert payload["experimental_candidate"] is True
        assert payload["registry_kind"] == "experimental"
        assert payload["registry_root"] == str(experiments.resolve())

    def test_unauthenticated_cannot_activate_exact(self, tmp_path, monkeypatch, anonymous_client):
        registry, _models = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        response = anonymous_client.post("/api/v1/models/activate-exact", json=_reviewed())
        assert response.status_code == 401

    def test_non_admin_cannot_activate_exact(self, tmp_path, monkeypatch, analyst_client):
        registry, _models = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        response = analyst_client.post("/api/v1/models/activate-exact", json=_reviewed())
        assert response.status_code == 403

    def test_wrong_analyzer_rejected_truthfully(self, tmp_path, monkeypatch, client):
        registry, models = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        sidecar = models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        before = sidecar.read_bytes()
        response = client.post(
            "/api/v1/models/activate",
            json={"name": WIN64_NAME, "version": WIN64_VERSION, "target_analyzer": "pe"},
        )
        assert response.status_code == 409
        assert sidecar.read_bytes() == before

    def test_wrong_version_not_substituted(self, tmp_path, monkeypatch, client):
        registry, _models = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        payload = _reviewed(version="0.1.0")
        response = client.post("/api/v1/models/activate-exact", json=payload)
        assert response.status_code == 404

    def test_schema_mismatch_rejected(self, tmp_path, monkeypatch, client):
        registry, _models = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        payload = _reviewed(schema_id="0" * 16)
        response = client.post("/api/v1/models/activate-exact", json=payload)
        assert response.status_code == 409

    def test_missing_subtype_deactivation_is_truthfully_not_found(
        self, tmp_path, monkeypatch, client
    ):
        """No model declares ``win64``, so the rollback must refuse, not succeed.

        The API exposes only exact and subtype-scoped deactivation; the legacy
        broad ``deactivate_all`` (which can be ambiguous for ``pe``) is not
        routed, so ambiguity cannot be produced through HTTP.
        """
        models = tmp_path / "models"
        models.mkdir()
        production = ModelRegistry(models, production=True)
        win32 = register_synthetic(
            production,
            name="win32_candidate",
            version="0.3.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )
        before = win32.read_bytes()
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", production)
        response = client.post("/api/v1/models/deactivate-subtype", json={"subtype": "win64"})
        assert response.status_code == 404
        assert response.json()["detail"]["code"] == "model_not_found"
        assert win32.read_bytes() == before
        assert production.get_active_name("pe") == "win32_candidate"

    def test_subtype_deactivation_leaves_win32_alone(self, tmp_path, monkeypatch, client):
        models = tmp_path / "models"
        models.mkdir()
        production = ModelRegistry(models, production=True)
        win32_sidecar = register_synthetic(
            production,
            name="win32_candidate",
            version="0.3.0",
            target_analyzer="pe",
            supported_pe_subtypes=["win32"],
            active=True,
        )
        copy_reviewed_candidate(models)
        production.activate_exact(
            ModelIdentity(
                name=WIN64_NAME,
                version=WIN64_VERSION,
                target_analyzer="win64",
                artifact_sha256=WIN64_ARTIFACT_SHA256,
                schema_id=WIN64_SCHEMA_ID,
                contract_schema_id=WIN64_CONTRACT_SCHEMA_ID,
                feature_count=WIN64_FEATURE_COUNT,
                supported_pe_subtypes=("win64",),
            )
        )
        before_win32 = win32_sidecar.read_bytes()
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", production)
        response = client.post("/api/v1/models/deactivate-subtype", json={"subtype": "win64"})
        assert response.status_code == 200
        assert win32_sidecar.read_bytes() == before_win32
        assert production.get_active_name("pe") == "win32_candidate"

    def test_refresh_scope_reported(self, client):
        response = client.post("/api/v1/models/refresh")
        assert response.status_code == 200
        payload = response.json()
        assert payload["scope"] == "api_process"
        assert "multi_process" in payload

    def test_readonly_source_not_modified(self, tmp_path, monkeypatch, client):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        registry, _ = self._stage(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        monkeypatch.setattr(settings, "experimental_model_dir", str(experiments))
        sidecar = experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        before = sidecar.read_bytes()
        response = client.get(
            f"/api/v1/models/candidates/{WIN64_NAME}/{WIN64_VERSION}?target_analyzer=win64&artifact_sha256={WIN64_ARTIFACT_SHA256}&schema_id={WIN64_SCHEMA_ID}&contract_schema_id={WIN64_CONTRACT_SCHEMA_ID}&feature_count={WIN64_FEATURE_COUNT}"
        )
        assert response.status_code == 200
        assert sidecar.read_bytes() == before
        # No mutation to registry root
        assert list((tmp_path / "models").glob("*.json")) != []

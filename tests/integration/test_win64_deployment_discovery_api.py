"""Deployment discovery and the model-lifecycle API surface.

Only isolated temporary registries/mounts are used. The reviewed candidate is
never moved into the real ``models/`` directory and the real sidecar is never
modified.
"""

from __future__ import annotations

from pathlib import Path

from config.settings import settings
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelNotFoundError,
    ModelRegistry,
    experimental_registry,
    resolve_experimental_root,
)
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
    read_sidecar,
    register_synthetic,
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))


def _reviewed(feature_count: int = WIN64_FEATURE_COUNT) -> ModelIdentity:
    return ModelIdentity(
        name=WIN64_NAME,
        version=WIN64_VERSION,
        target_analyzer="win64",
        artifact_sha256=WIN64_ARTIFACT_SHA256,
        schema_id=WIN64_SCHEMA_ID,
        contract_schema_id=WIN64_CONTRACT_SCHEMA_ID,
        feature_count=feature_count,
        supported_pe_subtypes=("win64",),
    )


class TestExperimentalDiscovery:
    def test_configured_root_is_used_and_candidate_is_discovered(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)

        assert (
            resolve_experimental_root(
                tmp_path / "models", configured=str(experiments)
            )
            == experiments
        )
        candidates = experimental_registry(
            tmp_path / "models", configured=str(experiments)
        )
        inspection = candidates.inspect_exact(_reviewed())

        assert inspection["identity_matches"] is True
        assert inspection["is_active"] is False
        assert inspection["registry_root"] == str(experiments)
        assert inspection["feature_count"] == WIN64_FEATURE_COUNT
        assert inspection["schema_id"] == WIN64_SCHEMA_ID
        assert inspection["contract_schema_id"] == WIN64_CONTRACT_SCHEMA_ID

    def test_empty_configuration_falls_back_to_the_sibling_directory(self, tmp_path: Path):
        assert resolve_experimental_root(
            tmp_path / "models", configured=""
        ) == tmp_path / "experiments"

    def test_missing_root_is_not_created(self, tmp_path: Path):
        missing = tmp_path / "not_mounted"
        candidates = experimental_registry(
            tmp_path / "models", configured=str(missing)
        )
        assert candidates.model_dir == missing.resolve()
        assert not missing.exists()

        try:
            candidates.inspect_exact(ModelIdentity(name=WIN64_NAME, version=WIN64_VERSION))
        except ModelNotFoundError as exc:
            assert "no sidecar" in exc.detail
        else:  # pragma: no cover - the refusal is the contract
            raise AssertionError("a missing experimental root must not yield a model")

    def test_unknown_version_does_not_substitute_the_reviewed_candidate(
        self, tmp_path: Path
    ):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        candidates = experimental_registry(
            tmp_path / "models", configured=str(experiments)
        )

        try:
            candidates.inspect_exact(
                ModelIdentity(name=WIN64_NAME, version="0.1.0")
            )
        except ModelNotFoundError:
            pass
        else:  # pragma: no cover
            raise AssertionError("v0.1.0 must not resolve to v0.3.0")

        # The listed candidate is exactly the reviewed version.
        assert (experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json").exists()
        assert not (experiments / f"{WIN64_NAME}_v0.1.0.json").exists()

    def test_container_layout_discovers_the_exact_candidate_without_writing(
        self, tmp_path: Path
    ):
        # Mirrors the compose mount: /srv/models and /srv/experiments:ro.
        srv = tmp_path / "srv"
        (srv / "models").mkdir(parents=True)
        copy_reviewed_candidate(srv / "experiments")

        candidates = experimental_registry(srv / "models")
        inspection = candidates.inspect_exact(_reviewed())

        assert inspection["identity_matches"] is True
        assert inspection["registry_kind"] == "experimental"
        assert inspection["is_active"] is False
        assert inspection["contract_schema_id"] == WIN64_CONTRACT_SCHEMA_ID
        # Discovery never stages into the production mount.
        assert list((srv / "models").iterdir()) == []

    def test_compose_mounts_experiments_read_only(self):
        compose = (Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text(
            encoding="utf-8"
        )
        assert "MALGUARD_EXPERIMENTAL_MODEL_DIR: /srv/experiments" in compose
        assert (
            "${MALGUARD_EXPERIMENTAL_HOST_DIR:-./experiments}:/srv/experiments:ro"
            in compose
        )
        assert "MALGUARD_STAGE" not in compose



class TestModelLifecycleApi:
    def _staged_registry(self, tmp_path: Path) -> tuple[ModelRegistry, Path]:
        models = tmp_path / "models"
        models.mkdir()
        copy_reviewed_candidate(models)
        return ModelRegistry(models, production=True), models

    def test_activation_requires_admin(self, tmp_path, monkeypatch, anonymous_client):
        registry, _models = self._staged_registry(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        response = anonymous_client.post(
            "/api/v1/models/activate-exact", json=_reviewed().as_dict()
        )
        assert response.status_code == 401

    def test_activation_rejects_non_admin(self, tmp_path, monkeypatch, analyst_client):
        registry, _models = self._staged_registry(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        response = analyst_client.post(
            "/api/v1/models/activate-exact", json=_reviewed().as_dict()
        )
        assert response.status_code == 403

    def test_legacy_activate_wrong_analyzer_changes_nothing(
        self, tmp_path, monkeypatch, client
    ):
        registry, models = self._staged_registry(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        sidecar = models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        before = sidecar.read_bytes()

        response = client.post(
            "/api/v1/models/activate",
            json={
                "name": WIN64_NAME,
                "version": WIN64_VERSION,
                "target_analyzer": "pe",
            },
        )

        assert response.status_code == 409
        assert response.json()["detail"]["code"] == "model_identity_mismatch"
        assert sidecar.read_bytes() == before

    def test_wrong_hash_is_rejected(self, tmp_path, monkeypatch, client):
        registry, _models = self._staged_registry(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)
        payload = _reviewed().as_dict()
        payload["artifact_sha256"] = "0" * 64

        response = client.post("/api/v1/models/activate-exact", json=payload)

        assert response.status_code == 409
        assert "artifact digest" in response.json()["detail"]["detail"]

    def test_exact_activation_is_truthful_and_refreshes(
        self, tmp_path, monkeypatch, client
    ):
        registry, models = self._staged_registry(tmp_path)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", registry)

        response = client.post(
            "/api/v1/models/activate-exact", json=_reviewed().as_dict()
        )

        assert response.status_code == 200
        payload = response.json()
        assert payload["ok"] is True
        assert payload["status"] in ("activated", "already_active")
        assert payload["verified"] is True
        assert payload["refresh"] == "ok"
        assert payload["refresh_scope"] == "api_process"
        assert read_sidecar(models / f"{WIN64_NAME}_v{WIN64_VERSION}.json")[
            "is_active"
        ] is True

    def test_exact_deactivation_and_subtype_deactivation_leave_win32_alone(
        self, tmp_path, monkeypatch, client
    ):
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
        copy_reviewed_candidate(models)
        production.activate_exact(_reviewed())
        win32_before = win32.read_bytes()

        from malguard.api.routes import models as models_route

        monkeypatch.setattr(models_route, "registry", production)

        response = client.post(
            "/api/v1/models/deactivate-subtype", json={"subtype": "win64"}
        )

        assert response.status_code == 200
        assert response.json()["ok"] is True
        assert win32.read_bytes() == win32_before
        assert read_sidecar(models / f"{WIN64_NAME}_v{WIN64_VERSION}.json")[
            "is_active"
        ] is False
        assert production.get_active_name("pe") == "win32_candidate"

        # Exact deactivation of the already-inactive reviewed model is a verified
        # no-op, not a success that changed Win32.
        response = client.post(
            "/api/v1/models/deactivate-exact", json=_reviewed().as_dict()
        )
        assert response.status_code == 200
        assert response.json()["status"] == "already_inactive"
        assert win32.read_bytes() == win32_before

    def test_candidate_inspection_is_read_only(self, tmp_path, monkeypatch, client):
        experiments = tmp_path / "experiments"
        copy_reviewed_candidate(experiments)
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(
            models_route,
            "registry",
            ModelRegistry(tmp_path / "models", production=True),
        )
        monkeypatch.setattr(settings, "experimental_model_dir", str(experiments))
        sidecar = experiments / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        before = sidecar.read_bytes()

        response = client.get(
            f"/api/v1/models/candidates/{WIN64_NAME}/{WIN64_VERSION}"
            f"?target_analyzer=win64&artifact_sha256={WIN64_ARTIFACT_SHA256}"
            f"&schema_id={WIN64_SCHEMA_ID}"
            f"&contract_schema_id={WIN64_CONTRACT_SCHEMA_ID}"
            f"&feature_count={WIN64_FEATURE_COUNT}"
        )

        assert response.status_code == 200
        payload = response.json()
        assert payload["identity_matches"] is True
        assert payload["is_active"] is False
        assert payload["contract_schema_id"] == WIN64_CONTRACT_SCHEMA_ID
        assert sidecar.read_bytes() == before

    def test_candidate_inspection_is_admin_only(self, monkeypatch, analyst_client):
        from malguard.api.routes import models as models_route

        monkeypatch.setattr(
            models_route, "registry", ModelRegistry(create=False)
        )
        response = analyst_client.get(
            f"/api/v1/models/candidates/{WIN64_NAME}/{WIN64_VERSION}"
        )
        assert response.status_code == 403

    def test_refresh_reports_its_scope(self, client):
        response = client.post("/api/v1/models/refresh")
        assert response.status_code == 200
        payload = response.json()
        assert payload["scope"] == "api_process"
        assert "multi_process" in payload

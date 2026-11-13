from __future__ import annotations

from typing import NoReturn

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from malguard.core.capability_registry import capability_registry
from malguard.execution.executor import analysis_executor
from malguard.ml import metric_display
from malguard.ml.compatibility import compatibility_matrix
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelLifecycleError,
    ModelRegistry,
    experimental_registry,
)

router = APIRouter(tags=["models"])
registry = ModelRegistry()


class ActivateRequest(BaseModel):
    name: str
    version: str
    target_analyzer: str = "universal"


class ExactIdentityRequest(BaseModel):
    """The exact model a lifecycle operation may touch.

    ``artifact_sha256`` is the approved digest. When supplied it must match the
    bytes on disk; it is not a hint. Omitted identity fields are not asserted.
    """

    name: str
    version: str
    target_analyzer: str
    artifact_sha256: str | None = None
    sidecar_sha256: str | None = None
    schema_id: str | None = None
    contract_schema_id: str | None = None
    feature_count: int | None = None
    supported_pe_subtypes: list[str] | None = None

    def to_identity(self) -> ModelIdentity:
        return ModelIdentity(
            name=self.name,
            version=self.version,
            target_analyzer=self.target_analyzer,
            artifact_sha256=self.artifact_sha256,
            sidecar_sha256=self.sidecar_sha256,
            schema_id=self.schema_id,
            contract_schema_id=self.contract_schema_id,
            feature_count=self.feature_count,
            supported_pe_subtypes=tuple(self.supported_pe_subtypes or ()),
        )


class DeactivateSubtypeRequest(BaseModel):
    subtype: str


def _http_error(exc: ModelLifecycleError) -> NoReturn:
    """Map a typed lifecycle refusal to an honest HTTP status.

    ``detail`` is a structured object so a client can distinguish "not found"
    from "wrong analyzer" from "persistence failed" without parsing prose. No
    path, token or model bytes are included.
    """
    raise HTTPException(status_code=exc.http_status, detail=exc.as_dict())


def _refresh_after(result: dict, *, action: str) -> dict:
    try:
        analysis_executor.refresh_models()
    except Exception as exc:  # pragma: no cover - defensive, refresh is in-memory
        raise HTTPException(
            status_code=500,
            detail={
                "code": "refresh_failed",
                "detail": f"{action} was persisted but the process refresh failed: {exc}",
                "persisted": result.get("ok", False),
                "result": result,
            },
        ) from exc
    result["refresh"] = "ok"
    result["refresh_scope"] = "api_process"
    return result


@router.get("/")
async def list_models():
    """List models.

    ``models[].metrics`` is the raw recorded block and is unchanged, for
    existing consumers. ``models[].display`` is added: it withholds any value
    that is not independently reproduced and states why, so a client does not
    have to know the sidecar layout to avoid presenting an unverified number as
    a result. The top-level ``caveat`` applies to the whole response.
    """
    models = registry.list_models()
    for model in models:
        model["display"] = metric_display.display_block(model)
    return {
        "models": models,
        "caveat": (
            "Raw 'metrics' are recorded at training time and are NOT verified. "
            "Use 'display' for anything user-facing: it withholds values that "
            "have not been independently reproduced. Per-metric evidence is at "
            "/api/v1/models/provenance."
        ),
    }


@router.get("/compatibility")
async def model_compatibility_matrix():
    """Which file types each model family is allowed to score (G3 criterion 4)."""
    return {"matrix": compatibility_matrix()}


@router.get("/capabilities")
async def file_type_capabilities():
    """Per-file-type analysis capability summary (M44).

    Returns the actual implementation state for each supported file type:
    - Static analyzer availability and feature categories
    - Dynamic analysis availability and environment
    - AI static/dynamic model availability
    - Hybrid orchestration support
    - Operational status and notes

    This is the authoritative source for frontend capability display.
    """
    return {"capabilities": capability_registry.to_summary()}


@router.get("/provenance")
async def model_metric_provenance():
    """Recorded evidence class per model metric (M8).

    Serves the digests and classes *already stored in the sidecars*. It performs
    no hashing and loads no model, so it is cheap enough for an authenticated
    caller. Use ``/provenance/verify`` to recompute the digests.
    """
    records = []
    for model in registry.list_models():
        prov = model.get("provenance") or {}
        records.append(
            {
                "name": model.get("name"),
                "version": model.get("version"),
                "schema_id": prov.get("schema_id"),
                "n_features": prov.get("n_features") or len(model.get("feature_names") or []),
                "worst_evidence_class": prov.get("worst_evidence_class") or "unprovenanced",
                "split_description": prov.get("split_description"),
                "defects": prov.get("defects") or [],
                "metrics": prov.get("metrics") or {},
            }
        )
    return {"records": records}


@router.get("/provenance/verify")
async def verify_model_binding():
    """Re-hash every artifact and compare with the digest in its sidecar.

    Admin-only: the random forest artifact is 1.4 GB, so this reads a large
    multiple of the model directory per call.
    """
    return {
        "bindings": registry.verify_bindings(),
        "detail": registry.provenance_report(),
    }


@router.get("/{target_analyzer}")
async def list_models_for_analyzer(target_analyzer: str):
    all_models = registry.list_models()
    filtered = [m for m in all_models if m.get("target_analyzer") == target_analyzer]
    for model in filtered:
        model["display"] = metric_display.display_block(model)
    active = registry.get_active_name(target_analyzer)
    return {
        "models": filtered,
        "active": active,
        "caveat": (
            "Raw 'metrics' are recorded at training time and are NOT verified. "
            "Use 'display' for anything user-facing."
        ),
    }


@router.post("/activate")
async def activate_model(req: ActivateRequest):
    """Legacy activation endpoint, now truthful.

    Kept for existing callers. It performs the same exact checks as
    ``/activate-exact`` but accepts the historical three-field identity. A
    mismatched analyzer or artifact is a 4xx, never a silent no-op reported as
    success.
    """
    try:
        result = registry.activate_exact(
            ModelIdentity(
                name=req.name,
                version=req.version,
                target_analyzer=req.target_analyzer,
            )
        )
    except ModelLifecycleError as exc:
        _http_error(exc)
    return _refresh_after(result.as_dict(), action="activation")


@router.get("/candidates/{name}/{version}")
async def inspect_candidate(
    name: str,
    version: str,
    target_analyzer: str | None = None,
    artifact_sha256: str | None = None,
    schema_id: str | None = None,
    contract_schema_id: str | None = None,
    feature_count: int | None = None,
):
    """Read-only inspection of one exact experimental candidate.

    Never copies, activates or rewrites anything. Reports the discovery root,
    the artifact and sidecar digests, the binding state, the declared capability
    and whether the requested identity matches. A missing root or sidecar is a
    precise 404, not a fallback to another version.
    """
    candidates = experimental_registry(registry.model_dir)
    identity = ModelIdentity(
        name=name,
        version=version,
        target_analyzer=target_analyzer,
        artifact_sha256=artifact_sha256,
        schema_id=schema_id,
        contract_schema_id=contract_schema_id,
        feature_count=feature_count,
    )
    try:
        return candidates.inspect_exact(identity)
    except ModelLifecycleError as exc:
        _http_error(exc)


@router.post("/activate-exact")
async def activate_exact(req: ExactIdentityRequest):
    """Activate exactly one model, verifying the persisted state before success."""
    try:
        result = registry.activate_exact(req.to_identity())
    except ModelLifecycleError as exc:
        _http_error(exc)
    return _refresh_after(result.as_dict(), action="activation")


@router.post("/deactivate-exact")
async def deactivate_exact(req: ExactIdentityRequest):
    """Deactivate exactly one model; siblings sharing ``pe`` are untouched."""
    try:
        result = registry.deactivate_exact(req.to_identity())
    except ModelLifecycleError as exc:
        _http_error(exc)
    return _refresh_after(result.as_dict(), action="deactivation")


@router.post("/deactivate-subtype")
async def deactivate_subtype(req: DeactivateSubtypeRequest):
    """Deactivate every model that explicitly declares one PE subtype.

    The WIN64 rollback path: legacy ``pe``-targeted models are included only when
    their own ``supported_pe_subtypes`` proves Win64 support. Win32 and universal
    models are never touched.
    """
    try:
        result = registry.deactivate_subtype(req.subtype)
    except ModelLifecycleError as exc:
        _http_error(exc)
    return _refresh_after(result.as_dict(), action="subtype deactivation")


@router.post("/refresh")
async def refresh_models():
    """Re-read model state in this API process after an external change.

    Scope is explicit: this process only. A multi-process deployment must call
    this in each process or restart the service.
    """
    try:
        analysis_executor.refresh_models()
    except Exception as exc:  # pragma: no cover - in-memory, defensive
        raise HTTPException(
            status_code=500,
            detail={"code": "refresh_failed", "detail": str(exc)},
        ) from exc
    return {
        "status": "refreshed",
        "scope": "api_process",
        "multi_process": (
            "Each API process must be refreshed or restarted; parse workers hold no models."
        ),
    }

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from malguard.core.capability_registry import capability_registry
from malguard.ml import metric_display
from malguard.ml.compatibility import compatibility_matrix
from malguard.ml.registry.model_registry import ModelRegistry

router = APIRouter(tags=["models"])
registry = ModelRegistry()


class ActivateRequest(BaseModel):
    name: str
    version: str
    target_analyzer: str = "universal"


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
                "n_features": prov.get("n_features")
                or len(model.get("feature_names") or []),
                "worst_evidence_class": prov.get("worst_evidence_class")
                or "unprovenanced",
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
    success = registry.activate(req.name, req.version, req.target_analyzer)
    if not success:
        raise HTTPException(status_code=404, detail="Model not found")
    return {"status": "activated", "name": req.name, "version": req.version}

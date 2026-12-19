from __future__ import annotations

import json
import math
from typing import NoReturn

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from malguard.common.utils.logger import get_logger
from malguard.core.capability_registry import capability_registry
from malguard.execution.executor import analysis_executor
from malguard.ml import metric_display
from malguard.ml.compatibility import compatibility_matrix
from malguard.ml.model_selection import (
    PRIMARY_ALGORITHM_FAMILIES,
    ROUTE_FILE_TYPES,
    SELECTION_POLICY_VERSION,
    ModelSelectionManager,
    _algorithm,
)
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelLifecycleError,
    ModelRegistry,
    experimental_registry,
)
from malguard.ml.unified_matrix import build_matrix
from malguard.security.authorization import is_admin

router = APIRouter(tags=["models"])
registry = ModelRegistry()

logger = get_logger("routes.models")


def _present_models(target_analyzer: str | None = None) -> list[dict]:
    """Read model sidecars and build their display data off the event loop."""
    models = registry.list_models(target_analyzer)
    for model in models:
        model["display"] = metric_display.display_block(model)
    return models


def _json_safe(value):
    """Replace non-finite floats with ``None`` so the response is valid JSON.

    Historical sidecars record NaN for metrics that could not be computed for a
    source with no samples. Those values are meaningful internally but are not
    JSON-compliant, and one of them used to fail the whole model list.
    """
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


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


def _models_body() -> str:
    """Build the model list response body.

    Encoding is the expensive half of this route: the payload is about 258 KB
    and serialising it costs roughly 11 ms, which on the event loop is exactly
    the kind of block the responsiveness check (C6) exists to catch. So the
    whole body, encoding included, is built in the worker thread.
    """
    payload = _json_safe({
        "models": _present_models(),
        "caveat": (
            "Raw 'metrics' are recorded at training time and are NOT verified. "
            "Use 'display' for anything user-facing: it withholds values that "
            "have not been independently reproduced. Per-metric evidence is at "
            "/api/v1/models/provenance."
        ),
    })
    return json.dumps(
        jsonable_encoder(payload),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )


@router.get("/")
async def list_models():
    """List models.

    ``models[].metrics`` is the raw recorded block and is unchanged, for
    existing consumers. ``models[].display`` is added: it withholds any value
    that is not independently reproduced and states why, so a client does not
    have to know the sidecar layout to avoid presenting an unverified number as
    a result. The top-level ``caveat`` applies to the whole response.
    """
    body = await run_in_threadpool(_models_body)
    return Response(content=body, media_type="application/json")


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
    models = await run_in_threadpool(registry.list_models)
    for model in models:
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
    return _json_safe({"records": records})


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


# ------------------------------------------------------------------ selection
# Literal paths must be declared BEFORE the {target_analyzer} wildcard below,
# otherwise FastAPI matches "algorithms", "routes", "selection" etc. as a
# target_analyzer value instead of the literal route.


def _selection_manager() -> ModelSelectionManager:
    """A per-request model selection manager (read-only side)."""
    return ModelSelectionManager()


def _routes() -> tuple[str, ...]:
    """The authoritative, discovered route inventory."""
    return _selection_manager().discover_routes()


def _require_admin(request: Request) -> None:
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None or not is_admin(principal):
        raise HTTPException(status_code=403, detail="Administrator role required.")


@router.get("/algorithms")
async def list_algorithms():
    """Exactly three supported ML algorithm families.

    Returns, for each family, how many production routes have compatible
    candidates, how many have validated evaluation evidence, and how many
    routes currently select this family. No pooled/global metrics are
    reported -- every figure is per-route and evidence-backed.
    """
    report = build_matrix()
    summary = {row["algorithm"]: row for row in report.summary()}
    result = []
    for family in PRIMARY_ALGORITHM_FAMILIES:
        row = summary[family]
        result.append(
            {
                "name": family,
                "compatible_routes": row["compatible_routes"],
                "technically_available_routes": row["technically_available_routes"],
                "production_routes": row["production_routes"],
                "model_route_combinations": row["model_route_combinations"],
                "validated_routes": row["validated_routes"],
                "selected_routes": row["selected_routes"],
                "candidate_records": row["candidate_records"],
                "training_coverage": row["training_coverage"],
                "total_routes": row["total_routes"],
            }
        )
    return {
        "algorithms": result,
        "total": len(PRIMARY_ALGORITHM_FAMILIES),
        "legacy_baselines": report.legacy_baselines,
    }


@router.get("/matrix")
async def get_unified_matrix():
    """Complete route × {Random Forest, XGBoost, LightGBM} matrix.

    Every route has exactly one cell per primary family, including an explicit
    state and reason when no real candidate exists. Historical versions stay in
    ``historical_version_count`` and never become extra coverage.
    """
    report = build_matrix()
    return _json_safe(
        {
            "cells": [vars(c) for c in report.cells],
            "routes": [
                {
                    "route": route,
                    "file_type": ROUTE_FILE_TYPES.get(route, "unknown"),
                }
                for route in _routes()
            ],
            "algorithms": report.summary(),
            "legacy_baselines": report.legacy_baselines,
            "policy_version": report.policy_version,
        }
    )


@router.get("/routes")
async def list_routes():
    """Authoritative production format routes served by the model registry."""
    return {
        "routes": [
            {
                "route": route,
                "file_type": ROUTE_FILE_TYPES.get(route, "unknown"),
            }
            for route in _routes()
        ]
    }


@router.get("/selection")
async def list_selection():
    """Full per-route selection matrix: selected candidate, algorithm, evidence
    class, and enforcement mode for every production route."""
    matrix = []
    for route in _routes():
        mgr = _selection_manager()
        rs = mgr.evaluate_candidates(route)
        entry = {
            "route": route,
            "file_type": rs.file_type,
            "selected_candidate": rs.selection.selected_candidate
            if rs.selection
            else None,
            "version": rs.selection.version if rs.selection else None,
            "algorithm": rs.selection.algorithm if rs.selection else None,
            "evidence_class": rs.selection.evidence_class if rs.selection else None,
            "selection_status": (
                "selected" if rs.selection else "unavailable"
            ),
            "enforcement_mode": rs.enforcement_mode,
            "effective_enforcement_mode": rs.effective_enforcement_mode,
            "enforcement_eligible": rs.enforcement_eligible,
            "enforcement_reason": rs.enforcement_reason,
            "candidate_count": len(rs.candidates),
            "eligible_count": len(rs.eligible_candidates),
        }
        matrix.append(entry)
    return {"matrix": matrix, "policy_version": SELECTION_POLICY_VERSION}


@router.get("/selection/history")
async def get_selection_history():
    """Append-only selection/override history (most recent first)."""
    mgr = _selection_manager()
    history = mgr.get_selection_history()
    history.reverse()
    return {"history": history}


@router.get("/selection/{route}")
async def get_route_selection(route: str):
    """Selection detail for one route: the winner, all candidates considered,
    and the selection explanation."""
    if route not in _routes():
        raise HTTPException(status_code=404, detail=f"unknown route {route!r}")
    mgr = _selection_manager()
    return mgr.explain_selection(route)


class OverrideRequest(BaseModel):
    candidate: str
    version: str
    reason: str | None = None


@router.post("/selection/{route}/override")
async def override_selection(route: str, req: OverrideRequest, request: Request):
    """Administrator override: select a specific candidate for a route.

    The candidate must exist for the route and pass artifact/contract
    verification. The override is persisted atomically and recorded in
    selection history. Automatic selection remains the default; this is an
    explicit operator decision.
    """
    _require_admin(request)
    if route not in _routes():
        raise HTTPException(status_code=404, detail=f"unknown route {route!r}")
    mgr = _selection_manager()
    try:
        name, _, version = req.candidate.rpartition(" v")
        if not version:
            name = req.candidate
            version = req.version
        selection = mgr.activate_selection(
            route,
            name,
            version,
            actor=getattr(
                getattr(request.state, "principal", None), "username", None
            ),
            override=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ModelLifecycleError as exc:
        _http_error(exc)
    return {"selection": selection.as_dict() if hasattr(selection, "as_dict") else selection}


class AlgorithmSelectionRequest(BaseModel):
    algorithm: str
    reason: str | None = None


@router.post("/selection/{route}/algorithm")
async def select_algorithm_for_route(
    route: str, req: AlgorithmSelectionRequest, request: Request
):
    """Select the exact candidate for one (production route, primary family).

    This is a genuine operator choice, not a display toggle: it resolves the
    candidate registered under that algorithm, requires its artifact to exist,
    and persists the selection through the same audited override path used by
    ``/selection/{route}/override``. If the family has no candidate for the
    route, or its artifact is missing, the request fails with an explicit
    reason. There is no substitution with a different family.
    """
    _require_admin(request)
    if route not in _routes():
        raise HTTPException(status_code=404, detail=f"unknown route {route!r}")
    if req.algorithm not in PRIMARY_ALGORITHM_FAMILIES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"unsupported algorithm {req.algorithm!r}; "
                f"expected one of {list(PRIMARY_ALGORITHM_FAMILIES)}"
            ),
        )
    mgr = _selection_manager()
    # Resolve from the candidate registry, not from the matrix cell: the cell
    # for a family depends on which family is currently selected, so a prior
    # selection could otherwise redirect this request to a different family.
    family = [
        meta
        for meta in mgr.discover_candidates(route)
        if _algorithm(meta) == req.algorithm
    ]
    if not family:
        raise HTTPException(
            status_code=404,
            detail=f"no {req.algorithm} candidate is registered for route {route!r}",
        )
    recorded = mgr.get_route_selection(route)
    current = next(
        (
            meta
            for meta in family
            if recorded
            and str(meta.get("name")) == recorded.selected_candidate
            and str(meta.get("version")) == recorded.version
        ),
        None,
    )
    if current is None:
        current = max(
            family,
            key=lambda meta: tuple(
                int(part) if part.isdigit() else 0
                for part in str(meta.get("version") or "").split(".")
            ),
        )
    name = str(current.get("name") or "")
    version = str(current.get("version") or "")
    from pathlib import Path

    from config.settings import settings

    artifact = Path(settings.model_dir) / f"{name}_v{version}.joblib"
    if not artifact.is_file():
        raise HTTPException(
            status_code=409,
            detail=(
                f"{name} v{version} is registered for {route!r} but its artifact "
                "file is missing; refusing to select it"
            ),
        )
    try:
        selection = mgr.activate_selection(
            route,
            name,
            version,
            actor=getattr(
                getattr(request.state, "principal", None), "username", None
            ),
            override=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ModelLifecycleError as exc:
        _http_error(exc)
    return _json_safe(
        {
            "selection": selection.as_dict()
            if hasattr(selection, "as_dict")
            else selection,
            "algorithm": req.algorithm,
            "candidate": name,
            "version": version,
            "artifact_sha256": selection.artifact_sha256,
            "enforcement_mode": selection.enforcement_mode,
            "note": req.reason or "",
        }
    )


@router.get("/candidates/{name}/{version}/verify")
async def verify_candidate_artifact(name: str, version: str):
    """Verify and load one exact candidate through the integrity-checked registry.

    This operation is administrator-only in the centralized access policy.
    A fresh registry deliberately bypasses its model cache so every invocation
    verifies the artifact bytes and sidecar binding before deserialization.
    """
    try:
        verifier = ModelRegistry(
            model_dir=registry.model_dir,
            production=True,
            create=False,
        )
        record = verifier.load(name, version)
        if record is None:
            raise HTTPException(
                status_code=404,
                detail=f"artifact for {name} v{version} not found",
            )
        model = record.model
        expected = len(record.feature_names or [])
        vector = (
            len(model.feature_names)
            if getattr(model, "feature_names", None)
            else getattr(model, "n_features_in_", None)
        )
    except HTTPException:
        raise
    except ModelLifecycleError as exc:
        _http_error(exc)
    except Exception as exc:
        # Avoid returning local filesystem paths, sidecar contents or parser
        # exception text to the API caller.
        raise HTTPException(
            status_code=422,
            detail=f"{name} v{version} could not be verified ({type(exc).__name__})",
        ) from exc
    return {
        "name": record.name,
        "version": record.version,
        "loadable": True,
        "feature_count": expected,
        "estimator_feature_count": int(vector) if vector is not None else None,
        "schema_matches": vector is None or int(vector) == expected,
        "report_only": record.report_only,
    }


@router.post("/selection/reevaluate")
async def reevaluate_selection(request: Request):
    """Re-run automatic selection for all routes and persist any changes.

    Admin-only. Clears the per-instance cache and re-evaluates every route
    from current sidecar evidence. Selection decisions that differ from the
    persisted file are written through ``activate_selection``.
    """
    _require_admin(request)
    mgr = _selection_manager()
    mgr._route_cache.clear()
    changed = []
    for route in _routes():
        rs = mgr.evaluate_candidates(route)
        if rs.selection:
            payload = mgr._load_persisted()
            existing = payload.get(route)
            desired = {
                "selected_candidate": rs.selection.selected_candidate,
                "version": rs.selection.version,
                "algorithm": rs.selection.algorithm,
                "artifact_sha256": rs.selection.artifact_sha256,
                "schema_id": rs.selection.schema_id,
                "selection_policy_version": rs.selection.selection_policy_version,
                "selection_reason": rs.selection.selection_reason,
                "selected_at": rs.selection.selected_at,
                "evidence_class": rs.selection.evidence_class,
                "enforcement_mode": rs.selection.enforcement_mode,
                "override": rs.selection.override,
            }
            if existing != desired:
                candidate = rs.selection.selected_candidate
                version = rs.selection.version
                if candidate is None or version is None:
                    logger.warning(
                        "Skipping activation for %s: selected_candidate=%s, version=%s",
                        route,
                        candidate,
                        version,
                    )
                else:
                    mgr.activate_selection(
                        route,
                        candidate,
                        version,
                        actor=getattr(
                            getattr(request.state, "principal", None), "username", None
                        ),
                        override=False,
                    )
                    changed.append(route)
    return {"reevaluated": changed, "policy_version": SELECTION_POLICY_VERSION}


@router.get("/{target_analyzer}")
async def list_models_for_analyzer(target_analyzer: str):
    filtered = await run_in_threadpool(_present_models, target_analyzer)
    active = await run_in_threadpool(registry.get_active_name, target_analyzer)
    return _json_safe({
        "models": filtered,
        "active": active,
        "caveat": (
            "Raw 'metrics' are recorded at training time and are NOT verified. "
            "Use 'display' for anything user-facing."
        ),
    })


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



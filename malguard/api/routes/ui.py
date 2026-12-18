"""Read-only JSON projections used by the React console.

These endpoints expose the *same* presentation data the Jinja pages already
render. They do not analyse, select or score anything: the registries, stores
and response builders they call are the production ones.
"""

from __future__ import annotations

import platform
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.api.routes.health import SERVICE_VERSION
from malguard.common.constants import ALL_EXTENSIONS, FileType
from malguard.common.redaction import redact_paths
from malguard.dashboard.presentation import build_capabilities
from malguard.dashboard.routes import (
    _capability_label,
    _explanation_state,
    _pe_subtype_label,
    _render_safe_response,
    _visible_history,
    signup_state,
)
from malguard.evidence.capabilities import capability_for
from malguard.history.query import MAX_PAGE_SIZE
from malguard.ml import metric_display
from malguard.ml.capability_view import NOT_VALIDATED_FOR_FORMAT_SUBTYPE, capability_view
from malguard.ml.engine import registered_schema_metadata
from malguard.ml.feature_glossary import definitions_for
from malguard.ml.inference import model_capability
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.security.authorization import AuthorizationError, authorize_analysis

router = APIRouter(tags=["ui"])


@router.get("/ui/bootstrap")
async def ui_bootstrap() -> dict[str, Any]:
    """Public, non-sensitive facts needed before a user signs in."""
    state = signup_state()
    capabilities = build_capabilities()

    registry = ModelRegistry()
    active_model = next(
        (
            record
            for record in sorted(
                registry.list_models(),
                key=lambda r: (r.get("name") or "", r.get("version") or ""),
            )
            if record.get("is_active")
        ),
        None,
    )
    provenance_metrics = ((active_model or {}).get("provenance") or {}).get("metrics") or {}
    accuracy = metric_display.generic_accuracy(provenance_metrics)
    auc = metric_display.resolve(provenance_metrics, "test_auc_roc")

    return {
        "capabilities": capabilities,
        "signup": {
            "open": state.open,
            "title": state.title,
            "explanation": state.explanation,
        },
        "runtime": {
            "app_version": SERVICE_VERSION,
            "python_version": platform.python_version(),
        },
        "max_upload_mb": settings.max_upload_size_mb,
        "extension_count": len(ALL_EXTENSIONS),
        "declared_format_count": sum(
            1 for file_type in FileType if file_type is not FileType.UNKNOWN
        ),
        "active_model": (
            {
                "name": active_model.get("name"),
                "version": active_model.get("version"),
                "algorithm": active_model.get("algorithm"),
                "feature_count": len(active_model.get("feature_names") or []),
            }
            if active_model
            else None
        ),
        "accuracy": asdict(accuracy),
        "auc": asdict(auc),
        "not_validated_message": NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
    }


@router.get("/ui/dashboard")
async def ui_dashboard(request: Request) -> dict[str, Any]:
    """Stats, bounded trend and recent analyses using the caller's scope."""
    query = _visible_history(request)
    counts = analysis_store.history_counts(query)
    stats = {
        "total": sum(counts.values()),
        "malicious": counts.get("malicious", 0),
        "suspicious": counts.get("suspicious", 0),
        "low_risk": counts.get("low_risk", 0),
        "benign": counts.get("benign", 0),
        "inconclusive": counts.get("inconclusive", 0),
        "failed": counts.get("failed", 0),
    }

    recent_page = analysis_store.history_page(query)
    recent = [
        {
            "id": analysis_id,
            "file_name": result.file_name,
            "file_type": result.file_type,
            "verdict": result.verdict,
            "status": result.status,
            "analysis_complete": (
                result.core_analysis_summary or {}
            ).get("analysis_complete"),
            "core_analysis_status": (
                result.core_analysis_summary or {}
            ).get("core_analysis_status"),
            "core_analysis_label": (
                result.core_analysis_summary or {}
            ).get("core_analysis_label"),
            "optional_enrichment_status": (
                result.core_analysis_summary or {}
            ).get("optional_enrichment_status"),
            "risk_level": result.risk_result.level,
            "risk_score": result.risk_result.score if result.is_scored else None,
            "is_scored": result.is_scored,
            "confidence": (
                result.ml_result.confidence
                if result.ml_result and result.ml_result.confidence is not None
                else None
            ),
            "created_at": (
                result.started_at.strftime("%Y-%m-%d %H:%M")
                if hasattr(result.started_at, "strftime")
                else str(result.started_at)[:16]
            ),
        }
        for analysis_id, result in recent_page.items
    ]

    confidences = [row["confidence"] for row in recent if row["confidence"] is not None]
    today = datetime.now().date()
    days = [today - timedelta(days=i) for i in range(9, -1, -1)]
    window = analysis_store.history_page(
        replace(
            query,
            page=1,
            page_size=MAX_PAGE_SIZE,
            date_from=days[0].isoformat(),
            date_to=today.isoformat(),
        )
    )
    per_day: dict[Any, dict[str, int]] = {
        day: {"total": 0, "malicious": 0} for day in days
    }
    for _, result in window.items:
        started = result.started_at
        day = started.date() if hasattr(started, "date") else None
        if day in per_day:
            per_day[day]["total"] += 1
            if result.verdict == "malicious":
                per_day[day]["malicious"] += 1

    risk = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for row in recent:
        if row["risk_level"] in risk:
            risk[row["risk_level"]] += 1

    principal = getattr(getattr(request, "state", None), "principal", None)
    admin = getattr(principal, "role", None) == "admin"
    return {
        "stats": stats,
        "avg_confidence": (
            sum(confidences) / len(confidences) if confidences else None
        ),
        "confidence_sample": len(confidences),
        "recent": recent,
        "recent_scope": (
            "the 10 most recent analyses across all users"
            if admin
            else "your 10 most recent analyses"
        ),
        "trend": {
            "labels": [day.strftime("%b %d") for day in days],
            "total": [per_day[day]["total"] for day in days],
            "malware": [per_day[day]["malicious"] for day in days],
            "scope": (
                f"Up to {MAX_PAGE_SIZE} most recent records in the last 10 days"
            ),
        },
        "risk": {
            "values": risk,
            "scope": "Risk levels across the 10 most recent analyses",
        },
    }


@router.get("/ui/analysis/{analysis_id}")
async def ui_analysis(request: Request, analysis_id: str) -> dict[str, Any]:
    """The analysis workspace context, shaped from stored evidence only."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    result = analysis_store.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=404, detail="Analysis not found") from exc

    response = build_analysis_response(analysis_id, result)
    capability = model_capability(response.model_name, response.model_version)
    view = capability_view(capability)
    ml_declined = not result.ml_result

    # Feature names come from the persisted explanation, so the explorer never
    # offers a definition (or a value) for a feature this analysis did not
    # actually score.
    local = response.local_explanation
    explained_features = (
        [
            str(item.get("feature"))
            for item in local.contributions
            if item.get("feature")
        ]
        if local is not None
        else []
    )

    return {
        "result": _render_safe_response(response),
        "security_intelligence": redact_paths(
            (result.analysis_evidence or {}).get("security_intelligence")
            if isinstance(result.analysis_evidence, dict)
            else None
        ),
        "top_features": (
            dict(
                sorted(
                    response.feature_importance.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )[:15]
            )
            if response.feature_importance
            else {}
        ),
        "local_explanation": response.local_explanation,
        "explanation_state": _explanation_state(response),
        "model_schema": registered_schema_metadata(response.schema_id),
        "feature_definitions": definitions_for(explained_features),
        "capability": view.as_context(),
        "evidence_capability": capability_for(response.file_name),
        "capability_label": _capability_label(capability),
        "pe_subtype_label": _pe_subtype_label(response.pe_subtype),
        "ml_declined": ml_declined,
        "ml_capability": capability,
        "not_validated_message": NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
    }

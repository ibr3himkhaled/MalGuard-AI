"""Alert management API.

Endpoints:

* ``GET /api/v1/alerts`` -- list alerts (filtered, paginated)
* ``GET /api/v1/alerts/{alert_id}`` -- get one alert
* ``POST /api/v1/alerts/{alert_id}/acknowledge`` -- acknowledge an alert
* ``POST /api/v1/alerts/{alert_id}/resolve`` -- resolve an alert
* ``POST /api/v1/alerts/{alert_id}/dismiss`` -- dismiss an alert

All endpoints are ownership-scoped through the watchlist entry: an analyst
sees only alerts for entries they own (or built-in entries), and
administrators see all.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.schemas import (
    AlertSchema,
)
from malguard.common.utils.logger import get_logger
from malguard.db.models.watchlist_alert import Alert
from malguard.forensics.watchlist_alerts import alert_store

logger = get_logger("routes.alerts")

router = APIRouter(tags=["alerts"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


def _alert_to_schema(row: Alert) -> AlertSchema:
    return AlertSchema(
        id=str(row.id),
        watchlist_entry_id=str(row.watchlist_entry_id),
        analysis_id=row.analysis_id,
        evidence_id=row.evidence_id,
        matched_indicator_type=row.matched_indicator_type,
        matched_indicator_value=row.matched_indicator_value,
        matched_indicator_defanged=row.matched_indicator_defanged,
        severity=row.severity,
        status=row.status,
        source_engine=row.source_engine,
        acknowledged_by=row.acknowledged_by,
        acknowledged_at=(
            row.acknowledged_at.isoformat() if row.acknowledged_at else None
        ),
        analyst_notes=row.analyst_notes,
        match_timestamp=row.match_timestamp.isoformat() if row.match_timestamp else "",
        created_at=row.created_at.isoformat() if row.created_at else "",
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )


@router.get("/", response_model=list[AlertSchema])
async def list_alerts(
    request: Request,
    status: str | None = Query(None, description="Filter by alert status"),
    severity: str | None = Query(None, description="Filter by severity"),
    indicator_type: str | None = Query(
        None, description="Filter by matched indicator type"
    ),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List alerts visible to the caller."""
    owner = _require_principal(request)
    alerts = alert_store.list_alerts(
        owner=owner,
        status=status,
        severity=severity,
        indicator_type=indicator_type,
        limit=limit,
        offset=offset,
    )
    return [_alert_to_schema(a) for a in alerts]


@router.get("/{alert_id}", response_model=AlertSchema)
async def get_alert(
    request: Request,
    alert_id: str,
):
    """Get one alert by id."""
    owner = _require_principal(request)
    alert = alert_store.get_alert(alert_id, owner=owner)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_to_schema(alert)


@router.post("/{alert_id}/acknowledge", response_model=AlertSchema)
async def acknowledge_alert(
    request: Request,
    alert_id: str,
):
    """Acknowledge an alert."""
    owner = _require_principal(request)
    alert = alert_store.acknowledge_alert(
        alert_id, owner=owner, acknowledged_by=owner.username
    )
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_to_schema(alert)


@router.post("/{alert_id}/resolve", response_model=AlertSchema)
async def resolve_alert(
    request: Request,
    alert_id: str,
):
    """Resolve an alert."""
    owner = _require_principal(request)
    alert = alert_store.resolve_alert(alert_id, owner=owner)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_to_schema(alert)


@router.post("/{alert_id}/dismiss", response_model=AlertSchema)
async def dismiss_alert(
    request: Request,
    alert_id: str,
):
    """Dismiss an alert."""
    owner = _require_principal(request)
    alert = alert_store.dismiss_alert(alert_id, owner=owner)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_to_schema(alert)


__all__ = [
    "router",
]

"""Watchlist management API.

Endpoints:

* ``POST /api/v1/watchlist`` -- create a watchlist entry
* ``GET /api/v1/watchlist`` -- list watchlist entries (filtered, paginated)
* ``GET /api/v1/watchlist/{entry_id}`` -- get one watchlist entry
* ``PATCH /api/v1/watchlist/{entry_id}`` -- update a watchlist entry
* ``DELETE /api/v1/watchlist/{entry_id}`` -- delete a watchlist entry

All endpoints are ownership-scoped: built-in entries are visible to everyone;
custom entries only to their owner and administrators.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.schemas import (
    WATCHLIST_INDICATOR_TYPES_API,
    WatchlistEntryCreateRequest,
    WatchlistEntrySchema,
    WatchlistEntryUpdateRequest,
)
from malguard.common.utils.logger import get_logger
from malguard.db.models.watchlist_alert import WatchlistEntry
from malguard.forensics.watchlist_alerts import watchlist_store
from malguard.security_intelligence.ioc.models import IOC
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer
from malguard.security_intelligence.ioc.validator import IOCValidator

logger = get_logger("routes.watchlist")

router = APIRouter(tags=["watchlist"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


def _validate_and_normalize_indicator(
    indicator_type: str, original_value: str
) -> tuple[str, str]:
    """Validate and normalize an indicator value.

    Returns (normalized_value, defanged_value). Raises ValueError if the
    indicator is malformed or unsupported.
    """
    if indicator_type not in WATCHLIST_INDICATOR_TYPES_API:
        raise ValueError(f"unsupported indicator type: {indicator_type!r}")
    ioc = IOC(
        indicator_type=indicator_type,
        original_value=original_value,
    )
    ioc = IOCValidator().validate(ioc)
    if ioc.validation_status != "valid":
        raise ValueError(f"invalid {indicator_type}: {original_value!r}")
    ioc = IOCNormalizer().normalize(ioc)
    if not ioc.normalized_value:
        raise ValueError(f"could not normalize {indicator_type}: {original_value!r}")
    return ioc.normalized_value, ioc.defanged


def _entry_to_schema(row: WatchlistEntry) -> WatchlistEntrySchema:
    return WatchlistEntrySchema(
        id=str(row.id),
        indicator_type=row.indicator_type,
        original_value=row.original_value,
        normalized_value=row.normalized_value,
        description=row.description,
        severity=row.severity,
        tags=list(row.tags or []),
        enabled=row.enabled,
        is_builtin=row.is_builtin,
        owner_id=str(row.owner_id) if row.owner_id else None,
        owner_username=row.owner_username,
        created_at=row.created_at.isoformat() if row.created_at else "",
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )


@router.post("/", response_model=WatchlistEntrySchema, status_code=201)
async def create_watchlist_entry(
    request: Request,
    payload: WatchlistEntryCreateRequest,
):
    """Create a new watchlist entry.

    The indicator value is validated and normalized before storage. Malformed
    or unsupported indicators are rejected with 400.
    """
    owner = _require_principal(request)
    try:
        normalized, _defanged = _validate_and_normalize_indicator(
            payload.indicator_type, payload.original_value
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        entry = watchlist_store.create_entry(
            indicator_type=payload.indicator_type,
            original_value=payload.original_value,
            normalized_value=normalized,
            description=payload.description,
            severity=payload.severity,
            tags=list(payload.tags or []),
            owner=owner,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _entry_to_schema(entry)


@router.get("/", response_model=list[WatchlistEntrySchema])
async def list_watchlist_entries(
    request: Request,
    indicator_type: str | None = Query(None, description="Filter by indicator type"),
    enabled: bool | None = Query(None, description="Filter by enabled state"),
    severity: str | None = Query(None, description="Filter by severity"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List watchlist entries visible to the caller."""
    owner = _require_principal(request)
    entries = watchlist_store.list_entries(
        owner=owner,
        indicator_type=indicator_type,
        enabled=enabled,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return [_entry_to_schema(e) for e in entries]


@router.get("/{entry_id}", response_model=WatchlistEntrySchema)
async def get_watchlist_entry(
    request: Request,
    entry_id: str,
):
    """Get one watchlist entry by id."""
    owner = _require_principal(request)
    entry = watchlist_store.get_entry(entry_id, owner=owner)
    if entry is None:
        raise HTTPException(status_code=404, detail="Watchlist entry not found")
    return _entry_to_schema(entry)


@router.patch("/{entry_id}", response_model=WatchlistEntrySchema)
async def update_watchlist_entry(
    request: Request,
    entry_id: str,
    payload: WatchlistEntryUpdateRequest,
):
    """Update a watchlist entry."""
    owner = _require_principal(request)
    try:
        entry = watchlist_store.update_entry(
            entry_id,
            owner=owner,
            description=payload.description,
            severity=payload.severity,
            tags=payload.tags,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if entry is None:
        raise HTTPException(status_code=404, detail="Watchlist entry not found")
    return _entry_to_schema(entry)


@router.delete("/{entry_id}", status_code=204)
async def delete_watchlist_entry(
    request: Request,
    entry_id: str,
):
    """Delete a watchlist entry. Built-in entries cannot be deleted."""
    owner = _require_principal(request)
    try:
        ok = watchlist_store.delete_entry(entry_id, owner=owner)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Watchlist entry not found")
    return None


__all__ = [
    "router",
]

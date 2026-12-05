"""Phase 12 Retro-Hunt / rescan API.

Ownership-scoped, RBAC-aware, bounded. No absolute storage paths exposed.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from config.settings import settings
from malguard.api.schemas import (
    RescanJobCreateRequest,
    RescanJobListResponse,
    RescanJobResponse,
    RescanPreviewResponse,
    RescanRecordsResponse,
    RescanScheduleRequest,
    RescanScheduleResponse,
)
from malguard.common.utils.logger import get_logger
from malguard.forensics.rescan_store import rescan_store
from malguard.security.authorization import is_admin

logger = get_logger("routes.rescan")

router = APIRouter(tags=["rescan"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require(request: Request):
    p = _principal(request)
    if p is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return p


def _admin_required(request: Request):
    p = _require(request)
    if not is_admin(p):
        raise HTTPException(status_code=403, detail="admin role required")
    return p


@router.get("/rescan/eligibility", response_model=RescanPreviewResponse)
async def preview_rescan(
    request: Request,
    criteria_type: str = Query("all_eligible_retained"),
    file_type: str | None = Query(None),
    case_id: str | None = Query(None),
    start: str | None = Query(None),
    end: str | None = Query(None),
):
    principal = _require(request)
    criteria = {k: v for k, v in {"file_type": file_type, "case_id": case_id, "start": start, "end": end}.items() if v}
    data = rescan_store.preview_eligibility(criteria_type, criteria, principal, is_admin(principal))
    return RescanPreviewResponse(**data)


@router.post("/rescan/jobs", response_model=RescanJobResponse)
async def create_rescan_job(request: Request, payload: RescanJobCreateRequest):
    principal = _require(request)
    if payload.criteria_type not in {"all_eligible_retained", "date_range", "file_type", "analysis_ids", "case_id", "detection_update"}:
        raise HTTPException(status_code=400, detail="unsupported criteria_type")
    job = rescan_store.create_job(
        criteria_type=payload.criteria_type,
        criteria=payload.criteria or {},
        owner=principal,
        include_all=is_admin(principal),
        job_type=payload.job_type or "manual",
    )
    return RescanJobResponse(**job)


@router.get("/rescan/jobs", response_model=RescanJobListResponse)
async def list_rescan_jobs(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    principal = _require(request)
    data = rescan_store.list_jobs(owner=principal, include_all=is_admin(principal), limit=limit, offset=offset)
    return RescanJobListResponse(items=[RescanJobResponse(**i) for i in data["items"]], limit=data["limit"], offset=data["offset"])


@router.get("/rescan/jobs/{job_id}", response_model=RescanJobResponse)
async def get_rescan_job(job_id: str, request: Request):
    principal = _require(request)
    job = rescan_store.get_job(job_id, owner=principal, include_all=is_admin(principal))
    if not job:
        raise HTTPException(status_code=404, detail="Rescan job not found")
    return RescanJobResponse(**job)


@router.post("/rescan/jobs/{job_id}/cancel", response_model=RescanJobResponse)
async def cancel_rescan_job(job_id: str, request: Request):
    principal = _require(request)
    job = rescan_store.cancel_job(job_id, owner=principal, include_all=is_admin(principal))
    if not job:
        raise HTTPException(status_code=404, detail="Rescan job not found")
    return RescanJobResponse(**job)


@router.get("/rescan/jobs/{job_id}/records", response_model=RescanRecordsResponse)
async def get_rescan_job_records(job_id: str, request: Request, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    principal = _require(request)
    data = rescan_store.list_job_records(job_id, owner=principal, include_all=is_admin(principal), limit=limit, offset=offset)
    if not data:
        raise HTTPException(status_code=404, detail="Rescan job not found")
    return RescanRecordsResponse(**data)


@router.get("/analyses/{analysis_id}/rescans", response_model=RescanRecordsResponse)
async def get_analysis_rescans(analysis_id: str, request: Request):
    principal = _require(request)
    data = rescan_store.list_analysis_rescans(analysis_id, owner=principal, include_all=is_admin(principal))
    return RescanRecordsResponse(job_id=None, items=data["items"], total=data["total"])


@router.get("/rescan/schedules", response_model=list[RescanScheduleResponse])
async def list_schedules(request: Request):
    principal = _admin_required(request)
    return [RescanScheduleResponse(**s) for s in rescan_store.list_schedules(owner=principal, include_all=True)]


@router.post("/rescan/schedules", response_model=RescanScheduleResponse)
async def create_schedule(request: Request, payload: RescanScheduleRequest):
    principal = _admin_required(request)
    data = rescan_store.upsert_schedule(schedule_id=None, payload=payload.model_dump(), owner=principal)
    return RescanScheduleResponse(**data)


@router.put("/rescan/schedules/{schedule_id}", response_model=RescanScheduleResponse)
async def update_schedule(schedule_id: str, request: Request, payload: RescanScheduleRequest):
    principal = _admin_required(request)
    data = rescan_store.upsert_schedule(schedule_id=schedule_id, payload=payload.model_dump(), owner=principal)
    return RescanScheduleResponse(**data)


@router.get("/rescan/config")
async def get_rescan_config(request: Request):
    _require(request)
    return {
        "retention_enabled": bool(settings.retention_enabled),
        "scheduler_enabled": bool(settings.scheduler_enabled),
        "rescan_max_concurrent_jobs": int(settings.rescan_max_concurrent_jobs),
        "rescan_max_samples_per_job": int(settings.rescan_max_samples_per_job),
        "rescan_timeout_seconds": int(settings.rescan_timeout_seconds),
        "retention_days": int(settings.retention_days),
        "retention_max_total_mb": int(settings.retention_max_total_mb),
        "retention_max_sample_mb": int(settings.retention_max_sample_mb),
    }


@router.post("/rescan/retention/cleanup")
async def cleanup_retention(request: Request):
    _admin_required(request)
    from malguard.forensics.retention import retention_store
    return retention_store.cleanup_expired()

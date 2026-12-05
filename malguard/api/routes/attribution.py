"""Phase 11 attribution API.

Deterministic, evidence-backed family/campaign attribution. Ownership-scoped;
no invented names; analyst reviews preserve original machine attribution.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.analysis_store import analysis_store
from malguard.api.schemas import (
    AttributionResponse,
    AttributionReviewCreateRequest,
    AttributionReviewResponse,
)
from malguard.common.utils.logger import get_logger
from malguard.forensics.attribution import attribution_store
from malguard.forensics.similarity import similarity_store

logger = get_logger("routes.attribution")

router = APIRouter(tags=["attribution"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


async def _thread(func, *args, **kwargs):
    return await asyncio.to_thread(func, *args, **kwargs)


def _visible_analysis_or_404(analysis_id: str, request: Request):
    principal = _require_principal(request)
    visible = analysis_store.visible_to(
        analysis_id,
        getattr(principal, "user_id", None),
        include_all=bool(getattr(principal, "is_admin", False)),
    )
    result = analysis_store.get(analysis_id) if visible else None
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return result, principal


@router.get("/analyze/{analysis_id}/attribution", response_model=AttributionResponse)
async def get_attribution(analysis_id: str, request: Request, refresh: bool = Query(False)):
    result, principal = _visible_analysis_or_404(analysis_id, request)
    if refresh:
        si = (result.analysis_evidence or {}).get("security_intelligence") if getattr(result, "analysis_evidence", None) else None
        sample_sha = getattr(result, "sha256", None)
        similar = []
        if sample_sha:
            try:
                sim = await _thread(
                    similarity_store.find_similar,
                    sample_sha256=sample_sha,
                    owner_user_id=getattr(principal, "user_id", None),
                    include_all=bool(getattr(principal, "is_admin", False)),
                    limit=10,
                    offset=0,
                )
                similar = sim.get("matches", []) if isinstance(sim, dict) else []
            except Exception:
                similar = []
        payload = await _thread(attribution_store.record_system, result, analysis_id=analysis_id, si_payload=si, similar_matches=similar)
    else:
        payload = await _thread(attribution_store.get_current, analysis_id)
        if not payload.get("family") and not payload.get("campaign"):
            si = (result.analysis_evidence or {}).get("security_intelligence") if getattr(result, "analysis_evidence", None) else None
            sample_sha = getattr(result, "sha256", None)
            similar = []
            if sample_sha:
                try:
                    sim = await _thread(
                        similarity_store.find_similar,
                        sample_sha256=sample_sha,
                        owner_user_id=getattr(principal, "user_id", None),
                        include_all=bool(getattr(principal, "is_admin", False)),
                        limit=10,
                        offset=0,
                    )
                    similar = sim.get("matches", []) if isinstance(sim, dict) else []
                except Exception:
                    similar = []
            payload = await _thread(attribution_store.record_system, result, analysis_id=analysis_id, si_payload=si, similar_matches=similar)
    payload["reviews"] = await _thread(attribution_store.list_reviews, analysis_id)
    return payload


@router.post("/analyze/{analysis_id}/attribution/{attribution_id}/review", response_model=AttributionReviewResponse)
async def review_attribution(analysis_id: str, attribution_id: str, body: AttributionReviewCreateRequest, request: Request):
    _, principal = _visible_analysis_or_404(analysis_id, request)
    decision = body.decision.strip().lower()
    if decision not in {"accept", "reject", "correct", "inconclusive"}:
        raise HTTPException(status_code=400, detail="Invalid decision")
    if decision == "correct" and not (body.corrected_name and body.corrected_kind):
        raise HTTPException(status_code=400, detail="corrected_name and corrected_kind required for correction")
    review = await _thread(
        attribution_store.add_review,
        analysis_id,
        attribution_id,
        reviewer=getattr(principal, "username", "analyst"),
        decision=decision,
        corrected_name=body.corrected_name,
        corrected_kind=body.corrected_kind,
        notes=body.notes,
    )
    if review is None:
        raise HTTPException(status_code=404, detail="Attribution not found")
    return review


@router.get("/attribution/families")
async def list_families(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    principal = _require_principal(request)
    from sqlalchemy import func, or_, select
    from malguard.db.models.analysis import Analysis
    from malguard.db.models.attribution import AnalysisAttribution, MalwareFamily
    from malguard.db.session import session_scope

    def _q():
        with session_scope() as db:
            rows = db.execute(select(MalwareFamily).order_by(MalwareFamily.verified.desc(), MalwareFamily.name.asc()).limit(limit).offset(offset)).scalars().all()
            total = db.execute(select(func.count()).select_from(MalwareFamily)).scalar() or 0
            items = []
            for r in rows:
                q = select(func.count()).select_from(AnalysisAttribution).join(Analysis, Analysis.external_id == AnalysisAttribution.analysis_id).where(
                    AnalysisAttribution.family_id == r.id, AnalysisAttribution.is_current.is_(True)
                )
                if not bool(getattr(principal, "is_admin", False)):
                    q = q.where(or_(Analysis.owner_id == getattr(principal, "user_id", None), Analysis.owner_username == getattr(principal, "username", None)))
                count = db.execute(q).scalar() or 0
                items.append({"id": str(r.id), "name": r.name, "verified": r.verified, "source": r.source, "attribution_count": int(count), "created_at": r.created_at.isoformat() if r.created_at else None})
            return {"items": items, "total": int(total), "limit": limit, "offset": offset}
    return await _thread(_q)


@router.get("/attribution/campaigns")
async def list_campaigns(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    principal = _require_principal(request)
    from sqlalchemy import func, or_, select
    from malguard.db.models.analysis import Analysis
    from malguard.db.models.attribution import AnalysisAttribution, Campaign
    from malguard.db.session import session_scope

    def _q():
        with session_scope() as db:
            rows = db.execute(select(Campaign).order_by(Campaign.created_at.desc()).limit(limit).offset(offset)).scalars().all()
            total = db.execute(select(func.count()).select_from(Campaign)).scalar() or 0
            items = []
            for r in rows:
                q = select(func.count()).select_from(AnalysisAttribution).join(Analysis, Analysis.external_id == AnalysisAttribution.analysis_id).where(
                    AnalysisAttribution.campaign_id == r.id, AnalysisAttribution.is_current.is_(True)
                )
                if not bool(getattr(principal, "is_admin", False)):
                    q = q.where(or_(Analysis.owner_id == getattr(principal, "user_id", None), Analysis.owner_username == getattr(principal, "username", None)))
                count = db.execute(q).scalar() or 0
                items.append({"id": str(r.id), "name": r.name, "campaign_key": r.campaign_key, "status": r.status, "verified": r.verified, "source": r.source, "attribution_count": int(count), "summary": r.summary or {}, "created_at": r.created_at.isoformat() if r.created_at else None})
            return {"items": items, "total": int(total), "limit": limit, "offset": offset}
    return await _thread(_q)
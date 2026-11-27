"""Cross-analysis sample similarity API.

Endpoints:

* ``GET /api/v1/samples/{sample_id}/similar`` -- discover every accessible
  sample that is similar to the given sample, based on persistent Security
  Intelligence fingerprints.
* ``GET /api/v1/similar/clusters`` -- list connected components of similar
  samples (similarity clusters).

Both are ownership-scoped: an analyst never discovers another user's sample
through similarity search.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.schemas import SimilarClustersResponse, SimilarMatchesResponse
from malguard.common.utils.logger import get_logger
from malguard.forensics.similarity import similarity_store

logger = get_logger("routes.similarity")

router = APIRouter(tags=["threat-intel"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


@router.get("/samples/{sample_id}/similar", response_model=SimilarMatchesResponse)
async def similar_samples(
    request: Request,
    sample_id: str,
    algorithm: str | None = Query(
        None, description="Fingerprint algorithm: sha256_exact, simhash, tlsh"
    ),
    file_type: str | None = Query(None, description="Filter by file type"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """Find samples similar to the given sample.

    Uses persistent Security Intelligence fingerprints (sha256_exact for exact
    matches, simhash for structural similarity). Results are ownership-scoped
    and paginated.
    """
    _require_principal(request)
    try:
        result = await _similar_samples(
            sample_sha256=sample_id,
            owner_user_id=_principal(request).user_id,
            include_all=_is_admin(request),
            file_type=file_type,
            algorithm=algorithm,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return result


async def _similar_samples(
    *,
    sample_sha256: str,
    owner_user_id: str,
    include_all: bool,
    file_type: str | None,
    algorithm: str | None,
    limit: int,
    offset: int,
):
    return await _run(
        similarity_store.find_similar,
        sample_sha256=sample_sha256,
        owner_user_id=owner_user_id,
        include_all=include_all,
        file_type=file_type,
        algorithm=algorithm,
        limit=limit,
        offset=offset,
    )


@router.get("/clusters", response_model=SimilarClustersResponse)
async def similar_clusters(
    request: Request,
    file_type: str | None = Query(None, description="Filter by file type"),
    min_cluster_size: int = Query(2, ge=1),
    limit: int = Query(50, ge=1, le=200),
):
    """List connected components of similar samples (similarity clusters).

    Samples are grouped when they share an exact fingerprint or have a
    SimHash similarity at or above the threshold. Results are ownership-scoped
    and bounded.
    """
    _require_principal(request)
    try:
        result = await _run(
            similarity_store.clusters,
            owner_user_id=_principal(request).user_id,
            include_all=_is_admin(request),
            file_type=file_type,
            min_cluster_size=min_cluster_size,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"clusters": result}


def _is_admin(request: Request) -> bool:
    principal = _principal(request)
    return bool(principal and getattr(principal, "role", "") == "admin")


async def _run(func, *args, **kwargs):
    import asyncio

    return await asyncio.to_thread(func, *args, **kwargs)

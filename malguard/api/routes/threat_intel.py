"""Cross-analysis IOC pivot and threat relationship graph API.

Endpoints:

* ``GET /api/v1/threat-intel/pivot`` -- from one normalized indicator,
  discover every accessible analysis, sample, and case that references it.
* ``GET /api/v1/threat-intel/graph`` -- an evidence-backed relationship graph
  seeded from an analysis, a case, or an indicator.

Both are ownership-scoped: an analyst never discovers another user's analysis
through a shared indicator. Reads run off the event loop via
``asyncio.to_thread`` because they hit the relational store.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.schemas import GraphResponse, PivotResponse
from malguard.common.utils.logger import get_logger
from malguard.forensics.ioc_index import ioc_index

logger = get_logger("routes.threat_intel")

router = APIRouter(tags=["threat-intel"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


async def _thread(func, *args, **kwargs):
    return await asyncio.to_thread(func, *args, **kwargs)


# ---------------------------------------------------------------- pivot

@router.get("/pivot", response_model=PivotResponse)
async def pivot(
    request: Request,
    indicator_type: str = Query(
        ...,
        description="sha256, sha1, md5, ipv4, ipv6, domain, url",
    ),
    value: str = Query(..., description="Normalized indicator value to pivot on."),
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
):
    """Discover every accessible analysis referencing one indicator.

    Matching is exact on the normalized value -- no substring matching -- so
    domains, IPs, hashes, and URLs are compared consistently with the IOC
    normalizer. Results are ownership-scoped and paginated.
    """
    owner = _require_principal(request)
    try:
        result = await _thread(
            ioc_index.find_observations,
            indicator_type,
            value,
            owner,
            include_all=bool(owner and owner.is_admin),
            limit=page_size,
            offset=(page - 1) * page_size,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return PivotResponse(
        indicator_type=result["indicator_type"],
        normalized_value=result["normalized_value"],
        total=result["total"],
        offset=result["offset"],
        limit=result["limit"],
        has_more=result["has_more"],
        observations=result["observations"],
    )


# ---------------------------------------------------------------- graph

@router.get("/graph", response_model=GraphResponse)
async def graph(
    request: Request,
    analysis_id: str | None = Query(None, description="Seed the graph from one analysis."),
    case_id: str | None = Query(None, description="Seed the graph from one case."),
    indicator_type: str | None = Query(
        None, description="Seed the graph from one indicator type."
    ),
    value: str | None = Query(None, description="Seed the graph from one indicator value."),
    max_nodes: int = Query(50, ge=1, le=200),
    max_depth: int = Query(2, ge=1, le=2),
):
    """Return an evidence-backed relationship graph.

    Exactly one of ``analysis_id``, ``case_id``, or
    ``(indicator_type, value)`` should be supplied. Nodes and edges are
    bounded by ``max_nodes`` and ``max_depth`` and filtered to records the
    caller may access.
    """
    owner = _require_principal(request)
    try:
        result = await _thread(
            ioc_index.graph,
            analysis_id=analysis_id,
            case_id=case_id,
            indicator_type=indicator_type,
            value=value,
            owner=owner,
            include_all=bool(owner and owner.is_admin),
            max_nodes=max_nodes,
            max_depth=max_depth,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return GraphResponse(
        nodes=result["nodes"],
        edges=result["edges"],
        seed=result["seed"],
        truncated=result["truncated"],
        node_count=result["node_count"],
        edge_count=result["edge_count"],
    )

"""Investigation Workspace API: cases, analysis linking, notes, timeline, export.

Follows the existing route conventions:

* Every read/write is ownership-scoped through :class:`malguard.api.analysis_store.AnalysisStore`
  and :func:`malguard.security.authorization.authorize_analysis`.
* Refusals return 404 (not 403) so an id probe cannot confirm a case exists.
* PDF rendering and ZIP building run off the event loop via ``asyncio.to_thread``.
* Original malware binaries are never included in an export.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from malguard.api.analysis_store import analysis_store
from malguard.api.schemas import (
    CaseCreateRequest,
    CaseEvidenceResponse,
    CaseListResponse,
    CaseResponse,
    CaseUpdateRequest,
    EvidenceItemSchema,
    ExportResponse,
    LinkAnalysisRequest,
    NoteCreateRequest,
    NoteResponse,
    TimelineEventResponse,
    TimelineResponse,
)
from malguard.common.utils.logger import get_logger
from malguard.forensics.case_store import case_store
from malguard.forensics.evidence_package import evidence_package
from malguard.security.access_control import Principal
from malguard.security.authorization import (
    AuthorizationError,
    authorize_analysis,
    is_admin,
)

logger = get_logger("routes.cases")

router = APIRouter(tags=["investigation"])

#: The export is delivered as a download; the build itself happens in a temp
#: dir that is removed by the builder after the ZIP is written.
EXPORT_DOWNLOAD_NAME = "MalGuard_Case_Export.zip"


def _principal(request: Request) -> Principal | None:
    return getattr(getattr(request, "state", None), "principal", None)


def _visible_case_or_404(case_id: str, request: Request):
    """Fetch a case the caller may see, or raise 404 (never 403)."""
    principal = _principal(request)
    case = case_store.get_case(case_id, owner=principal)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


def _case_response(case) -> CaseResponse:
    return CaseResponse(
        case_id=case.case_id,
        case_number=getattr(case, "case_number", case.case_id),
        title=case.title,
        description=case.description,
        status=case.status,
        owner_username=case.assigned_analyst,
        created_at=case.created_at,
        updated_at=case.updated_at,
        closed_at=None,
        linked_analyses=list(case.related_analysis_ids),
        analyst_notes=list(case.analyst_notes),
    )


# ---------------------------------------------------------------- cases

@router.post("", response_model=CaseResponse, status_code=201)
async def create_case(request: Request, payload: CaseCreateRequest):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        case = case_store.create_case(
            title=payload.title,
            description=payload.description,
            status=payload.status,
            owner=principal,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _case_response(case)


@router.get("", response_model=CaseListResponse)
async def list_cases(
    request: Request,
    limit: int = 100,
    offset: int = 0,
    status: str | None = None,
):
    principal = _principal(request)
    include_all = bool(principal and is_admin(principal))
    cases = case_store.list_cases(
        owner=principal,
        include_all=include_all,
        status=status,
        limit=limit,
        offset=offset,
    )
    return CaseListResponse(
        items=[_case_response(c) for c in cases],
        total=len(cases),
        limit=min(max(int(limit), 1), 500),
        offset=max(int(offset), 0),
    )


@router.get("/{case_id}", response_model=CaseResponse)
async def get_case(case_id: str, request: Request):
    case = _visible_case_or_404(case_id, request)
    return _case_response(case)


@router.patch("/{case_id}", response_model=CaseResponse)
async def update_case(case_id: str, request: Request, payload: CaseUpdateRequest):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        case = case_store.update_case(
            case_id,
            owner=principal,
            title=payload.title,
            description=payload.description,
            status=payload.status,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return _case_response(case)


@router.delete("/{case_id}", status_code=204)
async def delete_case(case_id: str, request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    ok = case_store.delete_case(case_id, owner=principal)
    if not ok:
        raise HTTPException(status_code=404, detail="Case not found")
    return None


# ------------------------------------------------- analysis associations

@router.post("/{case_id}/analyses", response_model=CaseResponse)
async def link_analysis(case_id: str, request: Request, payload: LinkAnalysisRequest):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    # The analysis must exist and be visible to the caller before linking.
    try:
        authorize_analysis(
            principal,
            payload.analysis_id,
            owner_id=analysis_store.owner_identity_of(payload.analysis_id),
        )
    except AuthorizationError as exc:
        logger.warning(
            "principal %s refused to link analysis %s: %s",
            getattr(principal, "username", "<anonymous>"),
            payload.analysis_id,
            exc.message,
        )
        raise HTTPException(status_code=404, detail="Analysis not found") from exc
    ok = case_store.link_analysis(case_id, payload.analysis_id, owner=principal)
    if not ok:
        raise HTTPException(status_code=404, detail="Case or analysis not found")
    return _case_response(case_store.get_case(case_id, owner=principal))


@router.delete("/{case_id}/analyses/{analysis_id}", response_model=CaseResponse)
async def unlink_analysis(case_id: str, analysis_id: str, request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    ok = case_store.unlink_analysis(case_id, analysis_id, owner=principal)
    if not ok:
        raise HTTPException(status_code=404, detail="Case, analysis, or link not found")
    return _case_response(case_store.get_case(case_id, owner=principal))


# ---------------------------------------------------------------- evidence

@router.get("/{case_id}/evidence", response_model=CaseEvidenceResponse)
async def case_evidence(case_id: str, request: Request):
    _visible_case_or_404(case_id, request)
    case = case_store.get_case(case_id, owner=_principal(request))
    analyses: dict[str, list[EvidenceItemSchema]] = {}
    total = 0
    for analysis_id in case.related_analysis_ids:
        page = analysis_store.list_evidence(
            analysis_id,
            owner_user_id=(_principal(request).user_id if _principal(request) else None),
            include_all=bool(_principal(request) and is_admin(_principal(request))),
            limit=500,
            offset=0,
        )
        items: list[EvidenceItemSchema] = []
        if page:
            for row in page.get("items") or []:
                items.append(
                    EvidenceItemSchema(
                        evidence_id=row.get("evidence_id", ""),
                        engine=row.get("engine", ""),
                        component=row.get("component", ""),
                        finding_type=row.get("finding_type", ""),
                        indicator_type=row.get("indicator_type"),
                        indicator_value=row.get("indicator_value"),
                        severity=row.get("severity", "informational"),
                        confidence=row.get("confidence"),
                        source=row.get("source"),
                        attck_technique_id=row.get("attck_technique_id"),
                        observed_at=row.get("observed_at"),
                    )
                )
        analyses[analysis_id] = items
        total += len(items)
    return CaseEvidenceResponse(
        case_id=case_id,
        analyses=analyses,
        total_evidence=total,
    )


# ---------------------------------------------------------------- notes

@router.post("/{case_id}/notes", response_model=NoteResponse, status_code=201)
async def add_note(case_id: str, request: Request, payload: NoteCreateRequest):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    note = case_store.add_note(case_id, payload.content, owner=principal)
    if note is None:
        raise HTTPException(status_code=404, detail="Case not found or empty note")
    return NoteResponse(
        id=str(note.id),
        content=note.content,
        created_by=note.created_by,
        created_at=note.created_at.isoformat() if note.created_at else "",
    )


# ---------------------------------------------------------------- timeline

@router.get("/{case_id}/timeline", response_model=TimelineResponse)
async def case_timeline(case_id: str, request: Request):
    _visible_case_or_404(case_id, request)
    events = case_store.timeline(case_id, owner=_principal(request))
    return TimelineResponse(
        case_id=case_id,
        events=[
            TimelineEventResponse(
                event_id=e.get("event_id", ""),
                timestamp=e.get("timestamp", ""),
                event_type=e.get("event_type", ""),
                description=e.get("description", ""),
                actor=e.get("actor"),
                reference_id=e.get("reference_id"),
                details=e.get("details") or {},
            )
            for e in events
        ],
    )


# ---------------------------------------------------------------- export

@router.post("/{case_id}/export", response_model=ExportResponse)
async def export_case(case_id: str, request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    case = _visible_case_or_404(case_id, request)
    try:
        result = await asyncio.to_thread(
            evidence_package.build, case_id, principal
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    except Exception as exc:  # pragma: no cover - export is best-effort reported
        logger.exception("evidence package build failed for case %s", case_id)
        raise HTTPException(status_code=500, detail="Evidence package build failed") from exc
    case_store.record_event(
        case_id,
        "evidence_exported",
        "Evidence package generated",
        owner=principal,
        reference_id="MalGuard_Case_Export.zip",
        details={"exported_at": result["case"]["exported_at"]},
    )
    return ExportResponse(
        case_id=case_id,
        case_number=case.case_number,
        zip_download_url=f"/api/v1/cases/{case_id}/export/download",
        manifest_entries=len(result["manifest"]),
        custody_chain_valid=result["custody_chain_valid"],
    )


@router.get("/{case_id}/export/download")
async def export_download(case_id: str, request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    _visible_case_or_404(case_id, request)
    # Rebuild the package to serve it from a stable temp path. The builder
    # removes its temp directory after the ZIP is written, so we keep the
    # returned zip_path alive for the response.
    try:
        result = await asyncio.to_thread(evidence_package.build, case_id, principal)
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    except Exception as exc:
        logger.exception("export download failed for case %s", case_id)
        raise HTTPException(status_code=500, detail="Evidence package build failed") from exc
    zip_path = result["zip_path"]
    return FileResponse(
        path=zip_path,
        media_type="application/zip",
        filename=EXPORT_DOWNLOAD_NAME,
        content_disposition_type="attachment",
    )


@router.get("/{case_id}/exports", response_model=list[ExportResponse])
async def list_exports(case_id: str, request: Request):
    """Return the most recent export metadata for a case.

    Exports are not persisted as records; this returns a single entry describing
    the package that would be built on demand. Kept for frontend compatibility.
    """
    _visible_case_or_404(case_id, request)
    principal = _principal(request)
    case = case_store.get_case(case_id, owner=principal)
    return [
        ExportResponse(
            case_id=case_id,
            case_number=case.case_number,
            zip_download_url=f"/api/v1/cases/{case_id}/export/download",
            manifest_entries=0,
            custody_chain_valid=False,
        )
    ]

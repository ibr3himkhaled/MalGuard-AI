from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import (
    AnalysisResponse,
    FindingEvidenceResponse,
    HistoryItemSchema,
    HistoryPageSchema,
    UploadResponse,
)
from malguard.common.constants import AnalysisStatus, RiskLevel, Verdict
from malguard.common.redaction import redact_paths
from malguard.common.types import AnalysisResult, ValidationResult
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.core.events import event_bus
from malguard.core.exceptions import FileTooLarge, FileTypeNotSupported, QueueAtCapacity
from malguard.core.file_type_detector import file_type_detector
from malguard.core.task_queue import task_queue
from malguard.evidence.capabilities import capability_for
from malguard.evidence.findings import finding_id_for
from malguard.execution.contracts import AnalysisJob, limits_from_settings
from malguard.execution.executor import (
    JobContext,
    analysis_executor,
    cleanup_upload,
)
from malguard.history.query import InvalidHistoryQuery, build_query
from malguard.security.access_control import Principal
from malguard.security.authorization import (
    AuthorizationError,
    authorize_analysis,
    is_admin,
)
from malguard.security.limits import enforce_size_limit
from malguard.security.upload_sanitizer import (
    validate_file_extension,
    validate_filename_safe,
)

logger = get_logger("routes.analyze")

router = APIRouter(tags=["analyze"])

#: Kept as a module-level symbol so existing callers keep one shared instance.
inference_service = analysis_executor.inference_service

_READ_CHUNK = 1024 * 1024


async def _stream_upload(file: UploadFile, safe_name: str) -> tuple[Path, int, str]:
    """Spill one upload to a private temp file with an incremental digest.

    The body is never accumulated in memory: each bounded chunk is written and
    hashed in place. The temp name is random, so two concurrent uploads cannot
    collide, and any failure (including a client disconnect) removes the partial
    file before the exception leaves this function.

    The declared extension is kept on the temp name because the detector uses
    it only as a hint for signatureless/container formats; classification still
    reads the content and never trusts the name over a contradicting signature.
    """
    upload_dir = safe_ensure_dir(settings.upload_path)
    suffix = Path(safe_name).suffix
    temp_path = upload_dir / f".upload-{uuid.uuid4().hex}{suffix}"
    digest = hashlib.sha256()
    size = 0
    limit = settings.max_upload_bytes
    try:
        with temp_path.open("wb") as handle:
            while True:
                chunk = await file.read(_READ_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise FileTooLarge(size, limit)
                digest.update(chunk)
                await asyncio.to_thread(handle.write, chunk)
        return temp_path, size, digest.hexdigest()
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def _finalize_upload(
    temp_path: Path, safe_name: str, size: int, file_hash: str
) -> tuple[Path, ValidationResult]:
    """Classify the completed temp file and give it its content-addressed name.

    Uses the on-disk path (content is the ground truth), not the extension, and
    applies the central per-format ceiling before the file is queued. A
    rejection removes the temp file; success is an atomic rename, never a
    second copy of the body.
    """
    try:
        # Global ceiling first, from filesystem metadata: an oversized body is
        # refused before any content classification reads it.
        try:
            on_disk = temp_path.stat().st_size
        except OSError:
            on_disk = size
        if on_disk > settings.max_upload_bytes:
            raise FileTooLarge(on_disk, settings.max_upload_bytes)
        validation = file_type_detector.detect(temp_path)
        if not validation.valid:
            ext = Path(safe_name).suffix.lower() or safe_name
            reason = validation.error or "content does not match the declared extension"
            raise FileTypeNotSupported(f"{ext} -- {reason}")
        enforce_size_limit(on_disk, validation.file_type)
        storage_path = temp_path.with_name(
            f"{file_hash}_{uuid.uuid4().hex[:8]}{Path(safe_name).suffix}"
        )
        temp_path.replace(storage_path)
        return storage_path, validation
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def principal_of(request: Request) -> Principal | None:
    """The authenticated identity, or ``None`` when the middleware let it through.

    Every route in this module sits behind an ``authenticated`` policy rule, so
    the middleware rejects an anonymous request before it arrives. Reading the
    attribute defensively rather than with ``request.state.principal`` keeps a
    future route from raising ``AttributeError`` -- a 500 that would read as a
    server fault instead of the 401 it actually is.
    """
    return getattr(getattr(request, "state", None), "principal", None)


async def _accept_upload(
    file: UploadFile,
    principal: Principal | None,
) -> tuple[str, str, int, str, ValidationResult, Path, datetime]:
    """Validate, persist and queue one upload.

    Upload admission (request concurrency and body size) is taken by the
    ``UploadAdmissionMiddleware`` before multipart parsing. The *analysis*
    reservation is taken here only after the body has been fully received,
    hashed and classified, so a slow upload never holds a worker slot. Every
    failure path removes the staged file, and releases the analysis reservation
    when it was acquired; only the launched job owns it after a successful
    hand-off.

    Returns ``(analysis_id, safe_name, size, file_hash, validation,
    storage_path, created_at)``. Raises :class:`QueueAtCapacity`-backed 429
    when the bounded queue is full.
    """
    safe_name = validate_filename_safe(file.filename or "unknown")
    validate_file_extension(safe_name)

    cleanup_path: Path | None = None
    reserved = False
    try:
        temp_path, size, file_hash = await _stream_upload(file, safe_name)
        cleanup_path = temp_path
        storage_path, validation = await asyncio.to_thread(
            _finalize_upload, temp_path, safe_name, size, file_hash
        )
        cleanup_path = storage_path

        try:
            analysis_executor.reserve()
        except QueueAtCapacity as exc:
            logger.warning("refusing analysis: %s", exc)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        reserved = True

        analysis_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc)
        job = AnalysisJob(
            analysis_id=analysis_id,
            storage_path=str(storage_path),
            file_name=safe_name,
            file_type=validation.file_type,
            sha256=file_hash,
            file_size=size,
            limits=limits_from_settings(settings),
        )

        # The SQLite write blocks; keep it off the event loop.
        await asyncio.to_thread(
            analysis_store.create,
            analysis_id,
            file_name=safe_name,
            file_type=validation.file_type,
            sha256=file_hash,
            file_size=size,
            # M10: the submitter is recorded at creation. Previously this was
            # left unset for every upload, which made all 152 production
            # records indistinguishable from new ones and left
            # ``authorize_analysis`` with no owner to check against.
            owner_username=principal.username if principal else None,
        )
        await task_queue.create_task(analysis_id)
        await event_bus.publish(
            f"analysis:{analysis_id}",
            {"event": "queued", "status": "queued", "analysis_id": analysis_id},
        )
    except BaseException:
        if reserved:
            analysis_executor.release()
        if cleanup_path is not None:
            await asyncio.to_thread(cleanup_upload, cleanup_path)
        raise

    try:
        analysis_executor.launch(job, JobContext(safe_name, file_hash, size, created_at))
    except BaseException:
        analysis_executor.release()
        await asyncio.to_thread(cleanup_upload, storage_path)
        raise
    return analysis_id, safe_name, size, file_hash, validation, storage_path, created_at


@router.post("/upload", response_model=UploadResponse)
async def upload_file(file: UploadFile, request: Request):
    analysis_id, safe_name, size, file_hash, validation, _path, created_at = await _accept_upload(
        file, principal_of(request)
    )
    return UploadResponse(
        analysis_id=analysis_id,
        status="queued",
        file_name=safe_name,
        file_type=validation.file_type,
        file_size=size,
        sha256=file_hash,
        created_at=created_at.isoformat(),
        message="File uploaded and queued for analysis",
    )


@router.post("/analyze", response_model=AnalysisResponse)
async def analyze_file(file: UploadFile, request: Request):
    analysis_id, safe_name, size, file_hash, validation, _path, created_at = await _accept_upload(
        file, principal_of(request)
    )
    return AnalysisResponse(
        analysis_id=analysis_id,
        status=AnalysisStatus.QUEUED.value,
        verdict=Verdict.INCONCLUSIVE.value,
        file_name=safe_name,
        file_type=validation.file_type,
        file_size=size,
        sha256=file_hash,
        is_malicious=None,
        # M10: a queued job has no score. It used to report ``0.0``, which a
        # client could not distinguish from a measured zero -- the same failure
        # as rendering an unscored analysis as "0/100" in the history table.
        # The field is now nullable and the placeholder is None.
        risk_score=None,
        risk_level=RiskLevel.INCONCLUSIVE.value,
        ml_prediction=None,
        ml_confidence=None,
        model_name=None,
        breakdown=[],
        feature_importance={},
        explanation="Analysis queued...",
        created_at=created_at.isoformat(),
        completed_at=None,
        error=None,
    )


@router.get("", response_model=HistoryPageSchema)
async def list_analyses(
    request: Request,
    page: str | None = None,
    page_size: str | None = None,
    verdict: str | None = None,
    file_type: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    search: str | None = None,
):
    """Paginated, filtered, ownership-scoped analysis history.

    Mounted *before* ``/{analysis_id}`` so that a literal ``page`` or
    ``search`` path segment cannot be swallowed by the detail route. FastAPI
    matches in declaration order, so the reverse order would make
    ``GET /api/v1/analyze?page=2`` unreachable and, worse, turn
    ``GET /api/v1/analyze/2`` into a history query for page 2.

    ``page`` and ``page_size`` are declared as strings on purpose. Annotated as
    ``int`` FastAPI would reject ``page=abc`` with a 422 before this handler
    runs, and a client would have to distinguish "malformed" (422) from
    "out of range" (400) for the same class of mistake. Taking them raw and
    letting :func:`build_query` decide keeps every rejected parameter a 400 with
    a message naming the field.
    """
    principal = principal_of(request)
    try:
        query = build_query(
            page,
            page_size,
            owner_user_id=principal.user_id if principal else None,
            include_all=is_admin(principal),
            verdict=verdict,
            file_type=file_type,
            date_from=date_from,
            date_to=date_to,
            search=search,
            known_file_types=frozenset(_known_file_types()),
        )
    except InvalidHistoryQuery as exc:
        raise HTTPException(status_code=400, detail=exc.args[0]) from exc

    result = await asyncio.to_thread(analysis_store.history_page, query)
    return HistoryPageSchema(
        items=[_to_history_item(aid, r) for aid, r in result.items],
        total=result.total,
        page=result.page,
        page_size=result.page_size,
        page_count=result.page_count,
        has_next=result.has_next,
        has_previous=result.has_previous,
        first_item_number=result.first_item_number,
        last_item_number=result.last_item_number,
        verdict_counts=result.verdict_counts,
        applied_filters={
            "verdict": query.verdict,
            "file_type": query.file_type,
            "date_from": query.date_from,
            "date_to": query.date_to,
            "search": query.search,
            "page_size": str(query.page_size),
        },
    )


def _known_file_types() -> tuple[str, ...]:
    """Formats the product recognises, for validating the ``file_type`` filter."""
    from malguard.common.constants import FileType

    return tuple(ft.value for ft in FileType if ft is not FileType.UNKNOWN)


def _to_history_item(analysis_id: str, result: AnalysisResult) -> HistoryItemSchema:
    ml = result.ml_result
    summary = result.core_analysis_summary or {}
    return HistoryItemSchema(
        analysis_id=analysis_id,
        file_name=result.file_name,
        file_type=result.file_type,
        file_size=result.file_size,
        sha256=result.sha256,
        verdict=result.verdict,
        is_malicious=result.is_malicious,
        status=result.status,
        risk_score=result.risk_result.score if result.is_scored else None,
        is_scored=result.is_scored,
        risk_level=result.risk_result.level,
        risk_score_basis=result.risk_result.score_basis,
        ml_available=ml is not None,
        model_name=ml.model_name if ml else None,
        model_version=ml.model_version if ml else None,
        ml_error=result.ml_error,
        started_at=result.started_at.isoformat(),
        completed_at=result.completed_at.isoformat() if result.completed_at else None,
        error=result.error,
        analysis_complete=summary.get("analysis_complete"),
        core_analysis_status=summary.get("core_analysis_status"),
        core_analysis_label=summary.get("core_analysis_label"),
        optional_enrichment_status=summary.get("optional_enrichment_status"),
        optional_enrichment_label=summary.get("optional_enrichment_label"),
        detail_url=f"/api/v1/analyze/{analysis_id}",
    )


@router.get("/{analysis_id}/stream")
async def stream_analysis(analysis_id: str, request: Request):
    # Same authorization as the result route. An SSE stream is a read of the
    # same record, so leaving it unguarded would make every ownership check on
    # the fetch path bypassable by switching to the stream.
    _authorized_get(analysis_id, principal_of(request))

    async def event_generator():
        async for data in event_bus.stream(f"analysis:{analysis_id}"):
            yield f"data: {json.dumps(data)}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/{analysis_id}", response_model=AnalysisResponse)
async def get_analysis(analysis_id: str, request: Request):
    return await run_in_threadpool(
        _authorized_analysis_response, analysis_id, principal_of(request)
    )


@router.get(
    "/{analysis_id}/findings/{finding_id}/evidence",
    response_model=FindingEvidenceResponse,
)
async def get_finding_evidence(analysis_id: str, finding_id: str, request: Request):
    """Evidence captured for one risk finding at the time it was scored.

    Authorization and ownership are the same as the analysis detail route: a
    record the caller may not read is a 404, so existence is not disclosed.
    A finding id that is not part of *this* analysis is a 404 as well; the
    snapshot is looked up only inside that analysis, so one analysis can never
    serve another's evidence.
    """
    result = _authorized_get(analysis_id, principal_of(request))
    finding = next(
        (
            item
            for item in result.risk_result.breakdown
            if finding_id_for(item.factor_name) == finding_id
        ),
        None,
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    snapshot = result.finding_evidence
    records = snapshot.get("findings") if isinstance(snapshot, dict) else None
    record = records.get(finding_id) if isinstance(records, dict) else None
    if not isinstance(record, dict):
        record = {}

    payload = {
        "analysis_id": analysis_id,
        "finding_id": finding_id,
        "factor_name": record.get("factor_name") or finding.factor_name,
        "description": record.get("description") or (finding.description or ""),
        "category": record.get("category") or finding.category,
        "severity": record.get("severity")
        or getattr(finding.severity, "value", str(finding.severity)),
        "evidence_kind": record.get("evidence_kind")
        or getattr(finding, "evidence", "static_indicator"),
        "contribution": record.get("contribution", finding.contribution),
        "score_before": record.get("score_before") if record else None,
        "score_after": record.get("score_after") if record else None,
        "score_basis": record.get("score_basis") or result.risk_result.score_basis,
        "recorded": bool(record),
        "unavailable_reason": (
            None
            if record
            else "per-finding evidence was not recorded for this analysis"
        ),
        "evidence": record.get("evidence") or [],
        "limitations": record.get("limitations") or [],
        "provenance": record.get("provenance") or {},
        "capability": capability_for(result.file_name),
    }
    return FindingEvidenceResponse.model_validate(redact_paths(payload))


def _authorized_get(analysis_id: str, principal: Principal | None) -> AnalysisResult:
    """Fetch one analysis, refusing a caller who does not own it.

    The lookup and the authorization are two steps because the owner is only
    known after the row is read. A 404 is returned for a record that exists but
    belongs to someone else, rather than a 403: a 403 would confirm that the
    id is real, which is a small but free cross-user information leak.
    """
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
        logger.warning(
            "principal %s refused read of analysis %s: %s",
            getattr(principal, "username", "<anonymous>"),
            analysis_id,
            exc.message,
        )
        raise HTTPException(status_code=404, detail="Analysis not found") from exc
    return result


def _to_response(analysis_id: str, result: AnalysisResult) -> AnalysisResponse:
    return build_analysis_response(analysis_id, result)


def _authorized_analysis_response(
    analysis_id: str, principal: Principal | None
) -> AnalysisResponse:
    """Load and present one analysis without blocking the API event loop."""
    return _to_response(analysis_id, _authorized_get(analysis_id, principal))

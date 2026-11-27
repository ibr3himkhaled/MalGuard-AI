from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from malguard.api.analysis_store import analysis_store
from malguard.api.schemas import ReportResponse
from malguard.common.utils.logger import get_logger
from malguard.history.query import MAX_PAGE_SIZE, HistoryQuery
from malguard.report.generator import report_generator
from malguard.security.authorization import AuthorizationError, authorize_analysis

logger = get_logger("routes.reports")

router = APIRouter(tags=["reports"])

#: Content-Disposition filenames are built from server-generated values only.
#: SEC-17: interpolating the uploader's file name into this header reflected
#: untrusted input back to the browser (and a name is not something a client
#: needs to control). ``analysis_id`` is a UUID minted by the server.
_CONTENT_DISPOSITION_TYPE = "attachment"


def _download_name(analysis_id: str) -> str:
    return f"malguard_report_{analysis_id}.pdf"


def _authorized_result(analysis_id: str, request: Request):
    """Fetch one analysis for a report, refusing a caller who does not own it.

    M10: these three routes read the same record the history table links to, so
    they enforce the same rule. Without it, the ownership work on the listing
    pages is bypassable by requesting the PDF directly by id.

    404 rather than 403 on refusal, for the same reason as the detail page: a
    403 would confirm that the id is real.
    """
    result = analysis_store.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    principal = getattr(getattr(request, "state", None), "principal", None)
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        logger.warning(
            "principal %s refused report for analysis %s: %s",
            getattr(principal, "username", "<anonymous>"),
            analysis_id,
            exc.message,
        )
        raise HTTPException(status_code=404, detail="Analysis not found") from exc
    return result


@router.get("/summary/download")
async def download_summary_report(request: Request):
    # M10: scoped to the caller. It used to pass ``list_results()`` -- every
    # analysis in the deployment -- so the summary PDF was a way to export
    # another user's history in one request.
    from malguard.security.authorization import is_admin

    principal = getattr(getattr(request, "state", None), "principal", None)
    query = HistoryQuery(
        owner_user_id=principal.user_id if principal else None,
        include_all=is_admin(principal),
        page=1,
        page_size=MAX_PAGE_SIZE,
    )
    page = await asyncio.to_thread(analysis_store.history_page, query)
    results = [r for _, r in page.items]
    if not results:
        raise HTTPException(status_code=404, detail="No analyses found")

    try:
        # PDF rendering is CPU-bound and can take seconds; never on the loop.
        pdf_path = await asyncio.to_thread(
            report_generator.generate_summary_pdf, results
        )
        return FileResponse(
            path=str(pdf_path),
            media_type="application/pdf",
            filename="malguard_summary_report.pdf",
            content_disposition_type=_CONTENT_DISPOSITION_TYPE,
        )
    except Exception as e:
        logger.exception("summary report generation failed")
        raise HTTPException(status_code=500, detail="Summary report generation failed") from e


@router.get("/{analysis_id}", response_model=ReportResponse)
async def get_report(analysis_id: str, request: Request):
    result = _authorized_result(analysis_id, request)

    try:
        # SEC-16: the absolute server-side path used to be returned in the
        # response body, disclosing the deployment layout (user name, install
        # directory, and the fact that reports live outside the web root). The
        # client is given the download route instead.
        await asyncio.to_thread(report_generator.generate_pdf, result)
        return ReportResponse(
            analysis_id=analysis_id,
            report_url=f"/api/v1/reports/{analysis_id}/download",
            file_name=result.file_name,
            generated_at=result.completed_at.isoformat() if result.completed_at else "",
        )
    except Exception as e:
        logger.exception("report generation failed for %s", analysis_id)
        raise HTTPException(status_code=500, detail="Report generation failed") from e


@router.get("/{analysis_id}/download")
async def download_report(analysis_id: str, request: Request):
    result = _authorized_result(analysis_id, request)

    try:
        pdf_path = await asyncio.to_thread(report_generator.generate_pdf, result)
        return FileResponse(
            path=str(pdf_path),
            media_type="application/pdf",
            filename=_download_name(analysis_id),
            content_disposition_type=_CONTENT_DISPOSITION_TYPE,
        )
    except Exception as e:
        logger.exception("report download failed for %s", analysis_id)
        raise HTTPException(status_code=500, detail="Report generation failed") from e

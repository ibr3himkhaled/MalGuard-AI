"""Analyst feedback API.

Endpoints:

* ``POST /api/v1/analyze/{analysis_id}/feedback`` -- submit feedback for an
  analysis
* ``GET /api/v1/analyze/{analysis_id}/feedback`` -- get feedback for an
  analysis
* ``GET /api/v1/feedback`` -- list all feedback (filtered, paginated)
* ``PATCH /api/v1/feedback/{feedback_id}`` -- update feedback
* ``DELETE /api/v1/feedback/{feedback_id}`` -- delete feedback
* ``GET /api/v1/feedback/evaluation`` -- aggregated evaluation metrics
* ``GET /api/v1/feedback/export`` -- export feedback dataset (CSV/JSONL)

All endpoints are ownership-scoped: an analyst sees only their own feedback;
administrators see all. Feedback never modifies the original verdict, risk
score, or ML prediction.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from malguard.api.analysis_store import analysis_store
from malguard.api.schemas import (
    AnalystFeedbackCreateRequest,
    AnalystFeedbackSchema,
    AnalystFeedbackUpdateRequest,
    FeedbackAuditSchema,
    FeedbackEvaluationMetric,
)
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.analyst_feedback import (
    AnalystFeedback,
)
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.risk_assessment import RiskAssessment
from malguard.db.session import session_scope
from malguard.forensics.analyst_feedback import analyst_feedback_store
from malguard.security.authorization import AuthorizationError, authorize_analysis

logger = get_logger("routes.analyst_feedback")

router = APIRouter(tags=["analyst-feedback"])


def _csv_safe_text(value: object) -> str:
    """Force spreadsheet formula-like text to remain a literal cell value.

    CSV quoting protects delimiters, not spreadsheet formula execution. Prefix
    an apostrophe when the first non-whitespace/control character is a formula
    operator, including values hidden behind tabs or a UTF-8 BOM.
    """
    raw = "" if value is None else str(value)
    index = 0
    while index < len(raw) and (
        raw[index].isspace() or raw[index] in {"\ufeff", "\x00"}
    ):
        index += 1
    probe = raw[index:]
    if probe.startswith(("=", "+", "-", "@")):
        return "'" + raw
    return raw


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


def _require_analyst_or_admin(request: Request):
    principal = _require_principal(request)
    if not (principal.is_admin or principal.role == "analyst"):
        raise HTTPException(
            status_code=403, detail="analyst or administrator role required"
        )
    return principal


def _authorize_feedback_analysis(principal, analysis_id: str):
    """Refuse feedback on analyses the caller cannot see (404, not 403)."""
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=404, detail="Analysis not found") from exc


def _snapshot_analysis_context(db: Session, analysis_id: str) -> dict[str, Any]:
    """Snapshot the system context for an analysis at review time.

    Reads the analysis row, detection result, and risk assessment to capture
    the verdict, risk level/score, ML prediction, model name/version, route,
    and file type exactly as they are now. These are snapshotted on the
    feedback row so they are never affected by later changes.
    """
    analysis = (
        db.execute(select(Analysis).where(Analysis.external_id == analysis_id))
        .scalars()
        .first()
    )
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")

    detection = (
        db.execute(
            select(DetectionResult).where(DetectionResult.analysis_id == analysis.id)
        )
        .scalars()
        .first()
    )
    risk = (
        db.execute(
            select(RiskAssessment).where(RiskAssessment.analysis_id == analysis.id)
        )
        .scalars()
        .first()
    )

    return {
        "system_verdict": analysis.verdict,
        "system_risk_level": risk.level if risk else None,
        "system_risk_score": risk.score if risk else None,
        "system_is_scored": bool(risk and risk.scored),
        "ml_prediction": detection.prediction if detection else None,
        "ml_confidence": detection.confidence if detection else None,
        "model_name": detection.model_name if detection else None,
        "model_version": detection.model_version if detection else None,
        "model_route": None,
        "file_type": analysis.file_type,
    }


def _feedback_to_schema(row: AnalystFeedback) -> AnalystFeedbackSchema:
    return AnalystFeedbackSchema(
        id=str(row.id),
        analysis_id=row.analysis_id,
        analyst_user_id=str(row.analyst_user_id) if row.analyst_user_id else None,
        analyst_username=row.analyst_username,
        system_verdict=row.system_verdict,
        system_risk_level=row.system_risk_level,
        system_risk_score=row.system_risk_score,
        system_is_scored=row.system_is_scored,
        ml_prediction=row.ml_prediction,
        ml_confidence=row.ml_confidence,
        model_name=row.model_name,
        model_version=row.model_version,
        model_route=row.model_route,
        file_type=row.file_type,
        assessment=row.assessment,
        category=row.category,
        reason=row.reason,
        tags=list(row.tags or []),
        reviewer_confidence=row.reviewer_confidence,
        created_at=row.created_at.isoformat() if row.created_at else "",
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )


@router.post(
    "/analyze/{analysis_id}/feedback",
    response_model=AnalystFeedbackSchema,
    status_code=201,
)
async def submit_feedback(
    request: Request,
    analysis_id: str,
    payload: AnalystFeedbackCreateRequest,
):
    """Submit analyst feedback for an analysis.

    Captures the current system context (verdict, risk, ML prediction, model)
    as a snapshot on the feedback record. One feedback per analysis per
    analyst -- duplicates are rejected rather than silently overwritten.
    """
    analyst = _require_analyst_or_admin(request)
    _authorize_feedback_analysis(analyst, analysis_id)

    with session_scope() as db:
        context = _snapshot_analysis_context(db, analysis_id)

    try:
        feedback = analyst_feedback_store.create_feedback(
            analysis_id=analysis_id,
            analyst=analyst,
            system_verdict=context["system_verdict"],
            system_risk_level=context["system_risk_level"],
            system_risk_score=context["system_risk_score"],
            system_is_scored=context["system_is_scored"],
            ml_prediction=context["ml_prediction"],
            ml_confidence=context["ml_confidence"],
            model_name=context["model_name"],
            model_version=context["model_version"],
            model_route=context["model_route"],
            file_type=context["file_type"],
            assessment=payload.assessment,
            category=payload.category,
            reason=payload.reason,
            tags=list(payload.tags or []),
            reviewer_confidence=payload.reviewer_confidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if feedback is None:
        raise HTTPException(
            status_code=409,
            detail="Feedback already exists for this analysis by this analyst",
        )
    return _feedback_to_schema(feedback)


@router.get("/analyze/{analysis_id}/feedback", response_model=list[AnalystFeedbackSchema])
async def get_feedback_for_analysis(
    request: Request,
    analysis_id: str,
):
    """Get all feedback for one analysis."""
    analyst = _require_principal(request)
    _authorize_feedback_analysis(analyst, analysis_id)
    feedback = analyst_feedback_store.get_feedback_for_analysis(
        analysis_id, analyst=analyst
    )
    return [_feedback_to_schema(f) for f in feedback]


@router.get("/feedback", response_model=list[AnalystFeedbackSchema])
async def list_feedback(
    request: Request,
    assessment: str | None = Query(None, description="Filter by assessment"),
    category: str | None = Query(None, description="Filter by category"),
    file_type: str | None = Query(None, description="Filter by file type"),
    model_name: str | None = Query(None, description="Filter by model name"),
    model_version: str | None = Query(None, description="Filter by model version"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List all feedback visible to the caller, filtered and paginated."""
    analyst = _require_principal(request)
    feedback = analyst_feedback_store.list_feedback(
        analyst=analyst,
        assessment=assessment,
        category=category,
        file_type=file_type,
        model_name=model_name,
        model_version=model_version,
        limit=limit,
        offset=offset,
    )
    return [_feedback_to_schema(f) for f in feedback]


@router.get("/feedback/{feedback_id}/audit", response_model=list[FeedbackAuditSchema])
async def get_feedback_audit(
    request: Request,
    feedback_id: str,
):
    """Get the audit trail for one feedback record."""
    analyst = _require_principal(request)
    audit = analyst_feedback_store.get_audit_trail(feedback_id, analyst=analyst)
    return [
        FeedbackAuditSchema(
            id=str(a.id),
            feedback_id=str(a.feedback_id),
            action=a.action,
            actor=a.actor,
            previous=a.previous,
            current=a.current,
            created_at=a.created_at.isoformat() if a.created_at else "",
        )
        for a in audit
    ]


@router.patch("/feedback/{feedback_id}", response_model=AnalystFeedbackSchema)
async def update_feedback(
    request: Request,
    feedback_id: str,
    payload: AnalystFeedbackUpdateRequest,
):
    """Update a feedback record. Previous values are recorded in the audit trail."""
    analyst = _require_principal(request)
    try:
        feedback = analyst_feedback_store.update_feedback(
            feedback_id,
            analyst=analyst,
            assessment=payload.assessment,
            category=payload.category,
            reason=payload.reason,
            tags=list(payload.tags) if payload.tags is not None else None,
            reviewer_confidence=payload.reviewer_confidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if feedback is None:
        raise HTTPException(status_code=404, detail="Feedback not found")
    return _feedback_to_schema(feedback)


@router.delete("/feedback/{feedback_id}", status_code=204)
async def delete_feedback(
    request: Request,
    feedback_id: str,
):
    """Delete a feedback record. The deletion is recorded in the audit trail."""
    analyst = _require_principal(request)
    ok = analyst_feedback_store.delete_feedback(feedback_id, analyst=analyst)
    if not ok:
        raise HTTPException(status_code=404, detail="Feedback not found")
    return None


@router.get("/feedback/evaluation", response_model=list[FeedbackEvaluationMetric])
async def get_feedback_evaluation(
    request: Request,
    model_name: str | None = Query(None, description="Filter by model name"),
    model_version: str | None = Query(None, description="Filter by model version"),
    model_route: str | None = Query(None, description="Filter by model route"),
    file_type: str | None = Query(None, description="Filter by file type"),
):
    """Aggregated feedback-based evaluation metrics.

    Only reviewed analyses are included. Unreviewed analyses are never counted
    as correct predictions. Inconclusive feedback is never counted as a
    confirmed label. Metrics show sample counts alongside every value, and
    an insufficient-data state is shown when the sample is too small.
    """
    analyst = _require_principal(request)

    # Group feedback by model/file_type for evaluation metrics.
    all_feedback = analyst_feedback_store.list_feedback(
        analyst=analyst,
        model_name=model_name,
        model_version=model_version,
        file_type=file_type,
        limit=10000,  # bounded read
    )

    # Group by (model_name, model_version, model_route, file_type).
    groups: dict[tuple, list[AnalystFeedback]] = {}
    for f in all_feedback:
        key = (f.model_name, f.model_version, f.model_route, f.file_type)
        groups.setdefault(key, []).append(f)

    results: list[FeedbackEvaluationMetric] = []
    for key, items in groups.items():
        mn, mv, mr, ft = key
        total = len(items)
        confirmed = sum(1 for f in items if f.assessment == "confirmed_correct")
        fp = sum(1 for f in items if f.assessment == "false_positive")
        fn = sum(1 for f in items if f.assessment == "false_negative")
        inc = sum(1 for f in items if f.assessment == "inconclusive")

        # Insufficient data threshold: need at least 10 reviewed samples
        # with definitive labels (not inconclusive) for meaningful metrics.
        definitive = confirmed + fp + fn
        insufficient = definitive < 10

        precision = None
        fpr = None
        fnr = None
        if not insufficient and (confirmed + fp) > 0:
            precision = confirmed / (confirmed + fp)
        if not insufficient and (fp + confirmed) > 0:
            # negatives = confirmed + fp (benign predictions)
            fpr = fp / (fp + confirmed)
        if not insufficient and (fn + confirmed) > 0:
            # positives = confirmed + fn (malicious predictions)
            fnr = fn / (fn + confirmed)

        results.append(
            FeedbackEvaluationMetric(
                model_name=mn,
                model_version=mv,
                model_route=mr,
                file_type=ft,
                total_reviewed=total,
                confirmed_correct=confirmed,
                false_positive=fp,
                false_negative=fn,
                inconclusive=inc,
                precision=precision,
                false_positive_rate=fpr,
                false_negative_rate=fnr,
                insufficient_data=insufficient,
            )
        )

    # Sort by total_reviewed desc so most-evaluated models appear first.
    results.sort(key=lambda m: m.total_reviewed, reverse=True)
    return results


@router.get("/feedback/export")
async def export_feedback(
    request: Request,
    format: str = Query("jsonl", description="Export format: jsonl or csv"),
    model_name: str | None = Query(None, description="Filter by model name"),
    file_type: str | None = Query(None, description="Filter by file type"),
    assessment: str | None = Query(None, description="Filter by assessment"),
):
    """Export reviewed feedback as CSV or JSONL.

    Only reviewed records are exported. The original system prediction is
    preserved separately from the analyst's assessment. No malware binaries
    or sensitive user information are included. An export timestamp and
    dataset identifier are included for reproducibility.
    """
    analyst = _require_principal(request)

    all_feedback = analyst_feedback_store.list_feedback(
        analyst=analyst,
        model_name=model_name,
        file_type=file_type,
        assessment=assessment,
        limit=10000,  # bounded read
    )

    export_id = f"feedback_export_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "export_id",
                "export_timestamp",
                "analysis_id",
                "file_type",
                "system_verdict",
                "system_risk_level",
                "system_risk_score",
                "ml_prediction",
                "ml_confidence",
                "model_name",
                "model_version",
                "model_route",
                "analyst_assessment",
                "analyst_category",
                "analyst_reason",
                "analyst_tags",
                "reviewer_confidence",
                "review_timestamp",
            ]
        )
        now = datetime.now(timezone.utc).isoformat()
        for f in all_feedback:
            writer.writerow(
                [
                    _csv_safe_text(export_id),
                    now,
                    _csv_safe_text(f.analysis_id),
                    _csv_safe_text(f.file_type),
                    _csv_safe_text(f.system_verdict),
                    _csv_safe_text(f.system_risk_level or ""),
                    f.system_risk_score if f.system_risk_score is not None else "",
                    f.ml_prediction if f.ml_prediction is not None else "",
                    f.ml_confidence if f.ml_confidence is not None else "",
                    _csv_safe_text(f.model_name or ""),
                    _csv_safe_text(f.model_version or ""),
                    _csv_safe_text(f.model_route or ""),
                    _csv_safe_text(f.assessment),
                    _csv_safe_text(f.category),
                    _csv_safe_text(f.reason),
                    _csv_safe_text("|".join(f.tags or [])),
                    _csv_safe_text(f.reviewer_confidence or ""),
                    _csv_safe_text(f.created_at),
                ]
            )
        content = output.getvalue()
        media_type = "text/csv"
        filename = f"{export_id}.csv"
    elif format == "jsonl":
        now = datetime.now(timezone.utc).isoformat()
        lines = []
        for f in all_feedback:
            record = {
                "export_id": export_id,
                "export_timestamp": now,
                "analysis_id": f.analysis_id,
                "file_type": f.file_type,
                "system_verdict": f.system_verdict,
                "system_risk_level": f.system_risk_level,
                "system_risk_score": f.system_risk_score,
                "ml_prediction": f.ml_prediction,
                "ml_confidence": f.ml_confidence,
                "model_name": f.model_name,
                "model_version": f.model_version,
                "model_route": f.model_route,
                "analyst_assessment": f.assessment,
                "analyst_category": f.category,
                "analyst_reason": f.reason,
                "analyst_tags": list(f.tags or []),
                "reviewer_confidence": f.reviewer_confidence,
                "review_timestamp": f.created_at,
            }
            lines.append(json.dumps(record, sort_keys=True))
        content = "\n".join(lines) + ("\n" if lines else "")
        media_type = "application/jsonl"
        filename = f"{export_id}.jsonl"
    else:
        raise HTTPException(status_code=400, detail="Unsupported format. Use 'jsonl' or 'csv'.")

    return StreamingResponse(
        iter([content]),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


__all__ = [
    "router",
]

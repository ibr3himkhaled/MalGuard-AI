"""Persistent analyst feedback store.

Phase 7 adds durable analyst feedback management with validation, ownership
scoping, idempotent submission, and an append-only audit trail.

Design decisions:

* One feedback record per analysis per analyst -- the unique constraint on
  (analysis_id, analyst_user_id) prevents duplicate submissions rather than
  silently overwriting.
* Feedback is ownership-scoped: an analyst sees only their own feedback;
  administrators see all.
* The system context at review time is snapshotted on the feedback row so it
  is never affected by later model updates or verdict changes.
* Updates and deletions are recorded in the append-only feedback_audit table.
* Nothing here modifies historical verdicts, risk scores, or ML predictions.
  Automatic retraining is explicitly out of scope.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from malguard.common.utils.logger import get_logger
from malguard.db.models.analyst_feedback import (
    FEEDBACK_ASSESSMENTS,
    FEEDBACK_CATEGORIES,
    AnalystFeedback,
    FeedbackAudit,
)
from malguard.db.session import session_scope
from malguard.security.access_control import Principal

logger = get_logger("analyst_feedback")

MAX_REASON_CHARS = 4000
MAX_TAGS = 20
MAX_TAG_CHARS = 64


def _resolve_owner(db: Session, owner: Principal | None) -> tuple[str | None, str | None]:
    """Resolve a principal to a user id and username.

    No database user record is created; ownership is enforced at the
    application level through the principal's user_id.
    """
    if owner is None:
        return None, None
    return owner.user_id, owner.username


def _feedback_scope(db: Session, owner: Principal | None):
    """WHERE clauses restricting feedback visible to ``owner``.

    An analyst sees only their own feedback; administrators see all.
    """
    if owner is not None and owner.is_admin:
        return []
    if owner is not None:
        return [AnalystFeedback.analyst_user_id == owner.user_id]
    return [AnalystFeedback.analyst_user_id.is_(None)]


class AnalystFeedbackStore:
    """CRUD and query operations for analyst feedback."""

    # ------------------------------------------------------------- creation

    def create_feedback(
        self,
        *,
        analysis_id: str,
        analyst: Principal,
        system_verdict: str,
        system_risk_level: str | None,
        system_risk_score: float | None,
        system_is_scored: bool,
        ml_prediction: int | None,
        ml_confidence: float | None,
        model_name: str | None,
        model_version: str | None,
        model_route: str | None,
        file_type: str,
        assessment: str,
        category: str,
        reason: str,
        tags: list[str],
        reviewer_confidence: str | None = None,
    ) -> AnalystFeedback | None:
        """Create a new feedback record.

        Returns None when feedback already exists for this (analysis, analyst)
        pair -- duplicates are rejected rather than silently overwritten.
        """
        if assessment not in FEEDBACK_ASSESSMENTS:
            raise ValueError(f"unknown assessment: {assessment!r}")
        if category not in FEEDBACK_CATEGORIES:
            raise ValueError(f"unknown category: {category!r}")
        if len(reason) > MAX_REASON_CHARS:
            raise ValueError("reason exceeds maximum length")
        if len(tags) > MAX_TAGS:
            raise ValueError("too many tags")
        for tag in tags:
            if len(tag) > MAX_TAG_CHARS:
                raise ValueError("tag exceeds maximum length")

        with session_scope() as db:
            # Check for existing feedback (idempotency).
            existing = (
                db.execute(
                    select(AnalystFeedback).where(
                        AnalystFeedback.analysis_id == analysis_id,
                        AnalystFeedback.analyst_user_id == analyst.user_id,
                    )
                )
                .scalars()
                .first()
            )
            if existing is not None:
                return None

            owner_id, owner_username = _resolve_owner(db, analyst)
            row = AnalystFeedback(
                analysis_id=analysis_id,
                analyst_user_id=owner_id,
                analyst_username=owner_username,
                system_verdict=system_verdict,
                system_risk_level=system_risk_level,
                system_risk_score=system_risk_score,
                system_is_scored=system_is_scored,
                ml_prediction=ml_prediction,
                ml_confidence=ml_confidence,
                model_name=model_name,
                model_version=model_version,
                model_route=model_route,
                file_type=file_type,
                assessment=assessment,
                category=category,
                reason=reason,
                tags=tags,
                reviewer_confidence=reviewer_confidence,
            )
            db.add(row)
            db.flush()

            # Record creation in audit trail.
            audit = FeedbackAudit(
                feedback_id=str(row.id),
                action="created",
                actor=analyst.username,
                previous=None,
                current=self._row_to_dict(row),
            )
            db.add(audit)
            db.flush()
            return row

    # ------------------------------------------------------------- retrieval

    def get_feedback(
        self,
        feedback_id: str | UUID,
        analyst: Principal | None = None,
    ) -> AnalystFeedback | None:
        """Return one feedback record by id, or None when not visible."""
        with session_scope() as db:
            if isinstance(feedback_id, str):
                feedback_id = UUID(feedback_id)
            return (
                db.execute(
                    select(AnalystFeedback).where(
                        AnalystFeedback.id == feedback_id, *_feedback_scope(db, analyst)
                    )
                )
                .scalars()
                .first()
            )

    def get_feedback_for_analysis(
        self,
        analysis_id: str,
        analyst: Principal | None = None,
    ) -> list[AnalystFeedback]:
        """Return all feedback for one analysis, visible to ``analyst``."""
        with session_scope() as db:
            clauses = [*_feedback_scope(db, analyst)]
            clauses.append(AnalystFeedback.analysis_id == analysis_id)
            stmt = (
                select(AnalystFeedback)
                .where(*clauses)
                .order_by(AnalystFeedback.created_at.desc())
            )
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    def list_feedback(
        self,
        *,
        analyst: Principal | None = None,
        assessment: str | None = None,
        category: str | None = None,
        file_type: str | None = None,
        model_name: str | None = None,
        model_version: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AnalystFeedback]:
        """List feedback visible to ``analyst``, bounded and filtered."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with session_scope() as db:
            clauses = [*_feedback_scope(db, analyst)]
            if assessment:
                clauses.append(AnalystFeedback.assessment == assessment)
            if category:
                clauses.append(AnalystFeedback.category == category)
            if file_type:
                clauses.append(AnalystFeedback.file_type == file_type)
            if model_name:
                clauses.append(AnalystFeedback.model_name == model_name)
            if model_version:
                clauses.append(AnalystFeedback.model_version == model_version)
            stmt = (
                select(AnalystFeedback)
                .where(*clauses)
                .order_by(AnalystFeedback.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    # ------------------------------------------------------------- mutation

    def update_feedback(
        self,
        feedback_id: str | UUID,
        *,
        analyst: Principal | None = None,
        assessment: str | None = None,
        category: str | None = None,
        reason: str | None = None,
        tags: list[str] | None = None,
        reviewer_confidence: str | None = None,
    ) -> AnalystFeedback | None:
        """Update a feedback record.

        Returns None when not visible. Previous values are recorded in the
        audit trail before the change is applied.
        """
        if assessment is not None and assessment not in FEEDBACK_ASSESSMENTS:
            raise ValueError(f"unknown assessment: {assessment!r}")
        if category is not None and category not in FEEDBACK_CATEGORIES:
            raise ValueError(f"unknown category: {category!r}")
        if reason is not None and len(reason) > MAX_REASON_CHARS:
            raise ValueError("reason exceeds maximum length")
        if tags is not None:
            if len(tags) > MAX_TAGS:
                raise ValueError("too many tags")
            for tag in tags:
                if len(tag) > MAX_TAG_CHARS:
                    raise ValueError("tag exceeds maximum length")

        with session_scope() as db:
            if isinstance(feedback_id, str):
                feedback_id = UUID(feedback_id)
            row = (
                db.execute(
                    select(AnalystFeedback).where(
                        AnalystFeedback.id == feedback_id, *_feedback_scope(db, analyst)
                    )
                )
                .scalars()
                .first()
            )
            if row is None:
                return None

            previous = self._row_to_dict(row)
            if assessment is not None:
                row.assessment = assessment
                row.category = assessment
            if category is not None:
                row.category = category
            if reason is not None:
                row.reason = reason
            if tags is not None:
                row.tags = tags
            if reviewer_confidence is not None:
                row.reviewer_confidence = reviewer_confidence
            db.flush()

            # Record update in audit trail.
            audit = FeedbackAudit(
                feedback_id=str(row.id),
                action="updated",
                actor=analyst.username if analyst else None,
                previous=previous,
                current=self._row_to_dict(row),
            )
            db.add(audit)
            db.flush()
            return row

    def delete_feedback(
        self,
        feedback_id: str | UUID,
        analyst: Principal | None = None,
    ) -> bool:
        """Delete a feedback record.

        Records the deletion in the audit trail before removing the row.
        """
        with session_scope() as db:
            if isinstance(feedback_id, str):
                feedback_id = UUID(feedback_id)
            row = (
                db.execute(
                    select(AnalystFeedback).where(
                        AnalystFeedback.id == feedback_id, *_feedback_scope(db, analyst)
                    )
                )
                .scalars()
                .first()
            )
            if row is None:
                return False
            previous = self._row_to_dict(row)
            db.delete(row)
            db.flush()

            # Record deletion in audit trail.
            audit = FeedbackAudit(
                feedback_id=str(feedback_id),
                action="deleted",
                actor=analyst.username if analyst else None,
                previous=previous,
                current=None,
            )
            db.add(audit)
            db.flush()
            return True

    # ------------------------------------------------------------- audit

    def get_audit_trail(
        self,
        feedback_id: str | UUID,
        analyst: Principal | None = None,
    ) -> list[FeedbackAudit]:
        """Return the audit trail for one feedback record."""
        with session_scope() as db:
            if isinstance(feedback_id, str):
                feedback_id_uuid = UUID(feedback_id)
                feedback_id_str = feedback_id
            else:
                feedback_id_uuid = feedback_id
                feedback_id_str = str(feedback_id)
            # Verify visibility first.
            row = (
                db.execute(
                    select(AnalystFeedback).where(
                        AnalystFeedback.id == feedback_id_uuid,
                        *_feedback_scope(db, analyst),
                    )
                )
                .scalars()
                .first()
            )
            if row is None:
                return []
            stmt = (
                select(FeedbackAudit)
                .where(FeedbackAudit.feedback_id == feedback_id_str)
                .order_by(FeedbackAudit.created_at.desc())
            )
            rows = db.execute(stmt).scalars().all()
            return list(rows)

    # ------------------------------------------------------------- helpers

    @staticmethod
    def _row_to_dict(row: AnalystFeedback) -> dict[str, Any]:
        return {
            "id": str(row.id),
            "analysis_id": row.analysis_id,
            "analyst_user_id": str(row.analyst_user_id) if row.analyst_user_id else None,
            "analyst_username": row.analyst_username,
            "system_verdict": row.system_verdict,
            "system_risk_level": row.system_risk_level,
            "system_risk_score": row.system_risk_score,
            "system_is_scored": row.system_is_scored,
            "ml_prediction": row.ml_prediction,
            "ml_confidence": row.ml_confidence,
            "model_name": row.model_name,
            "model_version": row.model_version,
            "model_route": row.model_route,
            "file_type": row.file_type,
            "assessment": row.assessment,
            "category": row.category,
            "reason": row.reason,
            "tags": list(row.tags or []),
            "reviewer_confidence": row.reviewer_confidence,
            "created_at": row.created_at.isoformat() if row.created_at else "",
            "updated_at": row.updated_at.isoformat() if row.updated_at else "",
        }


analyst_feedback_store = AnalystFeedbackStore()


__all__ = [
    "AnalystFeedbackStore",
    "analyst_feedback_store",
    "FEEDBACK_ASSESSMENTS",
    "FEEDBACK_CATEGORIES",
]

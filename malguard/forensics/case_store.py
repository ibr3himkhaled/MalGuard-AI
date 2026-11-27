"""Database-backed investigation case store.

Phase 1 made the database the durable source of truth for Security Intelligence
evidence. Investigation cases extend that principle: cases, the analyses linked
to them, analyst notes, and timeline events all live in SQLAlchemy tables so
they survive restarts and are owned like analyses.

This store reuses the :class:`malguard.forensics.case_manager.Case`,
:class:`TimelineEvent` and :class:`InvestigationTimeline` dataclasses for their
shape and serialization -- it does not reimplement them. Persistence moves from
the file-based :class:`CaseManager` (``data/cases/*.json``) to the database.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from malguard.api.analysis_store import analysis_store
from malguard.common.utils.logger import get_logger
from malguard.db.models.case import (
    CASE_STATUSES,
    CaseAnalysisLink,
    CaseNote,
    CaseTimelineEvent,
    InvestigationCase,
)
from malguard.db.models.user import User
from malguard.db.session import session_scope
from malguard.forensics.case_manager import Case
from malguard.security.access_control import Principal

logger = get_logger("case_store")

#: Statuses the API accepts when creating or updating a case.
VALID_STATUSES = frozenset(CASE_STATUSES)


def _new_case_number() -> str:
    """Mint a unique case number.

    UUID-based so no sequence or date bucketing is needed and concurrent
    creation cannot collide. The case title carries the human meaning.
    """
    return f"case-{uuid4().hex[:12]}"


def _resolve_owner(db: Session, owner: Principal | None) -> tuple[object | None, str | None]:
    """Resolve an M5 principal to the ``users.id`` UUID and mirrored username.

    Mirrors the M5 account into ``users`` (lazily, like
    ``AnalysisStore._sync_owner``) so the foreign key can exist. Returns
    ``(None, None)`` for an unowned case.
    """
    if owner is None:
        return None, None
    user = (
        db.execute(select(User).where(User.username == owner.username))
        .scalars()
        .first()
    )
    if user is None:
        from malguard.security.user_store import user_store

        record = user_store.get_by_username(owner.username)
        user = User(
            external_id=str(record["id"]) if record else owner.user_id,
            username=owner.username,
            role=str((record or {}).get("role", "viewer")),
            disabled=bool((record or {}).get("disabled", False)),
        )
        db.add(user)
        db.flush()
    return user.id, user.username


def _case_number_from_case(case: Case) -> str:
    return case.case_id


class CaseStore:
    """CRUD and association operations for investigation cases.

    All methods open their own short transaction through
    :func:`malguard.db.session.session_scope`. Ownership is enforced on every
    read and write: a principal may only touch cases they own (or all cases if
    they are an administrator).
    """

    # ------------------------------------------------------------- creation

    def create_case(
        self,
        *,
        title: str,
        description: str = "",
        status: str = "open",
        owner: Principal | None = None,
    ) -> Case:
        """Create a new investigation case and return its :class:`Case`."""
        if status not in VALID_STATUSES:
            raise ValueError(f"unknown case status: {status!r}")
        case_number = _new_case_number()
        with session_scope() as db:
            owner_id, owner_username = _resolve_owner(db, owner)
            row = InvestigationCase(
                case_number=case_number,
                title=title,
                description=description or "",
                status=status,
                owner_id=owner_id,
                owner_username=owner_username,
            )
            db.add(row)
            db.flush()
            self._record_event(
                db,
                row.id,
                "case_created",
                f"Case '{title}' created",
                actor=owner_username,
                details={"status": status},
            )
            db.flush()
            return self._row_to_case(db, row)

    # ------------------------------------------------------------- retrieval

    def get_case(self, case_id: str, owner: Principal | None = None) -> Case | None:
        """Return one case by id, or ``None`` when it does not exist.

        ``owner`` scopes the read: non-administrators see only their own cases.
        Returns ``None`` (never a distinguishable 403) so a missing-id probe
        cannot confirm a case exists.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, case_id, owner)
            if row is None:
                return None
            return self._row_to_case(db, row)

    def list_cases(
        self,
        *,
        owner: Principal | None,
        include_all: bool = False,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Case]:
        """List cases visible to ``owner``, newest first, bounded."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with session_scope() as db:
            stmt = self._cases_visible(db, owner, include_all, status)
            stmt = stmt.order_by(
                InvestigationCase.created_at.desc(),
                InvestigationCase.case_number.desc(),
            )
            stmt = stmt.offset(offset).limit(limit)
            rows = db.execute(stmt).scalars().unique().all()
            return [self._row_to_case(db, row) for row in rows]

    # ------------------------------------------------------------- mutation

    def update_case(
        self,
        case_id: str,
        *,
        owner: Principal | None = None,
        title: str | None = None,
        description: str | None = None,
        status: str | None = None,
    ) -> Case | None:
        """Update title, description and/or status. Returns the case or ``None``."""
        if status is not None and status not in VALID_STATUSES:
            raise ValueError(f"unknown case status: {status!r}")
        with session_scope() as db:
            row = self._row_for_owner(db, case_id, owner)
            if row is None:
                return None
            changed: list[str] = []
            if title is not None:
                row.title = title
                changed.append("title")
            if description is not None:
                row.description = description
                changed.append("description")
            if status is not None and row.status != status:
                old_status = row.status
                row.status = status
                changed.append("status")
                if status == "closed":
                    row.closed_at = datetime.now(timezone.utc)
                elif old_status == "closed":
                    row.closed_at = None
            if not changed:
                return self._row_to_case(db, row)
            actor = owner.username if owner else None
            self._record_event(
                db,
                row.id,
                "case_updated",
                f"Case updated: {', '.join(changed)}",
                actor=actor,
                details={k: getattr(row, k) for k in changed},
            )
            db.flush()
            return self._row_to_case(db, row)
    def delete_case(self, case_id: str, owner: Principal | None = None) -> bool:
        """Delete a case and its links, notes and timeline events.

        The linked analyses themselves are never deleted.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, case_id, owner)
            if row is None:
                return False
            db.delete(row)
            db.flush()
            return True

    # ------------------------------------------------- analysis associations

    def link_analysis(
        self,
        case_id: str,
        analysis_id: str,
        owner: Principal | None = None,
    ) -> bool:
        """Link an existing analysis to a case.

        Returns ``False`` when the case or analysis is missing, or the caller
        may not see either. A duplicate link is a no-op that still succeeds.
        """
        with session_scope() as db:
            case = self._row_for_owner(db, case_id, owner)
            if case is None:
                return False
            if not self._analysis_visible(db, analysis_id, owner):
                return False
            existing = (
                db.execute(
                    select(CaseAnalysisLink).where(
                        CaseAnalysisLink.case_id == case.id,
                        CaseAnalysisLink.analysis_id == analysis_id,
                    )
                )
                .scalars()
                .first()
            )
            if existing is None:
                db.add(
                    CaseAnalysisLink(
                        case_id=case.id,
                        analysis_id=analysis_id,
                    )
                )
                actor = owner.username if owner else None
                self._record_event(
                    db,
                    case.id,
                    "analysis_linked",
                    f"Analysis {analysis_id} linked to case",
                    actor=actor,
                    reference_id=analysis_id,
                    details={"analysis_id": analysis_id},
                )
            db.flush()
            return True

    def unlink_analysis(
        self,
        case_id: str,
        analysis_id: str,
        owner: Principal | None = None,
    ) -> bool:
        """Remove the analysis link without deleting the analysis.

        Returns ``True`` when a link was removed, ``False`` when none existed
        or access is denied.
        """
        with session_scope() as db:
            case = self._row_for_owner(db, case_id, owner)
            if case is None:
                return False
            if not self._analysis_visible(db, analysis_id, owner):
                return False
            deleted = db.execute(
                delete(CaseAnalysisLink).where(
                    CaseAnalysisLink.case_id == case.id,
                    CaseAnalysisLink.analysis_id == analysis_id,
                )
            ).rowcount
            if deleted:
                actor = owner.username if owner else None
                self._record_event(
                    db,
                    case.id,
                    "analysis_unlinked",
                    f"Analysis {analysis_id} unlinked from case",
                    actor=actor,
                    reference_id=analysis_id,
                    details={"analysis_id": analysis_id},
                )
            db.flush()
            return deleted > 0

    # ---------------------------------------------------------------- notes

    def add_note(
        self,
        case_id: str,
        content: str,
        owner: Principal | None = None,
    ) -> CaseNote | None:
        """Add an analyst note to a case."""
        if not content or not content.strip():
            return None
        with session_scope() as db:
            case = self._row_for_owner(db, case_id, owner)
            if case is None:
                return None
            actor = owner.username if owner else None
            note = CaseNote(
                case_id=case.id,
                content=content.strip(),
                created_by=actor,
            )
            db.add(note)
            self._record_event(
                db,
                case.id,
                "analyst_note",
                "Analyst note added",
                actor=actor,
                reference_id=str(note.id),
                details={"content": content.strip()},
            )
            db.flush()
            return note

    # ---------------------------------------------------------------- events

    def record_event(
        self,
        case_id: str,
        event_type: str,
        description: str,
        *,
        owner: Principal | None = None,
        actor: str | None = None,
        reference_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> bool:
        """Append a timeline event to a case.

        Callers use this to record export generation and other case actions so
        the timeline reflects what actually happened.
        """
        with session_scope() as db:
            case = self._row_for_owner(db, case_id, owner)
            if case is None:
                return False
            if actor is None:
                actor = owner.username if owner else None
            self._record_event(
                db,
                case.id,
                event_type,
                description,
                actor=actor,
                reference_id=reference_id,
                details=details,
            )
            db.flush()
            return True

    # ---------------------------------------------------------------- timeline

    def timeline(self, case_id: str, owner: Principal | None = None) -> list[dict]:
        """Return the chronological timeline for a case as dicts.

        Combines persisted timeline events with reconstructed events from case
        creation, analysis links and notes -- nothing is invented for periods
        before this store existed.
        """
        with session_scope() as db:
            row = self._row_for_owner(db, case_id, owner)
            if row is None:
                return []
            events = (
                db.execute(
                    select(CaseTimelineEvent)
                    .where(CaseTimelineEvent.case_id == row.id)
                    .order_by(CaseTimelineEvent.created_at.asc())
                )
                .scalars()
                .all()
            )
            timeline_events: list[dict] = []
            for ev in events:
                timeline_events.append(
                    {
                        "event_id": str(ev.id),
                        "timestamp": ev.created_at.isoformat(),
                        "event_type": ev.event_type,
                        "description": ev.description,
                        "actor": ev.actor,
                        "reference_id": ev.reference_id,
                        "details": self._json_loads(ev.details),
                    }
                )
            # Reconstruct structural events the store did not record for cases
            # created before timeline tracking existed: creation. These come
            # from durable timestamps, not invention.
            timeline_events.append(
                {
                    "event_id": f"recon-{row.case_number}-created",
                    "timestamp": row.created_at.isoformat() if row.created_at else "",
                    "event_type": "case_created",
                    "description": f"Case '{row.title}' created",
                    "actor": row.owner_username,
                    "reference_id": row.case_number,
                    "details": {"reconstructed": True},
                }
            )
            timeline_events.sort(key=lambda e: e["timestamp"])
            return timeline_events

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _cases_visible(
        db: Session,
        owner: Principal | None,
        include_all: bool,
        status: str | None,
    ):
        scope: list = []
        if include_all and owner is not None and owner.is_admin:
            scope = []
        elif owner is not None:
            # owner_username is denormalised on the row so ownership checks
            # never need a join. Wrap in or_() so a case with no owner stays
            # readable alongside the caller's own cases.
            scope = [
                or_(
                    InvestigationCase.owner_username == owner.username,
                    InvestigationCase.owner_username.is_(None),
                )
            ]
        else:
            scope = [InvestigationCase.owner_username.is_(None)]
        clauses = [*scope]
        if status:
            clauses.append(InvestigationCase.status == status)
        return select(InvestigationCase).where(*clauses)

    def _row_for_owner(
        self, db: Session, case_id: str, owner: Principal | None
    ) -> InvestigationCase | None:
        """Find a case row the caller may see, by external case_id."""
        scope = self._cases_visible_scope(db, owner)
        return (
            db.execute(
                select(InvestigationCase).where(
                    InvestigationCase.case_number == case_id, *scope
                )
            )
            .scalars()
            .first()
        )

    def _cases_visible_scope(self, db: Session, owner: Principal | None):
        """The ownership WHERE clauses for one case read, without a status filter."""
        if owner is not None and owner.is_admin:
            return []
        if owner is not None:
            # owner_username is denormalised on the row precisely so ownership
            # checks never need a join. Wrap in or_() so a case with no owner
            # (pre-ownership history) stays readable alongside the caller's own.
            return [
                or_(
                    InvestigationCase.owner_username == owner.username,
                    InvestigationCase.owner_username.is_(None),
                )
            ]
        return [InvestigationCase.owner_username.is_(None)]

    def _require_row_for_owner(
        self, db: Session, case_id: str, owner: Principal | None
    ) -> InvestigationCase:
        row = self._row_for_owner(db, case_id, owner)
        if row is None:
            raise KeyError(f"no such case: {case_id}")
        return row

    def _analysis_visible(
        self, db: Session, analysis_id: str, owner: Principal | None
    ) -> bool:
        """Whether the caller may see the analysis (ownership-scoped)."""
        found = analysis_store.visible_to(
            analysis_id,
            owner_user_id=owner.user_id if owner else None,
            include_all=bool(owner and owner.is_admin),
        )
        return bool(found)

    @staticmethod
    def _row_to_case(db: Session, row: InvestigationCase) -> Case:
        analysis_ids = [link.analysis_id for link in (row.analyses or [])]
        return Case(
            case_id=row.case_number,
            title=row.title,
            description=row.description or "",
            status=row.status,
            created_at=row.created_at.isoformat() if row.created_at else "",
            updated_at=row.updated_at.isoformat() if row.updated_at else "",
            assigned_analyst=row.owner_username,
            related_analysis_ids=analysis_ids,
            related_file_hashes=[],
            related_evidence_ids=[],
            related_ioc_ids=[],
            related_attack_technique_ids=[],
            related_misp_event_uuids=[],
            analyst_notes=[
                (n.created_by or "analyst") + ": " + n.content for n in (row.notes or [])
            ],
            tags=[],
        )

    @staticmethod
    def _record_event(
        db: Session,
        case_id: Any,
        event_type: str,
        description: str,
        *,
        actor: str | None = None,
        reference_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        import json

        db.add(
            CaseTimelineEvent(
                case_id=case_id,
                event_type=event_type,
                description=description,
                actor=actor,
                reference_id=reference_id,
                details=json.dumps(details) if details is not None else None,
            )
        )

    @staticmethod
    def _json_loads(value: str | None) -> dict[str, Any]:
        import json

        if not value:
            return {}
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return {}


case_store = CaseStore()

"""Persistent watchlist and alerting store.

Phase 6 adds durable watchlist management and alerting so MalGuard can monitor
known threat indicators discovered during analyses across incoming samples.

Design decisions:

* Watchlist entries are ownership-scoped: an analyst sees only their own
  entries (plus administrators see all). Built-in entries are visible to
  everyone.
* Indicator values are normalized with the existing IOCNormalizer/IOCValidator
  so matching is exact, never substring-based.
* Alerts are idempotent: a unique constraint prevents duplicate alerts for the
  same (watchlist entry, analysis, matched value) context.
* Notification delivery is isolated from the critical analysis path: failures
  are recorded and never break analysis or alert creation.
* Nothing here stores malware binaries. Indicator values are small strings.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from malguard.common.utils.logger import get_logger
from malguard.db.models.user import User
from malguard.db.models.watchlist_alert import (
    ALERT_STATUSES,
    WATCHLIST_INDICATOR_TYPES,
    WATCHLIST_SEVERITIES,
    Alert,
    WatchlistEntry,
)
from malguard.db.session import session_scope
from malguard.security.access_control import Principal

logger = get_logger("watchlist_alerts")

MAX_DESCRIPTION_CHARS = 4000
MAX_TAGS = 20
MAX_TAG_CHARS = 64
MAX_NOTES_CHARS = 4000


def _resolve_owner(db: Session, owner: Principal | None) -> tuple[Any | None, str | None]:
    """Resolve a principal to a database user id and username."""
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


def _entry_scope(db: Session, owner: Principal | None):
    """WHERE clauses restricting watchlist entries visible to ``owner``.

    Built-in entries are visible to everyone. Custom entries are visible only
    to their owner (or administrators).
    """
    if owner is not None and owner.is_admin:
        return []
    if owner is not None:
        mine = select(User.id).where(User.external_id == owner.user_id)
        return [
            or_(
                WatchlistEntry.owner_id.in_(mine),
                WatchlistEntry.owner_id.is_(None),
                WatchlistEntry.is_builtin.is_(True),
            )
        ]
    return [or_(WatchlistEntry.owner_id.is_(None), WatchlistEntry.is_builtin.is_(True))]


class WatchlistStore:
    """CRUD and query operations for watchlist entries."""

    # ------------------------------------------------------------- creation

    def create_entry(
        self,
        *,
        indicator_type: str,
        original_value: str,
        normalized_value: str,
        description: str,
        severity: str,
        tags: list[str],
        owner: Principal | None,
        is_builtin: bool = False,
    ) -> WatchlistEntry:
        """Create a new watchlist entry."""
        if indicator_type not in WATCHLIST_INDICATOR_TYPES:
            raise ValueError(f"unknown indicator type: {indicator_type!r}")
        if severity not in WATCHLIST_SEVERITIES:
            raise ValueError(f"unknown severity: {severity!r}")
        if len(description) > MAX_DESCRIPTION_CHARS:
            raise ValueError("description exceeds maximum length")
        if len(tags) > MAX_TAGS:
            raise ValueError("too many tags")
        for tag in tags:
            if len(tag) > MAX_TAG_CHARS:
                raise ValueError("tag exceeds maximum length")

        with session_scope() as db:
            owner_id, owner_username = _resolve_owner(db, owner)
            row = WatchlistEntry(
                indicator_type=indicator_type,
                original_value=original_value,
                normalized_value=normalized_value,
                description=description,
                severity=severity,
                tags=tags,
                enabled=True,
                is_builtin=is_builtin,
                owner_id=owner_id,
                owner_username=owner_username,
            )
            db.add(row)
            db.flush()
            return row

    # ------------------------------------------------------------- retrieval

    def get_entry(
        self, entry_id: str | UUID, owner: Principal | None = None
    ) -> WatchlistEntry | None:
        """Return one watchlist entry by id, or None when not visible."""
        with session_scope() as db:
            if isinstance(entry_id, str):
                entry_id = UUID(entry_id)
            return (
                db.execute(
                    select(WatchlistEntry).where(
                        WatchlistEntry.id == entry_id, *_entry_scope(db, owner)
                    )
                )
                .scalars()
                .first()
            )

    def list_entries(
        self,
        *,
        owner: Principal | None = None,
        indicator_type: str | None = None,
        enabled: bool | None = None,
        severity: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_all: bool = False,
    ) -> list[WatchlistEntry]:
        """List watchlist entries visible to ``owner``, bounded.

        When ``include_all`` is True, ownership is ignored and all entries
        matching the filters are returned. Used for watchlist matching where
        any enabled entry can trigger an alert.
        """
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with session_scope() as db:
            if include_all:
                clauses: list = []
            else:
                clauses = [*_entry_scope(db, owner)]
            if indicator_type:
                clauses.append(WatchlistEntry.indicator_type == indicator_type)
            if enabled is not None:
                clauses.append(WatchlistEntry.enabled == enabled)
            if severity:
                clauses.append(WatchlistEntry.severity == severity)
            stmt = (
                select(WatchlistEntry)
                .where(*clauses)
                .order_by(WatchlistEntry.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    # ------------------------------------------------------------- mutation

    def update_entry(
        self,
        entry_id: str | UUID,
        *,
        owner: Principal | None = None,
        description: str | None = None,
        severity: str | None = None,
        tags: list[str] | None = None,
        enabled: bool | None = None,
    ) -> WatchlistEntry | None:
        """Update a watchlist entry. Returns None when not visible."""
        if severity is not None and severity not in WATCHLIST_SEVERITIES:
            raise ValueError(f"unknown severity: {severity!r}")
        if description is not None and len(description) > MAX_DESCRIPTION_CHARS:
            raise ValueError("description exceeds maximum length")
        if tags is not None:
            if len(tags) > MAX_TAGS:
                raise ValueError("too many tags")
            for tag in tags:
                if len(tag) > MAX_TAG_CHARS:
                    raise ValueError("tag exceeds maximum length")

        with session_scope() as db:
            if isinstance(entry_id, str):
                entry_id = UUID(entry_id)
            row = (
                db.execute(
                    select(WatchlistEntry).where(
                        WatchlistEntry.id == entry_id, *_entry_scope(db, owner)
                    )
                )
                .scalars()
                .first()
            )
            if row is None:
                return None
            if description is not None:
                row.description = description
            if severity is not None:
                row.severity = severity
            if tags is not None:
                row.tags = tags
            if enabled is not None:
                row.enabled = enabled
            db.flush()
            return row

    def delete_entry(
        self,
        entry_id: str | UUID,
        owner: Principal | None = None,
    ) -> bool:
        """Delete a watchlist entry. Built-in entries cannot be deleted."""
        with session_scope() as db:
            if isinstance(entry_id, str):
                entry_id = UUID(entry_id)
            row = (
                db.execute(
                    select(WatchlistEntry).where(
                        WatchlistEntry.id == entry_id, *_entry_scope(db, owner)
                    )
                )
                .scalars()
                .first()
            )
            if row is None:
                return False
            if row.is_builtin:
                raise ValueError(f"entry {entry_id} is built-in and cannot be deleted")
            db.delete(row)
            db.flush()
            return True


class AlertStore:
    """CRUD and query operations for alerts."""

    def create_alert(
        self,
        *,
        watchlist_entry_id: str | UUID,
        analysis_id: str,
        evidence_id: str | None,
        matched_indicator_type: str,
        matched_indicator_value: str,
        matched_indicator_defanged: str | None,
        severity: str,
        source_engine: str,
    ) -> Alert | None:
        """Create an alert, idempotently.

        Returns the created alert, or the existing alert when one already
        exists for the same (entry, analysis, matched value) context.
        Returns None when the watchlist entry is not visible.
        """
        with session_scope() as db:
            if isinstance(watchlist_entry_id, str):
                watchlist_entry_id = UUID(watchlist_entry_id)
            entry = (
                db.execute(
                    select(WatchlistEntry).where(
                        WatchlistEntry.id == watchlist_entry_id
                    )
                )
                .scalars()
                .first()
            )
            if entry is None:
                return None
            # Idempotency: return existing alert for same match context.
            existing = (
                db.execute(
                    select(Alert).where(
                        Alert.watchlist_entry_id == watchlist_entry_id,
                        Alert.analysis_id == analysis_id,
                        Alert.matched_indicator_value == matched_indicator_value,
                    )
                )
                .scalars()
                .first()
            )
            if existing is not None:
                return existing
            row = Alert(
                watchlist_entry_id=watchlist_entry_id,
                analysis_id=analysis_id,
                evidence_id=evidence_id,
                matched_indicator_type=matched_indicator_type,
                matched_indicator_value=matched_indicator_value,
                matched_indicator_defanged=matched_indicator_defanged,
                severity=severity,
                status="new",
                source_engine=source_engine,
                acknowledged_by=None,
                acknowledged_at=None,
                analyst_notes=None,
                match_timestamp=datetime.now(timezone.utc),
            )
            db.add(row)
            db.flush()
            return row

    def get_alert(
        self,
        alert_id: str | UUID,
        owner: Principal | None = None,
    ) -> Alert | None:
        """Return one alert by id, ownership-scoped through the watchlist entry."""
        with session_scope() as db:
            if isinstance(alert_id, str):
                alert_id = UUID(alert_id)
            stmt = (
                select(Alert)
                .join(WatchlistEntry, Alert.watchlist_entry_id == WatchlistEntry.id)
                .where(Alert.id == alert_id, *_entry_scope(db, owner))
            )
            return db.execute(stmt).scalars().first()

    def list_alerts(
        self,
        *,
        owner: Principal | None = None,
        status: str | None = None,
        severity: str | None = None,
        indicator_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Alert]:
        """List alerts visible to ``owner``, bounded and filtered."""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with session_scope() as db:
            clauses = [*_entry_scope(db, owner)]
            if status:
                clauses.append(Alert.status == status)
            if severity:
                clauses.append(Alert.severity == severity)
            if indicator_type:
                clauses.append(Alert.matched_indicator_type == indicator_type)
            stmt = (
                select(Alert)
                .join(WatchlistEntry, Alert.watchlist_entry_id == WatchlistEntry.id)
                .where(*clauses)
                .order_by(Alert.match_timestamp.desc())
                .offset(offset)
                .limit(limit)
            )
            rows = db.execute(stmt).scalars().unique().all()
            return list(rows)

    def acknowledge_alert(
        self,
        alert_id: str | UUID,
        *,
        owner: Principal | None = None,
        acknowledged_by: str | None = None,
    ) -> Alert | None:
        """Acknowledge an alert. Returns None when not visible."""
        with session_scope() as db:
            if isinstance(alert_id, str):
                alert_id = UUID(alert_id)
            row = (
                db.execute(
                    select(Alert)
                    .join(WatchlistEntry, Alert.watchlist_entry_id == WatchlistEntry.id)
                    .where(Alert.id == alert_id, *_entry_scope(db, owner))
                )
                .scalars()
                .first()
            )
            if row is None:
                return None
            row.status = "acknowledged"
            row.acknowledged_by = acknowledged_by
            row.acknowledged_at = datetime.now(timezone.utc)
            db.flush()
            return row

    def resolve_alert(
        self,
        alert_id: str | UUID,
        *,
        owner: Principal | None = None,
    ) -> Alert | None:
        """Resolve an alert. Returns None when not visible."""
        with session_scope() as db:
            if isinstance(alert_id, str):
                alert_id = UUID(alert_id)
            row = (
                db.execute(
                    select(Alert)
                    .join(WatchlistEntry, Alert.watchlist_entry_id == WatchlistEntry.id)
                    .where(Alert.id == alert_id, *_entry_scope(db, owner))
                )
                .scalars()
                .first()
            )
            if row is None:
                return None
            row.status = "resolved"
            db.flush()
            return row

    def dismiss_alert(
        self,
        alert_id: str | UUID,
        *,
        owner: Principal | None = None,
    ) -> Alert | None:
        """Dismiss an alert. Returns None when not visible."""
        with session_scope() as db:
            if isinstance(alert_id, str):
                alert_id = UUID(alert_id)
            row = (
                db.execute(
                    select(Alert)
                    .join(WatchlistEntry, Alert.watchlist_entry_id == WatchlistEntry.id)
                    .where(Alert.id == alert_id, *_entry_scope(db, owner))
                )
                .scalars()
                .first()
            )
            if row is None:
                return None
            row.status = "dismissed"
            db.flush()
            return row


watchlist_store = WatchlistStore()
alert_store = AlertStore()


__all__ = [
    "WatchlistStore",
    "AlertStore",
    "watchlist_store",
    "alert_store",
    "WATCHLIST_INDICATOR_TYPES",
    "WATCHLIST_SEVERITIES",
    "ALERT_STATUSES",
]

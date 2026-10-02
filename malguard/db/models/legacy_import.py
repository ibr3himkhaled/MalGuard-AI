"""Ledger of legacy JSON imports.

One row per import attempt that actually committed. ``(source_path,
source_sha256)`` is unique, and that uniqueness is what makes the migration
idempotent at the storage layer rather than only in application logic: a second
run against an unchanged file cannot insert a second ledger row, and the
importer uses that as its "already done" signal.

``imported_ids`` keeps the exact external ids that run created, so a rollback
can delete precisely those rows and nothing else. Without it, rolling back means
guessing which rows came from JSON, which for a table that has been written to
by normal operation since would be guesswork.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from malguard.db.base import Base, TimestampMixin, UUIDMixin, utcnow


class LegacyImport(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "legacy_imports"
    __table_args__ = (
        UniqueConstraint("source_path", "source_sha256", name="uq_legacy_imports_source"),
        Index("ix_legacy_imports_imported_at", "imported_at"),
    )

    source_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    imported_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: The external ids this run created, in import order.
    imported_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    #: Set when the run was a rollback of an earlier import.
    rolled_back_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    rolled_back_count: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    #: Version of the importer that wrote this row, so a future reader can tell
    #: whether the record was produced by today's logic.
    tool_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    def is_active(self) -> bool:
        return self.rolled_back_at is None

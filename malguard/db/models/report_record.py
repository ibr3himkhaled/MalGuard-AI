"""Generated report metadata.

A row records *that* a report exists, which analysis and owner it belongs to,
and enough to verify it has not been tampered with. The bytes stay on disk.

The path is stored because the recovery tooling needs it, and it is never
returned by the API: it is an internal filesystem location and disclosing it
would tell a caller where the application keeps its files. :func:`public_ref`
is the only representation the API is allowed to use.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin, utcnow

REPORT_KINDS = ("detail", "summary")


class ReportRecord(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "report_records"
    __table_args__ = (
        CheckConstraint("kind IN ('detail', 'summary')", name="kind_is_known"),
        CheckConstraint("size_bytes >= 0", name="size_non_negative"),
        UniqueConstraint("analysis_id", "kind", name="uq_report_records_kind"),
        Index("ix_report_records_created", "created_at"),
    )

    analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("analyses.id", ondelete="CASCADE"), nullable=True, index=True
    )
    #: NULL for a corpus-wide summary, which belongs to no single analysis.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="detail")
    #: Internal only.
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    #: SHA-256 of the rendered file, so recovery can prove a restored report is
    #: the one that was written.
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    generated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    analysis = relationship("Analysis", back_populates="reports")
    owner = relationship("User")

    def public_ref(self) -> dict:
        """The only report metadata shape the API may return.

        Carries the id, kind, size and hash. No path, no owner id, no internal
        identifier for the file on disk.
        """
        return {
            "report_id": str(self.id),
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "content_sha256": self.content_sha256,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
        }

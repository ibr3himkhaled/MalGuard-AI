"""File metadata.

One row per distinct file, keyed by SHA-256, so re-analysing the same bytes
does not duplicate the metadata. ``upload_path`` records where the file *was*
during the run; it is deliberately never served to a client, because it is an
internal filesystem path (see ``docs/database/RECOVERY_AND_BACKUP.md``).

M2's version of this model declared ``md5`` NOT NULL and ``quarantined`` with
``default=True``. Both were wrong for a table that has to hold migrated history:
legacy analyses have no MD5, and nothing in the corpus has been quarantined.
Automatic quarantine is opt-in (``MALGUARD_QUARANTINE_MALICIOUS``, SEC-20), so
defaulting it to ``True`` would have been a claim the application does not make.
"""

from __future__ import annotations

from sqlalchemy import BigInteger, Boolean, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin


class FileSample(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "file_samples"
    __table_args__ = (
        Index("ix_file_samples_detected_type", "detected_type"),
    )

    sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    #: Nullable: the legacy store never recorded an MD5, and inventing one would
    #: be a fabrication rather than a migration.
    md5: Mapped[str | None] = mapped_column(String(32), nullable=True)
    file_name: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    detected_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: Internal only. Never returned by the API.
    upload_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    analyses = relationship("Analysis", back_populates="file_sample")
    fingerprints = relationship(
        "SampleFingerprint",
        back_populates="sample",
        cascade="all, delete-orphan",
    )

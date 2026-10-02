"""Declarative base and shared column conventions.

Kept from M2 (where the first SQLAlchemy skeleton landed) and extended with two
things M7 needs:

* a **naming convention**, so Alembic autogenerate produces stable,
  deterministic constraint names instead of ``None``-named ones that cannot be
  altered or dropped later;
* :class:`TimestampMixin` that works identically on SQLite and PostgreSQL.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, MetaData
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

#: Applied to every table. SQLite tolerates long names; PostgreSQL truncates at
#: 63 characters, so names stay short and are never generated ad hoc.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def utcnow() -> datetime:
    """Timezone-aware UTC now, used for client-side defaults.

    SQLite has no native timezone-aware datetime, so a value written from Python
    and read back can differ in awareness between engines. Every timestamp in
    this schema is therefore written from Python rather than by a server
    default, and normalised to UTC on the way in and out.
    """
    return datetime.now(timezone.utc)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class UUIDMixin:
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)

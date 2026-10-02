"""Identity mirror for referential ownership.

M5 put credentials in a hardened JSON store (``malguard.security.user_store``)
and that store remains authoritative for authentication, password hashes and
role checks. This table is **not** a second credential store: it holds no
password material and no session data. It exists so an analysis row can carry a
real foreign key to the account that requested it, which in turn gives the
ownership guarantee a live constraint rather than a string comparison.

:func:`sync_user` upserts from the M5 store, so the two cannot drift for a user
that has ever submitted an analysis. See ``docs/database/SCHEMA.md`` for why this
was not done by migrating the whole of M5's authentication.
"""

from __future__ import annotations

from sqlalchemy import Boolean, CheckConstraint, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from malguard.db.base import Base, TimestampMixin, UUIDMixin

#: Roles mirrored from the M5 store. Listed so the CHECK constraint rejects a
#: typo at the storage layer rather than at a check deep in a route.
KNOWN_ROLES = ("admin", "analyst", "viewer")


class User(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="role_is_known"),
    )

    #: The M5 user id, verbatim. Keeping the original value means a row here can
    #: always be joined back to the authoritative record.
    external_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="viewer")
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    analyses = relationship("Analysis", back_populates="owner")
    audit_events = relationship("AuditEvent", back_populates="actor")

    def can_read_all_analyses(self) -> bool:
        """Whether this account may see analyses it did not submit.

        Administrators only. An analyst sees their own submissions plus their
        own; there is no implicit team visibility, because the schema has no
        concept of a team to scope it to.
        """
        return self.role == "admin"

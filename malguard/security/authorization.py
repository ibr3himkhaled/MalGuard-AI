"""Resource-level authorization.

:mod:`malguard.security.access_control` answers "may this *endpoint* be
called?". This module answers "may this *principal* see this *record*?".

Analysis records are persisted in SQLAlchemy and carry an owner for
authenticated uploads. The API resolves that owner to the stable user id and
passes it to :func:`authorize_analysis`; a non-admin principal can access an
owned analysis only when the owner id matches. Administrators retain the
documented override.

Records created before ownership was introduced (and records submitted without
an authenticated owner through explicitly supported internal paths) may still
have no owner. Ownerless legacy records are administrator-only; an ordinary
analyst must never receive a record merely because ownership metadata is absent.
"""

from __future__ import annotations

from malguard.security.access_control import Principal

#: Roles that may read analysis history, results and reports.
READ_ROLES: frozenset[str] = frozenset({"admin", "analyst"})

#: Roles that may submit work (upload, analyze, change own password).
WRITE_ROLES: frozenset[str] = frozenset({"admin", "analyst"})

#: Roles that may change verdict-producing behaviour (model activation,
#: minting and revoking API tokens for other users).
ADMIN_ROLES: frozenset[str] = frozenset({"admin"})


# `principal is not None` rather than `bool(principal)`: both are correct at
# runtime, but a truthiness test does not narrow an Optional for a type checker,
# so the attribute access on the right-hand side is an error under mypy. The
# explicit comparison is also the more precise statement of intent -- None means
# "no principal", not "a principal that happens to be falsy".
def can_read(principal: Principal | None) -> bool:
    return principal is not None and principal.role in READ_ROLES


def can_write(principal: Principal | None) -> bool:
    return principal is not None and principal.role in WRITE_ROLES


def is_admin(principal: Principal | None) -> bool:
    return principal is not None and principal.role in ADMIN_ROLES


def authorize_analysis(
    principal: Principal | None,
    analysis_id: str,
    *,
    owner_id: str | None = None,
) -> None:
    """Authorise access to one analysis, or raise :class:`AuthorizationError`.

    ``owner_id`` is the analysis's owner when the record carries one. It is
    ``None`` for every record written before ownership existed (and for all
    records today), which is treated as shared history: readable by any
    principal with read access. When M7 persists an owner, pass it here and
    the same call site enforces per-user isolation.
    """
    if not can_read(principal):
        raise AuthorizationError("authentication required")
    assert principal is not None  # narrowed by can_read
    # Administrators retain the documented support/audit override. A missing
    # owner is not proof that a record is public or shared: it is legacy data
    # whose ownership cannot be established, so deny it to ordinary analysts.
    if is_admin(principal):
        return
    if owner_id is None:
        raise AuthorizationError("legacy analysis has no verified owner")
    if owner_id == principal.user_id:
        return
    raise AuthorizationError("not the owner of this analysis")


def authorize_self_or_admin(principal: Principal | None, target_user_id: str) -> None:
    """Guard operations scoped to a single user (own sessions, own tokens)."""
    if not principal:
        raise AuthorizationError("authentication required")
    if principal.user_id == target_user_id or is_admin(principal):
        return
    raise AuthorizationError("administrator role required")


class AuthorizationError(Exception):
    """Raised when a principal may not touch a specific resource."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def authorize_role(principal: Principal | None, required: str) -> None:
    """Raise unless the principal holds ``required`` (or is an admin)."""
    if not principal:
        raise AuthorizationError("authentication required")
    if principal.role == required or is_admin(principal):
        return
    raise AuthorizationError(f"role '{required}' required")

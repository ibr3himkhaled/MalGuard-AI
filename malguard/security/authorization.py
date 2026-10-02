"""Resource-level authorization.

:mod:`malguard.security.access_control` answers "may this *endpoint* be
called?". This module answers "may this *principal* see this *record*?".

MalGuard stores analyses in a single shared history file and every user sees
the same results, so today the honest answer is "any authenticated analyst
may read any analysis" -- and pretending otherwise would be a security claim
the storage layer cannot support. What *is* done now is that every read of a
result funnels through :func:`authorize_analysis`, so adding real ownership in
M7 (when feature persistence moves to SQLAlchemy) is a one-place change
instead of an audit of every route.

The data model already carries what ownership needs: users have stable ``id``
values, and roles are attached to records rather than baked into routes.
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
    if owner_id is None:
        return
    if owner_id == principal.user_id or is_admin(principal):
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

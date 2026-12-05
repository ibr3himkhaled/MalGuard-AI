"""Programmatic API tokens.

Browser traffic authenticates with the signed session cookie. Anything
scripted (CI, notebooks, a CLI) authenticates with
``Authorization: Bearer mg_...`` instead.

Only the SHA-256 digest of a token is persisted, so a leaked
``api_tokens.json`` cannot be replayed against the API. The raw value is
shown exactly once, at creation. Bearer requests are CSRF-exempt because they
carry no ambient browser credential that a cross-site page could ride on.
"""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from config.settings import settings
from malguard.security.store import SecureJsonStore

TOKEN_PREFIX = "mg_"
VALID_SCOPES = ("read", "write", "admin")
_STORE_VERSION = 1
#: Lifetime applied when the caller does not choose one. ``None`` means never.
DEFAULT_TTL_DAYS = 90
#: Do not rewrite ``last_used_at`` more often than this.
_TOUCH_THROTTLE_SECONDS = 60
#: Bound the document so it cannot grow without limit.
_MAX_TOKENS = 500

MAX_TTL_DAYS = 365


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalise_scopes(scopes: object) -> tuple[str, ...]:
    """Return only known scopes, in canonical order.

    An empty, malformed or unknown-only scope set stays empty: the middleware
    treats that as insufficient rather than as unrestricted access.
    """
    if not isinstance(scopes, (list, tuple, set, frozenset)):
        return ()
    known = set(VALID_SCOPES)
    return tuple(scope for scope in VALID_SCOPES if scope in scopes and scope in known)


class ApiTokenStore:
    """Tokens keyed by SHA-256 digest so verification is a single lookup."""

    def __init__(self) -> None:
        self._store = SecureJsonStore(
            settings.api_tokens_path, default={"version": _STORE_VERSION, "tokens": {}}
        )
        self._last_touch: dict[str, float] = {}

    @property
    def path(self):
        return self._store.path

    @path.setter
    def path(self, value) -> None:
        self._store.path = value
        self._last_touch.clear()

    # ----------------------------------------------------------------- writes

    def issue(
        self,
        user_id: str,
        name: str,
        *,
        ttl_days: int | None = DEFAULT_TTL_DAYS,
        scopes: list[str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Create a token. Returns ``(raw_token, metadata)``; raw is shown once."""
        label = (name or "").strip()[:64] or "unnamed"
        if ttl_days is not None and not 1 <= int(ttl_days) <= MAX_TTL_DAYS:
            raise ValueError(f"ttl_days must be between 1 and {MAX_TTL_DAYS}, or null")
        normalised = normalise_scopes(["read", "write"] if scopes is None else scopes)
        if not normalised:
            raise ValueError("at least one valid scope is required")

        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        key = digest(raw)
        created = _now()
        expires = created + timedelta(days=int(ttl_days)) if ttl_days else None
        record = {
            "id": uuid.uuid4().hex,
            "user_id": user_id,
            "name": label,
            "scopes": list(normalised),
            "created_at": _iso(created),
            "expires_at": _iso(expires) if expires else None,
            "last_used_at": None,
            "revoked": False,
        }

        def _add(document: dict[str, Any]) -> None:
            tokens = document.setdefault("tokens", {})
            tokens[key] = record
            self._trim(tokens)

        self._store.mutate(_add)
        return raw, dict(record)

    def revoke(self, token_id: str, *, user_id: str | None = None) -> bool:
        """Revoke a token. Returns False if it was missing or already revoked."""
        revoked = False

        def _drop(document: dict[str, Any]) -> bool:
            nonlocal revoked
            for record in document.get("tokens", {}).values():
                if record.get("id") != token_id:
                    continue
                if user_id is not None and record.get("user_id") != user_id:
                    return False
                if record.get("revoked"):
                    return False
                record["revoked"] = True
                record["revoked_at"] = _iso(_now())
                revoked = True
                return True
            return False

        self._store.mutate(_drop)
        return revoked

    # --------------------------------------------------------------- queries

    def revoke_all_for_user(self, user_id: str) -> int:
        """Revoke every currently-live token belonging to the supplied user.

        Password changes and account-recovery flows use this to invalidate
        bearer credentials as well as browser sessions. Token hashes remain in
        the store as revoked audit records until normal trimming.
        """
        revoked_at = _iso(_now())
        count = 0

        def _revoke(document: dict[str, Any]) -> bool:
            nonlocal count
            for record in document.get("tokens", {}).values():
                if record.get("user_id") != user_id or record.get("revoked"):
                    continue
                record["revoked"] = True
                record["revoked_at"] = revoked_at
                count += 1
            return count > 0

        self._store.mutate(_revoke)
        return count

    def verify(self, raw: str) -> dict[str, Any] | None:
        """Return the live token record for a raw bearer value, else ``None``."""
        if not raw or not isinstance(raw, str):
            return None
        if not raw.startswith(TOKEN_PREFIX):
            return None
        record = self._store.read().get("tokens", {}).get(digest(raw))
        if not record or record.get("revoked"):
            return None
        expires = _parse(record.get("expires_at"))
        if expires is not None and expires <= _now():
            return None
        self._touch(digest(raw))
        return {k: v for k, v in record.items() if k != "hash"}

    def _touch(self, key: str) -> None:
        monotonic = time.monotonic()
        if monotonic - self._last_touch.get(key, 0.0) < _TOUCH_THROTTLE_SECONDS:
            return
        self._last_touch[key] = monotonic
        stamp = _iso(_now())

        def _bump(document: dict[str, Any]) -> bool:
            record = document.get("tokens", {}).get(key)
            if not record:
                return False
            record["last_used_at"] = stamp
            return True

        self._store.mutate(_bump)

    def get_by_id(self, token_id: str, *, user_id: str | None = None) -> dict[str, Any] | None:
        for record in self._store.read().get("tokens", {}).values():
            if record.get("id") != token_id:
                continue
            if user_id is not None and record.get("user_id") != user_id:
                return None
            return dict(record)
        return None

    def list_for_user(self, user_id: str) -> list[dict[str, Any]]:
        records = [
            dict(r)
            for r in self._store.read().get("tokens", {}).values()
            if r.get("user_id") == user_id
        ]
        records.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
        return records

    def count(self) -> int:
        return len(self._store.read().get("tokens", {}))

    @staticmethod
    def _trim(tokens: dict[str, Any]) -> None:
        if len(tokens) <= _MAX_TOKENS:
            return
        ordered = sorted(
            tokens.items(), key=lambda kv: str((kv[1] or {}).get("created_at") or "")
        )
        for key, _ in ordered[: len(tokens) - _MAX_TOKENS]:
            tokens.pop(key, None)


api_token_store = ApiTokenStore()

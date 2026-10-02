"""Server-side session records.

The browser only ever holds a *signed* cookie containing an opaque session id
(``malguard_session``). Validity, expiry, CSRF binding and revocation all live
server-side, so logout and "invalidate every session for this user" take
effect immediately rather than waiting for a cookie to age out.

Expiry is two-dimensional:

* idle expiry -- ``session_ttl_seconds`` of inactivity;
* absolute expiry -- ``session_absolute_ttl_seconds`` from creation, which
  activity can never push back.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from config.settings import settings
from malguard.security.store import SecureJsonStore

#: Do not rewrite the document more often than this while sliding expiry.
_PERSIST_THROTTLE_SECONDS = 60
_STORE_VERSION = 1
#: Bound the document so an attacker cannot grow it without limit.
_MAX_SESSIONS = 5_000
_SEPARATOR = "."
_SIGNATURE_CHARS = 32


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


def _signature(sid: str) -> str:
    digest = hmac.new(
        settings.secret_key.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return digest[:_SIGNATURE_CHARS]


def sign_sid(sid: str) -> str:
    """Bind a session id to the server secret.

    The id is already unguessable and useless without the server-side record,
    but signing means a tampered or stale cookie is rejected *before* any
    lookup, so forged cookies never reach the store.
    """
    return f"{sid}{_SEPARATOR}{_signature(sid)}"


def unsign_sid(cookie_value: str) -> str | None:
    """Recover a session id from a cookie value, or ``None`` when it does not
    verify."""
    if not cookie_value:
        return None
    sid, separator, signature = cookie_value.partition(_SEPARATOR)
    if not separator or not sid or not signature:
        return None
    if not hmac.compare_digest(signature, _signature(sid)):
        return None
    return sid


class SessionStore:
    def __init__(self) -> None:
        self._store = SecureJsonStore(
            settings.sessions_path, default={"version": _STORE_VERSION, "sessions": {}}
        )
        self._lock = threading.RLock()
        self._last_touch: dict[str, float] = {}

    @property
    def path(self):
        return self._store.path

    @path.setter
    def path(self, value) -> None:
        self._store.path = value
        self._last_touch.clear()

    # -------------------------------------------------------------- lifecycle

    def create(
        self,
        user_id: str,
        *,
        ip: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[str, str]:
        """Mint a brand-new session. Returns ``(session_id, csrf_token)``.

        A fresh id on every login is what stops session fixation: any id an
        attacker planted in the victim's browser is replaced, not reused.
        """
        now = _now()
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        record = {
            "user_id": user_id,
            "csrf": csrf,
            "created_at": _iso(now),
            "last_seen": _iso(now),
            "expires_at": _iso(self._idle_deadline(now)),
            "ip": ip or "",
            "user_agent": (user_agent or "")[:256],
        }

        def _add(document: dict[str, Any]) -> None:
            sessions = document.setdefault("sessions", {})
            sessions[sid] = record
            self._trim(sessions)

        self._store.mutate(_add)
        return sid, csrf

    def _idle_deadline(self, now: datetime) -> datetime:
        return now + timedelta(seconds=settings.session_ttl_seconds)

    def _absolute_deadline(self, created_at: datetime) -> datetime:
        return created_at + timedelta(seconds=settings.session_absolute_ttl_seconds)

    def get(self, sid: str) -> dict[str, Any] | None:
        """Return a live session record, or ``None`` if unknown or expired."""
        if not sid:
            return None
        sessions = self._store.read().get("sessions", {})
        record = sessions.get(sid)
        if not record:
            return None
        now = _now()
        expires = _parse(record.get("expires_at"))
        created = _parse(record.get("created_at"))
        if expires is None or expires <= now:
            self.revoke(sid)
            return None
        if created is not None and self._absolute_deadline(created) <= now:
            self.revoke(sid)
            return None
        return dict(record)

    def touch(self, sid: str, *, ip: str | None = None, user_agent: str | None = None) -> None:
        """Slide the idle window forward (throttled to one write per minute)."""
        now = _now()
        monotonic = time.monotonic()
        last = self._last_touch.get(sid, 0.0)
        if monotonic - last < _PERSIST_THROTTLE_SECONDS:
            return
        self._last_touch[sid] = monotonic

        def _slide(document: dict[str, Any]) -> bool:
            record = document.setdefault("sessions", {}).get(sid)
            if not record:
                return False
            created = _parse(record.get("created_at")) or now
            deadline = min(self._idle_deadline(now), self._absolute_deadline(created))
            record["expires_at"] = _iso(deadline)
            record["last_seen"] = _iso(now)
            if ip:
                record["ip"] = ip
            if user_agent:
                record["user_agent"] = user_agent[:256]
            return True

        self._store.mutate(_slide)

    def rotate_csrf(self, sid: str) -> str | None:
        """Issue a new CSRF token for an existing session (post-login)."""
        token = secrets.token_urlsafe(32)

        def _set(document: dict[str, Any]) -> bool:
            record = document.setdefault("sessions", {}).get(sid)
            if not record:
                return False
            record["csrf"] = token
            return True

        if self._store.mutate(_set):
            self._last_touch.pop(sid, None)
            return token
        return None

    def read_csrf(self, sid: str) -> str | None:
        record = self.get(sid)
        return str(record["csrf"]) if record and record.get("csrf") else None

    def list_for_user(self, user_id: str) -> list[tuple[str, dict[str, Any]]]:
        """``(session_id, record)`` pairs for one user, newest first.

        The caller is responsible for truncating the id before it reaches a
        response body: a leaked session listing must not hand out a usable
        credential.
        """
        pairs = [
            (sid, record)
            for sid, record in self._store.read().get("sessions", {}).items()
            if record.get("user_id") == user_id
        ]
        pairs.sort(key=lambda kv: str(kv[1].get("created_at") or ""), reverse=True)
        return pairs

    def revoke(self, sid: str) -> bool:
        def _drop(document: dict[str, Any]) -> bool:
            sessions = document.setdefault("sessions", {})
            if sid in sessions:
                del sessions[sid]
                return True
            return False

        self._last_touch.pop(sid, None)
        return bool(self._store.mutate(_drop))

    def revoke_for_user(self, user_id: str) -> int:
        def _drop(document: dict[str, Any]) -> int:
            sessions = document.setdefault("sessions", {})
            doomed = [s for s, r in sessions.items() if r.get("user_id") == user_id]
            for sid in doomed:
                del sessions[sid]
                self._last_touch.pop(sid, None)
            return len(doomed)

        return int(self._store.mutate(_drop))

    def purge_expired(self) -> int:
        def _sweep(document: dict[str, Any]) -> int:
            sessions = document.setdefault("sessions", {})
            now = _now()
            doomed = []
            for sid, record in sessions.items():
                expires = _parse(record.get("expires_at"))
                created = _parse(record.get("created_at"))
                if expires is None or expires <= now:
                    doomed.append(sid)
                elif created is not None and self._absolute_deadline(created) <= now:
                    doomed.append(sid)
            for sid in doomed:
                del sessions[sid]
                self._last_touch.pop(sid, None)
            return len(doomed)

        return int(self._store.mutate(_sweep))

    def count(self) -> int:
        return len(self._store.read().get("sessions", {}))

    @staticmethod
    def _trim(sessions: dict[str, Any]) -> None:
        if len(sessions) <= _MAX_SESSIONS:
            return
        ordered = sorted(
            sessions.items(),
            key=lambda kv: str((kv[1] or {}).get("last_seen") or ""),
        )
        for sid, _ in ordered[: len(sessions) - _MAX_SESSIONS]:
            sessions.pop(sid, None)


session_store = SessionStore()

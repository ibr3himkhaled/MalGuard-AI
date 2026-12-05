"""User records for MalGuard.

Single-user today, multi-user capable tomorrow: records already carry an
``id`` and a ``role`` so ownership-based checks can be layered on in M7 when
feature persistence moves to SQLAlchemy. Passwords are stored only as Argon2id
hashes; there is no code path that writes a plaintext password.

No administrator is created at install time. The first admin is created by
either ``python -m malguard.security.create_admin`` or the first-run HTTP
setup endpoint, both of which refuse to run once a user already exists unless
an explicit role is requested.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from config.settings import settings
from malguard.security.passwords import hash_password, needs_rehash, verify_password
from malguard.security.store import SecureJsonStore

Role = Literal["admin", "analyst"]

ROLES: tuple[Role, ...] = ("admin", "analyst")

_USERNAME = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
MIN_PASSWORD_LENGTH = 12

_STORE_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class UserStore:
    def __init__(self) -> None:
        self._store = SecureJsonStore(
            settings.users_path,
            default={"version": _STORE_VERSION, "users": []},
        )

    # ------------------------------------------------------------- helpers

    @property
    def path(self):
        """Re-pointed by the test suite to isolate storage."""
        return self._store.path

    @path.setter
    def path(self, value) -> None:
        self._store.path = value

    # ------------------------------------------------------------- queries

    def count(self) -> int:
        return len(self._store.read().get("users", []))

    def list_users(self) -> list[dict[str, Any]]:
        return [dict(u) for u in self._store.read().get("users", [])]

    def get(self, user_id: str) -> dict[str, Any] | None:
        for user in self._store.read().get("users", []):
            if user.get("id") == user_id:
                return dict(user)
        return None

    def get_by_username(self, username: str) -> dict[str, Any] | None:
        needle = username.strip().lower()
        for user in self._store.read().get("users", []):
            if str(user.get("username", "")).lower() == needle:
                return dict(user)
        return None

    # -------------------------------------------------------------- writes

    @staticmethod
    def validate_username(username: str) -> str:
        cleaned = (username or "").strip()
        if not _USERNAME.match(cleaned):
            raise ValueError(
                "username must be 3-64 characters using letters, digits, '.', '_' or '-'"
            )
        return cleaned

    @staticmethod
    def validate_password(password: str) -> None:
        if len(password or "") < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
        if password.strip() == password and password.isdigit():
            raise ValueError("password must not be only digits")

    def create(self, username: str, password: str, role: Role = "admin") -> dict[str, Any]:
        if role not in ROLES:
            raise ValueError(f"unknown role: {role!r}")
        cleaned = self.validate_username(username)
        self.validate_password(password)

        record = {
            "id": uuid.uuid4().hex,
            "username": cleaned,
            "password_hash": hash_password(password),
            "role": role,
            "disabled": False,
            "created_at": _now(),
            "last_login_at": None,
        }

        def _append(document: dict[str, Any]) -> dict[str, Any]:
            users = document.setdefault("users", [])
            if any(str(u.get("username", "")).lower() == cleaned.lower() for u in users):
                raise ValueError(f"user '{cleaned}' already exists")
            users.append(record)
            return record

        created = self._store.mutate(_append)
        # Never leave the hash on the object handed back to callers.
        return {k: v for k, v in created.items() if k != "password_hash"}

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        """Return the user record on success, ``None`` otherwise.

        The verification is always performed -- against a throw-away hash when
        the username does not exist -- so response time does not reveal
        whether an account is present.
        """
        from malguard.security.passwords import dummy_verify

        record = self.get_by_username(username)
        if record is None:
            dummy_verify()
            return None
        if record.get("disabled"):
            dummy_verify()
            return None
        if not verify_password(record.get("password_hash", ""), password):
            return None

        user_id = record["id"]
        if needs_rehash(record.get("password_hash", "")):
            new_hash = hash_password(password)
            self._store.mutate(
                lambda doc: self._bump(doc, user_id, {"password_hash": new_hash})
            )
        self._store.mutate(
            lambda doc: self._bump(doc, user_id, {"last_login_at": _now()})
        )
        record = self.get(user_id) or record
        return {k: v for k, v in record.items() if k != "password_hash"}

    @staticmethod
    def _bump(document: dict[str, Any], user_id: str, changes: dict[str, Any]) -> bool:
        for user in document.get("users", []):
            if user.get("id") == user_id:
                user.update(changes)
                return True
        return False

    def set_password(self, user_id: str, password: str) -> bool:
        self.validate_password(password)
        new_hash = hash_password(password)
        return bool(
            self._store.mutate(
                lambda doc: self._bump(doc, user_id, {"password_hash": new_hash})
            )
        )

    def set_role(self, user_id: str, role: Role) -> bool:
        if role not in ROLES:
            raise ValueError(f"unknown role: {role!r}")
        return bool(
            self._store.mutate(lambda doc: self._bump(doc, user_id, {"role": role}))
        )

    def set_disabled(self, user_id: str, disabled: bool = True) -> bool:
        """Enable or disable an account without deleting its history.

        Authentication already refuses a disabled record (and the middleware
        rejects its sessions/tokens), so this is the non-destructive way to
        retire an account while keeping the id that owns existing analyses.
        Callers should also revoke the account's sessions and API tokens.
        """
        return bool(
            self._store.mutate(
                lambda doc: self._bump(doc, user_id, {"disabled": bool(disabled)})
            )
        )

    def public_view(self, user: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": user.get("id"),
            "username": user.get("username"),
            "role": user.get("role"),
            "created_at": user.get("created_at"),
            "last_login_at": user.get("last_login_at"),
        }


user_store = UserStore()

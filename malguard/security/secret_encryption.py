"""Authenticated encryption for credentials stored in the MalGuard database.

The encryption key is independent from the session-signing key and from the
database file. It must be supplied through MALGUARD_SECRETS_ENCRYPTION_KEY
(Fernet URL-safe base64 key) and backed up separately from the database.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from config.settings import settings

_PREFIX = "fernet:v1:"


class SecretEncryptionError(RuntimeError):
    """A credential cannot be safely encrypted or decrypted."""


def _fernet() -> Fernet:
    raw = (settings.secrets_encryption_key or "").strip()
    if not raw:
        raise SecretEncryptionError(
            "MALGUARD_SECRETS_ENCRYPTION_KEY is required to store or use "
            "notification credentials"
        )
    try:
        return Fernet(raw.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise SecretEncryptionError(
            "MALGUARD_SECRETS_ENCRYPTION_KEY is not a valid Fernet key"
        ) from exc


def is_encrypted_secret(value: str | None) -> bool:
    return bool(value and value.startswith(_PREFIX))


def encrypt_secret(value: str) -> str:
    """Encrypt a non-empty secret using the independent Fernet key."""
    if not isinstance(value, str) or not value:
        raise SecretEncryptionError("secret value must be a non-empty string")
    token = _fernet().encrypt(value.encode("utf-8")).decode("ascii")
    return _PREFIX + token


def decrypt_secret(value: str) -> str:
    """Decrypt a new-format value; return a legacy plaintext for lazy migration.

    A legacy plaintext is never written back as plaintext: callers must
    immediately re-encrypt it before using it for an external connection.
    """
    if not isinstance(value, str) or not value:
        raise SecretEncryptionError("stored secret is empty")
    if not value.startswith(_PREFIX):
        return value
    token = value[len(_PREFIX):]
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
        raise SecretEncryptionError(
            "stored notification secret could not be decrypted; verify the "
            "MALGUARD_SECRETS_ENCRYPTION_KEY backup"
        ) from exc


def migrate_legacy_notification_secrets() -> int:
    """Encrypt all legacy plaintext notification secrets in one transaction.

    The server calls this after database bootstrap and before it begins serving.
    If plaintext rows exist but the independent encryption key is unavailable,
    startup fails rather than keeping credentials in plaintext.
    """
    from sqlalchemy import select

    from malguard.db.models.watchlist_alert import NotificationConfigSecret
    from malguard.db.session import session_scope

    migrated = 0
    with session_scope() as db:
        rows = (
            db.execute(select(NotificationConfigSecret))
            .scalars()
            .all()
        )
        if not rows:
            return 0
        # Resolve the key whenever secrets exist, even if they already carry
        # ciphertext. A stale/missing key must fail startup rather than leave
        # notifications silently unusable until the first delivery attempt.
        cipher = _fernet()
        for row in rows:
            stored = row.encrypted_value
            if is_encrypted_secret(stored):
                token = stored[len(_PREFIX):]
                try:
                    cipher.decrypt(token.encode("ascii")).decode("utf-8")
                except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
                    raise SecretEncryptionError(
                        "stored notification secret could not be decrypted; verify "
                        "the MALGUARD_SECRETS_ENCRYPTION_KEY backup"
                    ) from exc
                continue
            if not stored:
                raise SecretEncryptionError(
                    "an empty legacy notification secret cannot be migrated safely"
                )
            token = cipher.encrypt(stored.encode("utf-8")).decode("ascii")
            row.encrypted_value = _PREFIX + token
            migrated += 1
    return migrated


__all__ = [
    "SecretEncryptionError",
    "encrypt_secret",
    "decrypt_secret",
    "is_encrypted_secret",
    "migrate_legacy_notification_secrets",
]

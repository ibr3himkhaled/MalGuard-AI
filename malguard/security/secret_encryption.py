"""Authenticated encryption for application-managed integration secrets.

The encryption key is derived from the operator-managed MALGUARD_SECRET_KEY.
The database stores only a versioned Fernet token; changing SECRET_KEY requires
re-encrypting retained integration secrets before the old key is discarded.
"""
from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import settings

_PREFIX = "enc:v1:"
_SALT = b"MalGuard/integration-secrets/HKDF-SHA256/v1"
_INFO = b"smtp-and-notification-config-secrets"


def _cipher() -> Fernet:
    # Development creates a fresh session key on each process start when the
    # operator has not supplied one. Never persist credentials with that
    # ephemeral key: they would become undecryptable after the next restart.
    if settings.secret_key_is_ephemeral:
        raise RuntimeError(
            "SMTP credentials cannot be stored while MALGUARD_SECRET_KEY is "
            "ephemeral. Set a stable random MALGUARD_SECRET_KEY (at least 32 "
            "characters) before configuring email notifications."
        )
    secret = (settings.secret_key or "").encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError(
            "MALGUARD_SECRET_KEY must contain at least 32 bytes "
            "to encrypt stored secrets"
        )
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_SALT,
        info=_INFO,
    ).derive(secret)
    return Fernet(base64.urlsafe_b64encode(key))


def is_encrypted_secret(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)


def encrypt_secret(value: str) -> str:
    """Encrypt a non-empty integration secret with an authenticated envelope."""
    if not isinstance(value, str) or not value:
        raise ValueError("secret must be a non-empty string")
    if is_encrypted_secret(value):
        # Avoid double-encrypting an authenticated token, but allow a user's
        # literal password to begin with the reserved-looking prefix.
        try:
            _cipher().decrypt(value[len(_PREFIX):].encode("ascii"))
        except (InvalidToken, UnicodeError, ValueError):
            pass
        else:
            return value
    token = _cipher().encrypt(value.encode("utf-8")).decode("ascii")
    return _PREFIX + token


def decrypt_secret(value: str) -> str:
    """Decrypt a versioned secret; return unmarked legacy plaintext unchanged."""
    if not isinstance(value, str):
        raise ValueError("stored secret is not text")
    if not is_encrypted_secret(value):
        return value
    try:
        plaintext = _cipher().decrypt(value[len(_PREFIX):].encode("ascii"))
    except (InvalidToken, UnicodeError, ValueError) as exc:
        raise ValueError("stored integration secret could not be authenticated") from exc
    return plaintext.decode("utf-8")


def migrate_legacy_notification_secrets() -> int:
    """Encrypt legacy plaintext SMTP secrets in one idempotent transaction.

    This runs after database bootstrap and before notification delivery starts.
    A development process with an ephemeral session key is refused by
    :func:`encrypt_secret`, leaving legacy values untouched until a stable
    key is configured.
    """
    from sqlalchemy import select

    from malguard.db.models.watchlist_alert import NotificationConfigSecret
    from malguard.db.session import session_scope

    migrated = 0
    with session_scope() as db:
        rows = db.execute(select(NotificationConfigSecret)).scalars().all()
        for row in rows:
            if not is_encrypted_secret(row.encrypted_value):
                row.encrypted_value = encrypt_secret(row.encrypted_value)
                migrated += 1
    return migrated


__all__ = [
    "encrypt_secret",
    "decrypt_secret",
    "is_encrypted_secret",
    "migrate_legacy_notification_secrets",
]

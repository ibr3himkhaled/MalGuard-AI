"""Authenticated encryption for secrets persisted in MalGuard's database.

The key is preferably supplied independently through
MALGUARD_NOTIFICATION_ENCRYPTION_KEY. For backward compatibility the session
key is used when the dedicated key is unset; production deployments should set
a separate high-entropy key so rotating session cookies does not invalidate
stored notification credentials.
"""
from __future__ import annotations

from base64 import urlsafe_b64encode

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select

from config.settings import settings
from malguard.db.models.watchlist_alert import NotificationConfigSecret
from malguard.db.session import session_scope

_PREFIX = "fernet:v1:"
_KEY_CONTEXT = b"malguard:notification-config-secrets:v1\x00"


def _cipher() -> Fernet:
    # A development Settings instance may generate a fresh random
    # session key at every process start. Never persist credentials with that
    # ephemeral key: the next restart would make the ciphertext unrecoverable.
    if settings.notification_encryption_key:
        configured_key = settings.notification_encryption_key
    elif settings.env == "production":
        # Production refuses to start without an explicit stable session key.
        # This fallback preserves old deployments while a dedicated key is
        # provisioned.
        configured_key = settings.secret_key
    else:
        raise RuntimeError(
            "Set MALGUARD_NOTIFICATION_ENCRYPTION_KEY to a stable, separate "
            "32+ character key before saving or migrating SMTP credentials."
        )
    secret = configured_key.encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError(
            "MALGUARD_NOTIFICATION_ENCRYPTION_KEY or the production "
            "MALGUARD_SECRET_KEY must contain at least 32 characters."
        )
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_KEY_CONTEXT,
    ).derive(secret)
    return Fernet(urlsafe_b64encode(derived))


def is_encrypted_secret(value: str) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)


def encrypt_secret(value: str) -> str:
    """Encrypt a value at rest; already-encrypted values are left unchanged."""
    if not isinstance(value, str):
        raise TypeError("secret value must be text")
    token = _cipher().encrypt(value.encode("utf-8")).decode("ascii")
    return _PREFIX + token


def decrypt_secret(value: str) -> str:
    """Decrypt a versioned ciphertext, failing closed on legacy/plaintext data."""
    if not is_encrypted_secret(value):
        raise ValueError("notification secret is not encrypted; startup migration is required")
    try:
        token = value[len(_PREFIX):].encode("ascii")
        return _cipher().decrypt(token).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError) as exc:
        raise ValueError("notification secret cannot be decrypted with the current key") from exc


def encrypt_legacy_notification_secrets() -> int:
    """One-time, idempotent backfill for credentials saved before encryption."""
    migrated = 0
    with session_scope() as db:
        rows = db.execute(select(NotificationConfigSecret)).scalars().all()
        for row in rows:
            if not is_encrypted_secret(row.encrypted_value):
                row.encrypted_value = encrypt_secret(row.encrypted_value)
                migrated += 1
    return migrated

"""Authenticated encryption for secrets persisted in MalGuard's database.

The encryption key is derived from MALGUARD_SECRET_KEY with a domain-separated
SHA-256 derivation. Rotating MALGUARD_SECRET_KEY therefore requires operators
to re-enter notification credentials; this is deliberately documented rather
than silently storing secrets in plaintext or inventing a second implicit key.
"""
from __future__ import annotations

import hashlib
from base64 import urlsafe_b64encode

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select

from config.settings import settings
from malguard.db.models.watchlist_alert import NotificationConfigSecret
from malguard.db.session import session_scope

_PREFIX = "fernet:v1:"
_KEY_CONTEXT = b"malguard:notification-config-secrets:v1\x00"


def _cipher() -> Fernet:
    secret = (settings.secret_key or "").encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError("MALGUARD_SECRET_KEY must be configured before encrypting secrets")
    key = urlsafe_b64encode(hashlib.sha256(_KEY_CONTEXT + secret).digest())
    return Fernet(key)


def is_encrypted_secret(value: str) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)


def encrypt_secret(value: str) -> str:
    """Encrypt a value at rest; already-encrypted values are left unchanged."""
    if not isinstance(value, str):
        raise TypeError("secret value must be text")
    if is_encrypted_secret(value):
        # Validate that it belongs to the current key instead of double-wrapping.
        decrypt_secret(value)
        return value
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

from __future__ import annotations

from cryptography.fernet import Fernet

import pytest
from sqlalchemy import select

from config.settings import settings
from malguard.db.models.watchlist_alert import (
    NotificationConfigSecret,
)
from malguard.db.session import session_scope
from malguard.security.secret_encryption import is_encrypted_secret


def test_notification_secrets_are_encrypted_before_database_storage(client, monkeypatch):
    monkeypatch.setattr(
        settings, "secrets_encryption_key", Fernet.generate_key().decode()
    )
    smtp_password = "smtp-secret-that-must-not-be-plaintext"
    webhook_secret = "webhook-secret-that-must-not-be-plaintext"

    response = client.post(
        "/api/v1/notifications/config",
        json={
            "config_type": "webhook",
            "is_enabled": True,
            "webhook_url": "https://hooks.example.test/ingest",
            "smtp_password": smtp_password,
            "webhook_secret": webhook_secret,
        },
    )
    assert response.status_code == 200, response.text
    assert smtp_password not in response.text
    assert webhook_secret not in response.text

    with session_scope() as db:
        records = db.execute(
            select(NotificationConfigSecret)
        ).scalars().all()
        stored = {row.secret_key: row.encrypted_value for row in records}

    assert is_encrypted_secret(stored["smtp_password"])
    assert is_encrypted_secret(stored["webhook_secret"])
    assert smtp_password not in stored["smtp_password"]
    assert webhook_secret not in stored["webhook_secret"]


def test_notification_secret_write_fails_closed_without_key(client, monkeypatch):
    monkeypatch.setattr(settings, "secrets_encryption_key", "")
    response = client.post(
        "/api/v1/notifications/config",
        json={
            "config_type": "email",
            "is_enabled": True,
            "smtp_host": "smtp.example.test",
            "smtp_port": 587,
            "smtp_password": "must-not-be-saved",
        },
    )
    assert response.status_code == 503
    assert "MALGUARD_SECRETS_ENCRYPTION_KEY" in response.json()["detail"]


def test_startup_secret_check_refuses_an_encryption_key_mismatch(client, monkeypatch):
    from cryptography.fernet import Fernet
    from malguard.db.models.watchlist_alert import NotificationConfig
    from malguard.security.secret_encryption import (
        SecretEncryptionError,
        encrypt_secret,
        migrate_legacy_notification_secrets,
    )

    first_key = Fernet.generate_key().decode()
    second_key = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "secrets_encryption_key", first_key)

    with session_scope() as db:
        config = NotificationConfig(config_type="email", is_enabled=True)
        db.add(config)
        db.flush()
        db.add(
            NotificationConfigSecret(
                config_id=config.id,
                secret_key="smtp_password",
                encrypted_value=encrypt_secret("already-encrypted"),
            )
        )

    monkeypatch.setattr(settings, "secrets_encryption_key", second_key)
    with pytest.raises(SecretEncryptionError, match="could not be decrypted"):
        migrate_legacy_notification_secrets()

def test_legacy_plaintext_notification_secrets_migrate_before_service_use(client, monkeypatch):
    from cryptography.fernet import Fernet
    from sqlalchemy import select

    from malguard.db.models.watchlist_alert import NotificationConfig
    from malguard.security.secret_encryption import (
        SecretEncryptionError,
        decrypt_secret,
        is_encrypted_secret,
        migrate_legacy_notification_secrets,
    )

    raw_secret = "pre-upgrade-smtp-password"
    with session_scope() as db:
        config = NotificationConfig(config_type="email", is_enabled=True)
        db.add(config)
        db.flush()
        secret = NotificationConfigSecret(
            config_id=config.id,
            secret_key="smtp_password",
            encrypted_value=raw_secret,
        )
        db.add(secret)
        db.flush()
        secret_id = secret.id

    monkeypatch.setattr(settings, "secrets_encryption_key", "")
    with pytest.raises(SecretEncryptionError, match="MALGUARD_SECRETS_ENCRYPTION_KEY"):
        migrate_legacy_notification_secrets()

    with session_scope() as db:
        unchanged = db.get(NotificationConfigSecret, secret_id)
        assert unchanged.encrypted_value == raw_secret

    monkeypatch.setattr(
        settings, "secrets_encryption_key", Fernet.generate_key().decode()
    )
    assert migrate_legacy_notification_secrets() == 1

    with session_scope() as db:
        migrated = db.get(NotificationConfigSecret, secret_id)
        assert is_encrypted_secret(migrated.encrypted_value)
        assert decrypt_secret(migrated.encrypted_value) == raw_secret

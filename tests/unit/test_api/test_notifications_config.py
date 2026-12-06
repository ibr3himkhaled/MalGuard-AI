"""Regression tests for protected notification configuration secrets."""
from __future__ import annotations

from uuid import UUID

from sqlalchemy import select

from malguard.db.models.watchlist_alert import NotificationConfigSecret
from malguard.db.session import session_scope


def test_smtp_password_is_encrypted_before_database_persistence(
    client, monkeypatch
) -> None:
    from config.settings import settings

    # Keep the session key used by the authenticated client, but treat it as
    # stable for the duration of this persistence test.
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    password = "smtp-secret-that-must-not-be-plaintext"
    response = client.post(
        "/api/v1/notifications/config",
        json={
            "config_type": "email",
            "is_enabled": True,
            "smtp_host": "smtp.example.test",
            "smtp_port": 587,
            "smtp_username": "malguard@example.test",
            "smtp_password": password,
            "from_address": "malguard@example.test",
            "to_addresses": ["operator@example.test"],
        },
    )

    assert response.status_code == 200, response.text
    assert password not in response.text
    with session_scope() as db:
        stored = (
            db.execute(
                select(NotificationConfigSecret).where(
                    NotificationConfigSecret.config_id == UUID(response.json()["id"]),
                    NotificationConfigSecret.secret_key == "smtp_password",
                )
            )
            .scalars()
            .first()
        )
        assert stored is not None
        assert stored.encrypted_value.startswith("enc:v1:")
        assert password not in stored.encrypted_value

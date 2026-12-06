from __future__ import annotations

from starlette.testclient import TestClient

from config.settings import settings


def test_smtp_password_configuration_rejects_ephemeral_session_key(
    client: TestClient,
    monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "_secret_key_ephemeral", True)
    response = client.post(
        "/api/v1/notifications/config",
        json={
            "config_type": "email",
            "is_enabled": True,
            "smtp_host": "smtp.example.invalid",
            "smtp_port": 587,
            "smtp_username": "malguard",
            "smtp_password": "temporary-test-password",
            "from_address": "malguard@example.invalid",
            "to_addresses": ["operator@example.invalid"],
        },
    )

    assert response.status_code == 503
    assert "stable MALGUARD_SECRET_KEY" in response.json()["detail"]


def test_smtp_password_is_encrypted_before_database_persistence(
    client: TestClient,
    monkeypatch,
) -> None:
    from malguard.db.models.watchlist_alert import NotificationConfigSecret
    from malguard.db.session import session_scope
    from malguard.security.secret_encryption import decrypt_secret, is_encrypted_secret

    # Keep the exact key used to sign the authenticated client's session. Only
    # change the ephemeral marker; changing secret_key here invalidates login.
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    password = "smtp-secret-never-store-this-plaintext"

    response = client.post(
        "/api/v1/notifications/config",
        json={
            "config_type": "email",
            "is_enabled": True,
            "smtp_host": "smtp.example.invalid",
            "smtp_port": 587,
            "smtp_username": "malguard",
            "smtp_password": password,
            "from_address": "malguard@example.invalid",
            "to_addresses": ["operator@example.invalid"],
        },
    )

    assert response.status_code == 200
    assert password not in response.text
    with session_scope() as db:
        secret = (
            db.query(NotificationConfigSecret)
            .filter(NotificationConfigSecret.secret_key == "smtp_password")
            .first()
        )
        assert secret is not None
        assert is_encrypted_secret(secret.encrypted_value)
        assert password not in secret.encrypted_value
        assert decrypt_secret(secret.encrypted_value) == password

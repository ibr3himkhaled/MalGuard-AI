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

"""Tests for authenticated encryption of persisted integration secrets."""
from __future__ import annotations

import pytest

from config.settings import settings
from malguard.security.secret_encryption import (
    decrypt_secret,
    encrypt_secret,
    is_encrypted_secret,
    migrate_legacy_notification_secrets,
)


def test_secret_encryption_round_trips_and_never_stores_plaintext(monkeypatch) -> None:
    monkeypatch.setattr(
        settings, "secret_key", "test-secret-key-for-encryption-1234567890"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    plaintext = "smtp-password-that-must-not-be-in-the-database"

    encrypted = encrypt_secret(plaintext)

    assert encrypted.startswith("enc:v1:")
    assert plaintext not in encrypted
    assert decrypt_secret(encrypted) == plaintext
    assert is_encrypted_secret(encrypted)

    # Session-key changes invalidate ciphertext by design; deployments must
    # retain this key for as long as encrypted notification credentials exist.


def test_encryption_is_stable_across_repeated_uses_of_the_same_key(monkeypatch) -> None:
    monkeypatch.setattr(
        settings, "secret_key", "test-secret-key-for-encryption-1234567890"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    encrypted = encrypt_secret("smtp-password")

    assert decrypt_secret(encrypted) == "smtp-password"
    assert encrypt_secret(encrypted) == encrypted


def test_tampered_secret_fails_closed(monkeypatch) -> None:
    monkeypatch.setattr(settings, "secret_key", "test-secret-key-for-encryption-1234567890")
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    encrypted = encrypt_secret("smtp-password")

    with pytest.raises(ValueError, match="could not be authenticated"):
        decrypt_secret("enc:v1:invalid-token")


def test_legacy_plaintext_is_readable_for_lazy_migration() -> None:
    assert decrypt_secret("legacy-plaintext") == "legacy-plaintext"
    assert not is_encrypted_secret("legacy-plaintext")



def test_legacy_notification_secrets_are_migrated_idempotently(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    import malguard.security.secret_encryption as secret_module

    monkeypatch.setattr(
        settings, "secret_key", "migration-test-stable-secret-1234567890"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    legacy = SimpleNamespace(encrypted_value="legacy-smtp-password")
    already_encrypted = SimpleNamespace(
        encrypted_value=encrypt_secret("existing-smtp-password")
    )

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def execute(self, _statement):
            return self

        def scalars(self):
            return self

        def all(self):
            return [legacy, already_encrypted]

    monkeypatch.setattr(secret_module, "session_scope", FakeSession)

    assert migrate_legacy_notification_secrets() == 1
    assert decrypt_secret(legacy.encrypted_value) == "legacy-smtp-password"
    assert decrypt_secret(already_encrypted.encrypted_value) == "existing-smtp-password"


def test_encryption_requires_a_strong_application_secret(monkeypatch) -> None:
    monkeypatch.setattr(settings, "secret_key", "short")
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)

    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        encrypt_secret("smtp-password")


def test_ephemeral_development_session_key_cannot_encrypt_persistent_secrets(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        settings, "secret_key", "long-but-ephemeral-development-session-key"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", True)

    with pytest.raises(RuntimeError, match="is ephemeral"):
        encrypt_secret("smtp-password")


def test_literal_password_may_start_with_the_encryption_prefix(monkeypatch) -> None:
    monkeypatch.setattr(settings, "secret_key", "test-secret-key-for-encryption-1234567890")
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    literal = "enc:v1:this-is-a-users-actual-password"

    encrypted = encrypt_secret(literal)

    assert encrypted != literal
    assert decrypt_secret(encrypted) == literal


def test_wrong_master_key_cannot_decrypt_a_secret(monkeypatch) -> None:
    monkeypatch.setattr(
        settings, "secret_key", "first-test-secret-key-for-encryption-123456"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)
    encrypted = encrypt_secret("smtp-password")
    monkeypatch.setattr(
        settings, "secret_key", "second-test-secret-key-for-encryption-12345"
    )
    monkeypatch.setattr(settings, "_secret_key_ephemeral", False)

    with pytest.raises(ValueError, match="could not be authenticated"):
        decrypt_secret(encrypted)

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from malguard.security.secret_encryption import (
    SecretEncryptionError,
    decrypt_secret,
    encrypt_secret,
    is_encrypted_secret,
)


def test_secret_is_encrypted_at_rest_and_round_trips(monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "secrets_encryption_key", Fernet.generate_key().decode())
    plaintext = "smtp-password-that-must-not-be-in-the-database"
    ciphertext = encrypt_secret(plaintext)
    assert is_encrypted_secret(ciphertext)
    assert plaintext not in ciphertext
    assert decrypt_secret(ciphertext) == plaintext


def test_missing_key_fails_closed_for_encryption(monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "secrets_encryption_key", "")
    with pytest.raises(SecretEncryptionError, match="MALGUARD_SECRETS_ENCRYPTION_KEY"):
        encrypt_secret("smtp-password")


def test_legacy_plaintext_is_identified_for_lazy_migration():
    legacy = "old-plaintext-password"
    assert not is_encrypted_secret(legacy)
    assert decrypt_secret(legacy) == legacy


def test_invalid_key_or_ciphertext_fails_closed(monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "secrets_encryption_key", Fernet.generate_key().decode())
    with pytest.raises(SecretEncryptionError, match="could not be decrypted"):
        decrypt_secret("fernet:v1:corrupt")

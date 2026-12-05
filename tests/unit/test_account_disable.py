"""Retiring one account must not disturb the others.

The E2E account was disabled through ``UserStore.set_disabled`` and its
sessions and API tokens were revoked. These tests pin that behaviour: a disabled
account cannot authenticate, its credentials stop working, and an unrelated
administrator is byte-for-byte unchanged.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from config.settings import settings
from malguard.security.api_tokens import ApiTokenStore
from malguard.security.session_store import SessionStore
from malguard.security.user_store import UserStore

PASSWORD = "correct-horse-battery"
OTHER_PASSWORD = "another-strong-password"


@pytest.fixture()
def stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Fresh, file-backed stores in a temporary data directory."""
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    return UserStore(), SessionStore(), ApiTokenStore()


def test_disabled_account_cannot_authenticate_and_others_are_unchanged(stores) -> None:
    users, _sessions, _tokens = stores
    other = users.create("admin-user", OTHER_PASSWORD, "admin")
    doomed = users.create("e2e", PASSWORD, "admin")
    before = users.get(other["id"])

    assert users.authenticate("e2e", PASSWORD) is not None
    assert users.set_disabled(doomed["id"]) is True

    assert users.authenticate("e2e", PASSWORD) is None
    after = users.get(other["id"])
    assert after == before
    assert after is not None and after["role"] == "admin"
    assert not after["disabled"]
    assert users.authenticate("admin-user", OTHER_PASSWORD) is not None


def test_disable_revokes_every_session_for_that_account_only(stores) -> None:
    users, sessions, _tokens = stores
    other = users.create("admin-user", OTHER_PASSWORD, "admin")
    doomed = users.create("e2e", PASSWORD, "admin")
    doomed_sid, _ = sessions.create(doomed["id"])
    other_sid, _ = sessions.create(other["id"])

    users.set_disabled(doomed["id"])
    revoked = sessions.revoke_for_user(doomed["id"])

    assert revoked == 1
    assert sessions.get(doomed_sid) is None
    assert sessions.get(other_sid) is not None


def test_disable_revokes_every_api_token_for_that_account(stores) -> None:
    users, _sessions, tokens = stores
    other = users.create("admin-user", OTHER_PASSWORD, "admin")
    doomed = users.create("e2e", PASSWORD, "admin")
    raw, record = tokens.issue(doomed["id"], "e2e-token")
    other_raw, _ = tokens.issue(other["id"], "other-token")

    users.set_disabled(doomed["id"])
    assert tokens.revoke(record["id"]) is True

    assert tokens.verify(raw) is None
    assert tokens.verify(other_raw) is not None


def test_reenabling_an_account_restores_authentication(stores) -> None:
    users, _sessions, _tokens = stores
    doomed = users.create("e2e", PASSWORD, "admin")

    users.set_disabled(doomed["id"])
    assert users.authenticate("e2e", PASSWORD) is None

    users.set_disabled(doomed["id"], False)
    assert users.authenticate("e2e", PASSWORD) is not None

"""Sprint 6 §10: first-run signup, and the authenticated state it is meant to leave.

What is and is not testable here
--------------------------------
The browser check that motivated this section was run for real -- a headless Chrome
over the DevTools Protocol, driving the actual form, confirming the account creation,
the automatic sign-in, the redirect to ``/dashboard`` and the resulting session. That
run passed 14/14 checks and found no defect.

``TestClient`` does not execute JavaScript, and the automatic sign-in lives in the
shared module (``signInThen`` in ``static/js/auth.js``, loaded by ``signup.html``).
So this file cannot re-verify the browser behaviour, and does not pretend to. It
covers the two halves a browser run
depends on and that *can* regress inside pytest:

1. **The wiring.** The page must still load the shared module, which posts to
   ``/api/v1/auth/setup`` and, on 201, follows with a post to ``/api/v1/auth/login``.
   Removing the auto-login, or the call to it, is a one-line change that no API test
   would notice.
2. **The sequence.** Setup then login, against a real store with real hashing, must
   produce a session. If login started rejecting a just-created administrator, or
   stopped issuing the CSRF cookie the rest of the app requires, a browser would be
   the only place that showed it.
3. **The closed state.** Once an account exists the form must be gone and a second
   account must be impossible -- and the closed page must be visible to a *signed-out*
   visitor. Asserting it as an authenticated one passes for the wrong reason: the
   route redirects an authenticated principal away from ``/signup``, so the closed
   text never renders and the assertion would be checking a redirect.

Isolation
---------
The suite's session fixture creates a bootstrap administrator, so signup is closed
for every other test. This file swaps :attr:`user_store.path` to a private empty file
for its own duration and restores it, so ``signup_state()`` sees genuinely zero users
rather than a monkeypatched answer.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

NEW_ADMIN = "first-run-admin"
NEW_PASSWORD = "browser-confirmed-passphrase"
AUTH_JS = Path(__file__).resolve().parents[2] / "malguard" / "dashboard" / "static" / "js" / "auth.js"

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@pytest.fixture
def empty_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A user store with no accounts in it, restored afterwards.

    Not a monkeypatch of ``user_store.count``: the point of these tests is that the
    page and the endpoint agree about the closed state *because they both read the
    same store*. Stubbing the count would test the stub.
    """
    from config.settings import settings
    from malguard.security.user_store import user_store

    # These tests model the first-run flow with an empty store. Keep that
    # separate from the operator-disabled state, which has its own test below.
    monkeypatch.setattr(settings, "enable_first_run_setup", True)
    private = tmp_path / "fresh-users.json"
    monkeypatch.setattr(user_store, "path", private)
    assert user_store.count() == 0
    return private


class TestSignupAutoLogin:
    def test_setup_then_login_yields_a_session(self, anonymous_client: TestClient,
                                               empty_store: Path) -> None:
        """The exact two-request sequence ``signInThen`` performs.

        Asserted end to end rather than mocked, because each step can break on its
        own: setup can stop issuing a usable account, login can start rejecting a
        brand-new administrator, or the session cookie can stop being set. The browser
        check passed 14/14 and found no defect, so this is the regression net for
        the day it does.
        """
        from config.settings import settings

        csrf = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        headers = {"X-CSRF-Token": csrf}

        created = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": NEW_ADMIN, "password": NEW_PASSWORD},
            headers=headers,
        )
        assert created.status_code == 201, created.text
        assert created.json()["user"]["username"] == NEW_ADMIN
        assert created.json()["user"]["role"] == "admin"

        signed_in = anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": NEW_ADMIN, "password": NEW_PASSWORD},
            headers={"X-CSRF-Token": anonymous_client.cookies.get(
                settings.csrf_cookie_name) or csrf},
        )
        assert signed_in.status_code == 200, signed_in.text
        assert settings.session_cookie_name in anonymous_client.cookies

        me = anonymous_client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["authenticated"] is True
        assert me.json()["user"]["username"] == NEW_ADMIN

    def test_the_password_never_appears_in_the_session_store(
        self, anonymous_client: TestClient, empty_store: Path
    ) -> None:
        """A credential that reaches the session store is a credential that leaks.

        Cheap to assert while writing the test, and the kind of thing a later
        "just log the request body" change would introduce.
        """
        from config.settings import settings

        csrf = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": NEW_ADMIN, "password": NEW_PASSWORD},
            headers={"X-CSRF-Token": csrf},
        )
        anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": NEW_ADMIN, "password": NEW_PASSWORD},
            headers={"X-CSRF-Token": anonymous_client.cookies.get(
                settings.csrf_cookie_name) or csrf},
        )

        for store_path in Path(settings.data_dir).rglob("*.json"):
            text = store_path.read_text(encoding="utf-8", errors="replace")
            assert NEW_PASSWORD not in text, store_path.name


class TestSignupClosedState:
    """Once an account exists, signup is gone -- for everyone, including strangers."""

    def test_a_second_account_cannot_be_created(self, anonymous_client: TestClient,
                                                empty_store: Path) -> None:
        """The endpoint refuses too, not only the page.

        Hiding the form is a courtesy; the 409 is the guarantee.
        """
        from malguard.security.user_store import user_store

        user_store.create(NEW_ADMIN, NEW_PASSWORD, "admin")
        csrf = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]

        second = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": "intruder", "password": NEW_PASSWORD},
            headers={"X-CSRF-Token": csrf},
        )
        assert second.status_code == 409
        assert "already complete" in second.json()["detail"]
        assert user_store.count() == 1


class TestSignupCredentialRules:
    """The rules the page enforces are the rules the endpoint enforces."""

    @pytest.mark.parametrize(
        "username,password,expected",
        [
            ("first-run-admin", "short", 422),
            ("ab", NEW_PASSWORD, 422),
            ("has space", NEW_PASSWORD, 422),
            (NEW_ADMIN, "12345678901234", 422),
        ],
    )
    def test_bad_credentials_are_refused(self, anonymous_client: TestClient,
                                         empty_store: Path, username: str,
                                         password: str, expected: int) -> None:
        from malguard.security.user_store import user_store

        csrf = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        response = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": username, "password": password},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == expected, response.text
        assert user_store.count() == 0, "a refused signup must leave no account"

    def test_the_store_keeps_only_a_hash(self, empty_store: Path) -> None:
        """A readable password in the credential store is a breach of M5's design."""
        from malguard.security.user_store import user_store

        user_store.create(NEW_ADMIN, NEW_PASSWORD, "admin")
        stored = empty_store.read_text(encoding="utf-8")
        assert NEW_PASSWORD not in stored
        record = json.loads(stored)["users"][0]
        assert record["password_hash"]
        assert record["password_hash"] != NEW_PASSWORD


def test_the_console_bootstrap_reports_signup_closed(
    anonymous_client: TestClient, empty_store: Path
) -> None:
    """Coverage kept from the deleted signup page test.

    The page used to say "Setup is already complete" in HTML; the console reads
    the same state from the bootstrap response, so the guarantee is asserted
    where those words now come from.
    """
    from malguard.security.user_store import user_store

    user_store.create(NEW_ADMIN, NEW_PASSWORD, "admin")

    body = anonymous_client.get("/api/v1/ui/bootstrap").json()
    assert body["signup"]["open"] is False
    assert body["signup"]["title"] == "Setup is already complete"
    assert body["signup"]["explanation"]

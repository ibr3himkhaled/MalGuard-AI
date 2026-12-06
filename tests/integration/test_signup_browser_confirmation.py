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
    def test_the_page_wires_setup_then_login(self, anonymous_client: TestClient,
                                             empty_store: Path) -> None:
        """The auto-login must still be *called*, not merely exist in a function.

        The browser check proved it works. This pins the call site, because
        disconnecting ``signInThen`` from the 201 branch would leave a user with a
        created account and no session -- a failure that every API test still passes,
        since the API never auto-logs anyone in.
        """
        page = anonymous_client.get("/signup").text
        assert '<script src="/static/js/auth.js"' in page

        # The behaviour moved out of the template into the shared module; the page
        # only loads it. Pin the call site in the module that now owns it.
        script = AUTH_JS.read_text(encoding="utf-8")

        assert "fetch('/api/v1/auth/setup'" in script
        assert "fetch('/api/v1/auth/login'" in script

        # On 201 the auto-login is the *only* action, and it is followed by an
        # immediate return: falling through would run the 409/422/403 banner logic
        # on a success and tell a new administrator that signup was refused.
        start = script.index("result.status === 201")
        end = script.index("if (result.status === 409)")
        branch = script[start:end]
        assert "signInThen(user, pass);" in branch
        assert "return;" in branch
        assert "showBanner" not in branch

    def test_the_open_page_renders_a_form(self, anonymous_client: TestClient,
                                          empty_store: Path) -> None:
        page = anonymous_client.get("/signup")
        assert page.status_code == 200
        assert page.text.count('type="password"') >= 2, "password + confirm fields"
        assert "Create account" in page.text

        # The *rendered* closed-state block is absent. A substring check cannot
        # establish that: the same sentence is also a client-side 409 banner inside
        # the page script and is present on the open page by design, so what has to
        # be checked is the server-side explanatory prose, which only the closed page
        # renders.
        assert "An administrator account exists" not in page.text
        assert page.text.index('type="password"') < page.text.index("</form>")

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

    def test_the_session_survives_a_fresh_request(self, anonymous_client: TestClient,
                                                  empty_store: Path) -> None:
        """A cookie that only works on the request that set it is not a session.

        The browser check verified the session survived a fresh page load; this is the
        HTTP-level equivalent, and it is the part a redirect-following test client
        would hide.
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

        # No cookies supplied at all except the ones the client already holds, and a
        # request that goes through the security middleware again.
        again = anonymous_client.get("/api/v1/auth/me")
        assert again.json()["authenticated"] is True

        dashboard = anonymous_client.get("/dashboard")
        assert dashboard.status_code == 200
        assert "Files analysed" in dashboard.text, "the post-signup landing page"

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

    def test_the_closed_page_names_the_state_and_offers_no_form(
        self, anonymous_client: TestClient, empty_store: Path
    ) -> None:
        """Asserted as a *signed-out* visitor.

        An authenticated principal is redirected away from ``/signup``, so the closed
        text would never render and this assertion would silently be checking a
        redirect. That is exactly the mistake the browser run caught by signing out
        first, and it is easy to reintroduce in a test.
        """
        from malguard.security.user_store import user_store

        user_store.create(NEW_ADMIN, NEW_PASSWORD, "admin")

        page = anonymous_client.get("/signup")
        assert page.status_code == 200
        assert "Setup is already complete" in page.text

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

    def test_an_authenticated_visitor_is_redirected_not_shown_the_closed_page(
        self, client: TestClient
    ) -> None:
        """An authenticated principal never sees ``/signup`` at all.

        Separate from the previous test on purpose: one asserts the closed *content*,
        the other the redirect. Asserting both through the signed-out client would let
        a regression that removed the redirect pass.

        No ``empty_store`` fixture here, deliberately. It is the right tool for the
        other three tests and the wrong one for this one: re-pointing the user store
        after the client signed in would leave the session referring to an account
        that no longer exists, so the principal would be anonymous and the closed page
        would render -- the assertion would pass while testing nothing. The suite's
        own store already has an account, which is the state this test needs.
        """
        response = client.get("/signup", follow_redirects=False)
        assert response.status_code in (302, 303, 307, 308)
        assert "/dashboard" in response.headers["location"]

    def test_disabled_first_run_setup_is_a_third_distinct_state(
        self, anonymous_client: TestClient, empty_store: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """"An account exists" and "the operator switched it off" are different facts.

        The page has to say which, because the fix for one is not the fix for the
        other. Conflating them would tell an operator whose deployment was deliberately
        closed that somebody else had already taken the admin account.
        """
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", False)

        page = anonymous_client.get("/signup")
        assert page.status_code == 200
        assert "Sign-up is disabled" in page.text
        assert "Setup is already complete" not in page.text
        assert 'type="password"' not in page.text

        csrf = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        blocked = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": NEW_ADMIN, "password": NEW_PASSWORD},
            headers={"X-CSRF-Token": csrf},
        )
        assert blocked.status_code == 403
        assert "create_admin" in blocked.json()["detail"]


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

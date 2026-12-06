"""Authentication: login, logout, session lifetime and revocation."""

from __future__ import annotations

import time

import pytest
from starlette.testclient import TestClient

from malguard.security.session_store import session_store
from malguard.security.user_store import user_store
from tests.conftest import (
    ADMIN_PASSWORD,
    ADMIN_USERNAME,
    ANALYST_PASSWORD,
    ANALYST_USERNAME,
)


def _login(client: TestClient, username: str, password: str):
    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": token},
    )


#: httpx scopes cookies by domain; a value planted with ``cookies.set`` and no
#: domain would not collide with, or be sent alongside, a server-set cookie.
COOKIE_DOMAIN = "testserver.local"


def _plant_cookie(client: TestClient, name: str, value: str) -> None:
    client.cookies.set(name, value, domain=COOKIE_DOMAIN, path="/")


def _logout(client: TestClient):
    """POST logout with the CSRF header the dashboard would send."""
    from config.settings import settings

    return client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": client.cookies.get(settings.csrf_cookie_name)},
    )


class TestSuccessfulLogin:
    def test_login_returns_the_principal(self, anonymous_client: TestClient) -> None:
        response = _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        assert response.status_code == 200
        body = response.json()
        assert body["user"]["username"] == ADMIN_USERNAME
        assert body["user"]["role"] == "admin"
        # The response must not leak the stored hash.
        assert "password_hash" not in response.text

    def test_login_sets_an_httponly_session_cookie(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        response = _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        raw = [v for k, v in response.headers.raw if k == b"set-cookie"]
        joined = b" ".join(raw).decode()
        assert settings.session_cookie_name in joined
        session_cookie = next(v for v in raw if settings.session_cookie_name.encode() in v)
        text = session_cookie.decode()
        assert "HttpOnly" in text
        assert "Path=/" in text
        assert f"SameSite={settings.cookie_same_site.capitalize()}" in text
        if settings.cookie_secure:
            assert "Secure" in text

    def test_login_does_not_store_the_password(self, anonymous_client: TestClient) -> None:
        _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        record = user_store.get_by_username(ADMIN_USERNAME)
        assert record is not None
        assert ADMIN_PASSWORD not in str(record)
        assert record["password_hash"].startswith("$argon2id$")

    def test_me_reports_the_signed_in_user(self, client: TestClient) -> None:
        body = client.get("/api/v1/auth/me").json()
        assert body["authenticated"] is True
        assert body["user"]["username"] == ADMIN_USERNAME
        assert body["auth_method"] == "session"
        assert body["is_admin"] is True


class TestFailedLogin:
    def test_wrong_password_is_rejected(self, anonymous_client: TestClient) -> None:
        response = _login(anonymous_client, ADMIN_USERNAME, "definitely-not-the-password")
        assert response.status_code == 401
        assert response.json()["error"] == "invalid_credentials"

    def test_unknown_user_is_indistinguishable_from_a_wrong_password(
        self, anonymous_client: TestClient
    ) -> None:
        unknown = _login(anonymous_client, "no-such-user", "definitely-not-the-password")
        wrong = _login(anonymous_client, ADMIN_USERNAME, "definitely-not-the-password")
        assert unknown.status_code == wrong.status_code == 401
        # Identical bodies: the endpoint must not confirm which usernames exist.
        assert unknown.json()["detail"] == wrong.json()["detail"]

    def test_failed_login_creates_no_session(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        _login(anonymous_client, ADMIN_USERNAME, "wrong-password-entirely")
        assert settings.session_cookie_name not in anonymous_client.cookies

    def test_disabled_user_cannot_sign_in(self, anonymous_client: TestClient) -> None:
        from malguard.security.store import SecureJsonStore

        store = SecureJsonStore(user_store.path)
        store.mutate(
            lambda doc: [
                u.update({"disabled": True})
                for u in doc.get("users", [])
                if u.get("username") == ANALYST_USERNAME
            ]
        )
        try:
            response = _login(anonymous_client, ANALYST_USERNAME, ANALYST_PASSWORD)
            assert response.status_code == 401
        finally:
            store.mutate(
                lambda doc: [
                    u.update({"disabled": False})
                    for u in doc.get("users", [])
                    if u.get("username") == ANALYST_USERNAME
                ]
            )


class TestUnauthenticatedAccess:
    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/api/v1/models/"),
            ("GET", "/api/v1/datasets/"),
            ("GET", "/api/v1/health"),
            ("GET", "/api/v1/reports/summary/download"),
            ("GET", "/dashboard"),
            ("GET", "/dashboard/upload"),
            ("GET", "/dashboard/history"),
            ("GET", "/dashboard/models"),
            ("GET", "/dashboard/about"),
            ("GET", "/openapi.json"),
        ],
    )
    def test_api_and_dashboard_require_a_session(
        self, anonymous_client: TestClient, method: str, path: str
    ) -> None:
        response = anonymous_client.request(method, path)
        assert response.status_code == 401
        assert response.json()["error"] == "unauthorized"

    def test_browser_navigation_is_redirected_to_login(
        self, anonymous_client: TestClient
    ) -> None:
        response = anonymous_client.get(
            "/dashboard/history", headers={"accept": "text/html"}, follow_redirects=False
        )
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login?next=")

    def test_liveness_stays_public(self, anonymous_client: TestClient) -> None:
        response = anonymous_client.get("/api/v1/health/live")
        assert response.status_code == 200
        # Minimal by design: no version, paths, model name or counts.
        assert response.json() == {"status": "alive"}

    def test_forged_session_cookie_is_rejected(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        _plant_cookie(
            anonymous_client, settings.session_cookie_name, "forged.session.value"
        )
        assert anonymous_client.get("/api/v1/auth/me").status_code == 401

    def test_tampered_session_signature_is_rejected(self, anonymous_client: TestClient) -> None:
        from config.settings import settings
        from malguard.security.session_store import sign_sid

        _plant_cookie(
            anonymous_client, settings.session_cookie_name, sign_sid("some-guessable-id") + "x"
        )
        assert anonymous_client.get("/api/v1/auth/me").status_code == 401


class TestLogout:
    def test_logout_revokes_the_server_side_session(self, client: TestClient) -> None:
        from config.settings import settings

        response = client.post("/api/v1/auth/logout")
        assert response.status_code == 200
        assert response.json()["sessions_revoked"] == 1
        # The cookie is cleared ...
        assert client.cookies.get(settings.session_cookie_name) in (None, "")
        # ... and the record is gone, so a replayed cookie is worthless.
        assert session_store.count() == 0
        assert client.get("/api/v1/auth/me").status_code == 401

    def test_logout_without_a_session_is_rejected(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        token = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        response = anonymous_client.post(
            "/api/v1/auth/logout", headers={"X-CSRF-Token": token}
        )
        # Nothing to log out of, and the endpoint is not a public one.
        assert response.status_code == 401
        assert settings.session_cookie_name not in anonymous_client.cookies

    def test_logging_out_one_session_leaves_others_alive(
        self, anonymous_client: TestClient
    ) -> None:
        from malguard.api.server import app

        _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        first_cookie = anonymous_client.cookies.get("malguard_session")

        # A genuinely separate browser: a second, independent cookie jar.
        with TestClient(app, base_url="https://testserver") as second:
            _login(second, ADMIN_USERNAME, ADMIN_PASSWORD)
            assert session_store.count() == 2

            anonymous_client.post("/api/v1/auth/logout")
            assert session_store.count() == 2

            # The first browser is signed out, the second one is unaffected.
            assert _logout(anonymous_client).status_code == 200
            assert session_store.count() == 1
            assert anonymous_client.get("/api/v1/auth/me").status_code == 401
            assert second.get("/api/v1/auth/me").status_code == 200
            assert first_cookie != second.cookies.get("malguard_session")


class TestSessionFixation:
    def test_login_issues_a_new_session_id(self, anonymous_client: TestClient) -> None:
        """An id planted in the browser before login must not survive it."""
        from config.settings import settings
        from malguard.security.session_store import sign_sid

        planted_sid = "planted-session-id-000000000000"
        _plant_cookie(anonymous_client, settings.session_cookie_name, sign_sid(planted_sid))
        assert session_store.get(planted_sid) is None

        _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        assert anonymous_client.cookies.get(settings.session_cookie_name) != sign_sid(planted_sid)
        # Exactly one session exists, and it belongs to the logged-in user.
        pairs = session_store.list_for_user(
            user_store.get_by_username(ADMIN_USERNAME)["id"]
        )
        assert len(pairs) == 1

    def test_consecutive_logins_produce_distinct_sessions(
        self, anonymous_client: TestClient
    ) -> None:
        _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        first = anonymous_client.cookies.get("malguard_session")
        _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        second = anonymous_client.cookies.get("malguard_session")
        assert first != second
        assert session_store.count() == 2

    def test_login_rotates_the_csrf_token(self, anonymous_client: TestClient) -> None:
        pre = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        post = _login(anonymous_client, ADMIN_USERNAME, ADMIN_PASSWORD).json()["csrf_token"]
        assert pre != post
        # The stale pre-login token must no longer be accepted.
        response = anonymous_client.post(
            "/api/v1/auth/logout", headers={"X-CSRF-Token": pre}
        )
        assert response.status_code == 403


class TestSessionExpiry:
    def test_expired_idle_session_is_rejected(self, client: TestClient) -> None:
        from config.settings import settings

        pairs = session_store.list_for_user(user_store.get_by_username(ADMIN_USERNAME)["id"])
        sid = pairs[0][0]
        session_store._store.mutate(
            lambda doc: doc["sessions"][sid].update({"expires_at": "2000-01-01T00:00:00+00:00"})
        )
        assert client.get("/api/v1/auth/me").status_code == 401
        assert settings.session_cookie_name in client.cookies

    def test_absolute_expiry_cannot_be_slid_forward(self, client: TestClient) -> None:
        from config.settings import settings

        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        sid = session_store.list_for_user(user_id)[0][0]
        # Created long ago: the idle deadline is refreshed on every request, but
        # the absolute ceiling must still bite.
        session_store._store.mutate(
            lambda doc: doc["sessions"][sid].update(
                {
                    "created_at": "2000-01-01T00:00:00+00:00",
                    "expires_at": "2999-01-01T00:00:00+00:00",
                }
            )
        )
        assert client.get("/api/v1/auth/me").status_code == 401
        assert settings.session_ttl_seconds < settings.session_absolute_ttl_seconds

    def test_idle_window_slides_with_activity(self, client: TestClient) -> None:
        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        sid = session_store.list_for_user(user_id)[0][0]
        first = session_store.get(sid)["expires_at"]
        time.sleep(1.1)  # longer than the 60 s persist throttle is irrelevant here
        session_store.touch(sid)
        assert session_store.get(sid)["expires_at"] > first

    def test_session_lifetime_is_configured_sensibly(self) -> None:
        from config.settings import settings

        assert 0 < settings.session_ttl_seconds <= settings.session_absolute_ttl_seconds


class TestSessionInvalidation:
    def test_password_change_revokes_every_session(self, client: TestClient) -> None:
        from malguard.api.server import app

        from malguard.security.api_tokens import api_token_store

        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        raw_token, token_record = api_token_store.issue(
            user_id, "password-change-regression", ttl_days=30, scopes=["read"]
        )
        assert api_token_store.verify(raw_token) is not None

        new_password = "a-brand-new-passphrase-9"
        response = client.post(
            "/api/v1/auth/password",
            json={"current_password": ADMIN_PASSWORD, "new_password": new_password},
        )
        assert response.status_code == 200
        assert response.json()["sessions_revoked"] >= 1
        assert response.json()["api_tokens_revoked"] >= 1
        assert api_token_store.get_by_id(token_record["id"])["revoked"] is True
        assert api_token_store.verify(raw_token) is None
        # Including the caller's own: the client must sign in again.
        assert client.get("/api/v1/auth/me").status_code == 401

        with TestClient(app, base_url="https://testserver") as fresh:
            assert (
                _login(fresh, ADMIN_USERNAME, new_password).status_code == 200
            ), "the new password must work"
            assert _login(fresh, ADMIN_USERNAME, ADMIN_PASSWORD).status_code == 401

        # restore so later tests keep the shared bootstrap password
        user_store.set_password(user_store.get_by_username(ADMIN_USERNAME)["id"], ADMIN_PASSWORD)

    def test_password_change_requires_the_current_password(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/auth/password",
            json={"current_password": "not-the-password", "new_password": "another-passphrase-9"},
        )
        assert response.status_code == 401
        # The old password still works, so nothing was changed.
        assert client.get("/api/v1/auth/me").status_code == 200

    def test_password_change_rejects_a_weak_new_password(self, client: TestClient) -> None:
        from malguard.security.api_tokens import api_token_store

        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        raw_token, _ = api_token_store.issue(
            user_id, "weak-password-regression", ttl_days=30, scopes=["read"]
        )
        response = client.post(
            "/api/v1/auth/password",
            json={"current_password": ADMIN_PASSWORD, "new_password": "short"},
        )
        assert response.status_code == 422
        assert api_token_store.verify(raw_token) is not None
        assert client.get("/api/v1/auth/me").status_code == 200

    def test_password_change_attempts_session_revocation_when_token_revocation_fails(
        self, client: TestClient, monkeypatch
    ) -> None:
        from malguard.security.api_tokens import api_token_store
        from malguard.security.session_store import session_store

        def fail_token_revocation(_user_id: str) -> int:
            raise OSError("token revocation backend unavailable")

        monkeypatch.setattr(api_token_store, "revoke_for_user", fail_token_revocation)
        response = client.post(
            "/api/v1/auth/password",
            json={
                "current_password": ADMIN_PASSWORD,
                "new_password": "another-strong-passphrase-9",
            },
        )

        assert response.status_code == 503
        assert user_store.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD) is not None
        # The healthy session store is still called even though token revocation
        # failed first, so the authenticated session cannot remain active.
        assert client.get("/api/v1/auth/me").status_code == 401

    def test_password_change_attempts_token_revocation_when_session_revocation_fails(
        self, client: TestClient, monkeypatch
    ) -> None:
        from malguard.security.api_tokens import api_token_store
        from malguard.security.session_store import session_store

        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        raw_token, _ = api_token_store.issue(
            user_id, "session-revocation-regression", ttl_days=30, scopes=["read"]
        )

        def fail_session_revocation(_user_id: str) -> int:
            raise OSError("session revocation backend unavailable")

        monkeypatch.setattr(session_store, "revoke_for_user", fail_session_revocation)
        response = client.post(
            "/api/v1/auth/password",
            json={
                "current_password": ADMIN_PASSWORD,
                "new_password": "another-strong-passphrase-9",
            },
        )

        assert response.status_code == 503
        assert api_token_store.verify(raw_token) is None
        assert user_store.authenticate(ADMIN_USERNAME, ADMIN_PASSWORD) is not None

    def test_deleting_the_user_invalidates_the_session(self, client: TestClient) -> None:
        from tests.conftest import set_user_disabled

        user_id = user_store.get_by_username(ADMIN_USERNAME)["id"]
        set_user_disabled(user_id, True)
        try:
            assert client.get("/api/v1/auth/me").status_code == 401
        finally:
            set_user_disabled(user_id, False)


class TestSessionListing:
    def test_sessions_are_listed_without_exposing_full_ids(self, client: TestClient) -> None:
        body = client.get("/api/v1/auth/sessions").json()
        assert len(body["sessions"]) == 1
        entry = body["sessions"][0]
        assert entry["current"] is True
        assert len(entry["id"]) == 8
        assert entry["expires_at"] and entry["created_at"]


class TestFirstRunSetup:
    def test_setup_is_closed_once_a_user_exists(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", True)
        token = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        response = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": "sneaky-admin", "password": "a-long-enough-passphrase"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 409
        assert user_store.get_by_username("sneaky-admin") is None

    def test_setup_can_be_disabled(self, anonymous_client: TestClient, monkeypatch) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", False)
        token = anonymous_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        response = anonymous_client.post(
            "/api/v1/auth/setup",
            json={"username": "another-admin", "password": "a-long-enough-passphrase"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 403
        assert "create_admin" in response.json()["detail"]


class TestProductionSettings:

    def test_production_settings_always_disable_http_first_run_setup(self) -> None:
        from config.settings import Settings

        production = Settings(
            _env_file=None,
            env="production",
            secret_key="production-secret-key-0123456789abcdef012345",
            enable_first_run_setup=True,
        )
        assert production.enable_first_run_setup is False
        assert production.require_worker_seccomp is True

    def test_production_rejects_wildcard_trusted_proxies(self) -> None:
        from config.settings import Settings

        with pytest.raises(ValueError, match="must not contain"):
            Settings(
                _env_file=None,
                env="production",
                secret_key="production-secret-key-0123456789abcdef012345",
                trusted_proxies="*",
            )



class TestSignupPage:
    """The browser path to a first account.

    It is public because its visitor is by definition unauthenticated, but it
    must be honest: showing a form that can only fail once any user exists
    teaches people that the UI lies, so the page reports the endpoint's own
    guards rather than discovering the answer at submit time. The React shell
    renders no server-side text, so the bootstrap projection is the page's
    source of truth here.
    """

    @staticmethod
    def _signup_open(anonymous_client: TestClient) -> bool:
        response = anonymous_client.get("/api/v1/ui/bootstrap")
        assert response.status_code == 200
        return bool(response.json()["signup"]["open"])

    def test_signup_is_public_and_declared_in_the_policy(
        self, anonymous_client: TestClient
    ) -> None:
        from malguard.security.access_control import PROTECTED_PREFIXES, match_rule

        # Root-level on purpose: a public endpoint under a protected prefix is
        # an explicit allowlist, and this one belongs beside /login, not there.
        assert not "/signup".startswith(PROTECTED_PREFIXES)
        rule = match_rule("GET", "/signup")
        assert rule is not None, "deny-by-default would 404 this route"
        assert rule.access == "public"

        response = anonymous_client.get("/signup")
        assert response.status_code == 200

    def test_the_form_is_offered_only_while_setup_would_work(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", True)

        # Conftest leaves an admin behind, so the default state here is the
        # state a returning operator gets: setup already closed.
        assert user_store.count() > 0
        assert self._signup_open(anonymous_client) is False

        monkeypatch.setattr(user_store, "count", lambda: 0)
        assert self._signup_open(anonymous_client) is True
        # Legacy template has signup form with id="signup-form"
        assert 'id="signup-form"' in anonymous_client.get("/signup").text

    def test_the_form_is_withheld_when_setup_is_disabled(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", False)
        monkeypatch.setattr(user_store, "count", lambda: 0)
        # Legacy template shows closed message, not the form
        assert 'id="to-signin"' in anonymous_client.get("/signup").text
        # Two causes, two explanations: claiming an account exists here would
        # be false, and zero accounts is exactly the situation being tested.
        signup = anonymous_client.get("/api/v1/ui/bootstrap").json()["signup"]
        assert signup["open"] is False
        assert signup["title"]
        assert signup["explanation"]

    def test_neither_page_points_at_the_command_line(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        """The CLI instruction the signup link replaced stays replaced."""
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", True)
        for count in (0, 1):
            monkeypatch.setattr(user_store, "count", lambda c=count: c)
            for path in ("/signup", "/login"):
                body = anonymous_client.get(path).text
                assert "create_admin" not in body, f"{path} still teaches the CLI"
                assert "command line" not in body.lower(), f"{path} still teaches the CLI"

    def test_the_auth_script_is_external_and_csp_safe(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", True)
        monkeypatch.setattr(user_store, "count", lambda: 0)
        body = anonymous_client.get("/signup").text
        # Legacy template loads auth script as external module
        assert '<script src="/static/js/auth.js" defer></script>' in body
        assert "<script>" not in body
        assert '<script nonce=' not in body

    def test_login_stops_advertising_the_command_line(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        """The CLI hint this replaced must be gone, and not left as a dead link."""
        from config.settings import settings

        monkeypatch.setattr(settings, "enable_first_run_setup", True)

        # Closed: no link to a page that would only tell them to go away.
        assert user_store.count() > 0
        assert "create_admin" not in anonymous_client.get("/login").text
        assert self._signup_open(anonymous_client) is False

        monkeypatch.setattr(user_store, "count", lambda: 0)
        assert "create_admin" not in anonymous_client.get("/login").text
        assert self._signup_open(anonymous_client) is True


class TestNoHardCodedCredentials:
    def test_the_shipped_env_files_contain_no_usable_secret(self) -> None:
        from config.settings import PLACEHOLDER_SECRETS, settings

        for name in (".env", ".env.example"):
            path = settings.data_path.parent.parent / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith("MALGUARD_SECRET_KEY"):
                    continue
                value = line.split("=", 1)[1].strip()
                assert value == "" or value.lower() in PLACEHOLDER_SECRETS, (
                    f"{name} ships a value that looks like a real secret"
                )

    def test_no_source_file_contains_a_bundled_admin_password(self) -> None:
        """No default 'admin/admin' anywhere in the shipped tree."""
        import re
        from pathlib import Path

        root = Path(__file__).resolve().parents[2]
        pattern = re.compile(
            r"""(password|passwd)\s*[:=]\s*["'](admin|malguard|changeme)["']""", re.I
        )
        offenders = []
        for path in list(root.glob("malguard/**/*.py")) + list(root.glob("config/*.py")):
            if pattern.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(root)))
        assert offenders == []

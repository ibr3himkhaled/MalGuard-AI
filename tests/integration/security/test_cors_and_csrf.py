"""M5 CORS and CSRF regression tests.

These two are deliberately tested together: they are frequently confused, and
the whole point of the milestone is that CORS is *not* treated as CSRF
protection.
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from tests.conftest import ADMIN_PASSWORD, ADMIN_USERNAME


def _login(client: TestClient, username: str = ADMIN_USERNAME, password: str = ADMIN_PASSWORD):
    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": token},
    )


class TestCorsConfiguration:
    def test_no_wildcard_origin_is_configured(self) -> None:
        from config.settings import settings

        assert "*" not in settings.cors_origins
        assert settings.cors_origins, "an explicit allow-list must be configured"

    def test_configured_origin_is_allowed(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        origin = settings.cors_origins[0]
        response = anonymous_client.get("/api/v1/health/live", headers={"origin": origin})
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == origin

    def test_unlisted_origin_gets_no_cors_grant(self, anonymous_client: TestClient) -> None:
        response = anonymous_client.get(
            "/api/v1/health/live", headers={"origin": "https://evil.example"}
        )
        # The request still executes (CORS is a browser policy, not an ACL)...
        assert response.status_code == 200
        # ... but the browser is given no permission to read the response.
        assert "access-control-allow-origin" not in response.headers

    def test_credentials_are_allowed_and_origin_is_explicit(
        self, anonymous_client: TestClient
    ) -> None:
        from config.settings import settings

        origin = settings.cors_origins[0]
        response = anonymous_client.get("/api/v1/auth/csrf", headers={"origin": origin})
        assert response.headers.get("access-control-allow-credentials") == "true"
        assert response.headers.get("access-control-allow-origin") == origin
        assert response.headers.get("vary") is not None

    def test_preflight_is_answered_only_for_listed_origins(
        self, anonymous_client: TestClient
    ) -> None:
        from config.settings import settings

        origin = settings.cors_origins[0]
        allowed = anonymous_client.options(
            "/api/v1/analyze/analyze",
            headers={
                "origin": origin,
                "access-control-request-method": "POST",
                "access-control-request-headers": "content-type,x-csrf-token",
            },
        )
        assert allowed.headers.get("access-control-allow-origin") == origin
        assert "X-CSRF-Token" in (allowed.headers.get("access-control-allow-headers") or "")

        denied = anonymous_client.options(
            "/api/v1/analyze/analyze",
            headers={
                "origin": "https://evil.example",
                "access-control-request-method": "POST",
            },
        )
        assert "access-control-allow-origin" not in denied.headers

    def test_custom_header_is_allowlisted_so_csrf_can_work_cross_origin(
        self, anonymous_client: TestClient
    ) -> None:
        from config.settings import settings

        response = anonymous_client.options(
            "/api/v1/analyze/analyze",
            headers={
                "origin": settings.cors_origins[0],
                "access-control-request-method": "POST",
                "access-control-request-headers": "x-csrf-token",
            },
        )
        # Without this the browser would strip the CSRF header and no
        # cross-origin deployment could ever authenticate.
        assert (
            "x-csrf-token" in (response.headers.get("access-control-allow-headers") or "").lower()
        )

    def test_wildcard_with_credentials_is_refused_at_configuration_time(self) -> None:
        from config.settings import Settings

        with pytest.raises(ValueError, match="MALGUARD_CORS_ALLOWED_ORIGINS"):
            Settings(
                _env_file=None,
                secret_key="k" * 48,
                cors_allowed_origins="*",
                cors_allow_credentials=True,
            )

    def test_wildcard_without_credentials_is_allowed(self) -> None:
        from config.settings import Settings

        # "*" is only dangerous in combination with credentials, so the
        # narrow refusal above must not block the legitimate public-API case.
        configured = Settings(
            _env_file=None,
            secret_key="k" * 48,
            cors_allowed_origins="*",
            cors_allow_credentials=False,
        )
        assert configured.cors_origins == ["*"]


class TestCsrfEnforcement:
    _UPLOAD = {"files": {"file": ("a.exe", b"MZ", "application/x-dosexec")}}

    @pytest.mark.parametrize(
        "method,path,kwargs",
        [
            ("POST", "/api/v1/analyze/upload", _UPLOAD),
            ("POST", "/api/v1/analyze/analyze", _UPLOAD),
            ("POST", "/api/v1/models/activate", {"json": {"name": "x", "version": "1"}}),
            ("POST", "/api/v1/auth/tokens", {"json": {"name": "x"}}),
        ],
    )
    def test_state_changing_requests_require_the_header(
        self, raw_client: TestClient, method: str, path: str, kwargs: dict
    ) -> None:
        from config.settings import settings

        # With the header echoed, the request is allowed (the exact status is
        # the route's business, we only care that CSRF is not what blocked it).
        ok = raw_client.request(
            method,
            path,
            headers={"X-CSRF-Token": raw_client.cookies.get(settings.csrf_cookie_name)},
            **kwargs,
        )
        assert ok.status_code not in (403,)
        # Now send it the way a cross-site form would: cookie yes, header no.
        assert raw_client.request(method, path, **kwargs).status_code == 403

    def test_logout_requires_csrf(self, raw_client: TestClient) -> None:
        """Covered separately: logout revokes the session, so it cannot be
        replayed twice inside the parametrised test above."""
        from config.settings import settings

        ok = raw_client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": raw_client.cookies.get(settings.csrf_cookie_name)},
        )
        assert ok.status_code == 200

    def test_logout_without_csrf_keeps_the_session_alive(self, raw_client: TestClient) -> None:
        refused = raw_client.post("/api/v1/auth/logout")
        assert refused.status_code == 403
        # The rejection must happen *before* the route runs, so the session
        # the caller still holds is still usable.
        assert raw_client.get("/api/v1/auth/me").status_code == 200

    def test_missing_token_is_reported_as_csrf_failure(self, raw_client: TestClient) -> None:
        response = raw_client.post("/api/v1/auth/logout")
        assert response.status_code == 403
        assert response.json()["error"] == "csrf_failed"

    def test_wrong_token_is_refused(self, raw_client: TestClient) -> None:
        response = raw_client.post(
            "/api/v1/auth/logout", headers={"X-CSRF-Token": "not-the-right-token"}
        )
        assert response.status_code == 403

    def test_stale_token_from_before_login_is_refused(self, raw_client: TestClient) -> None:
        # Bootstrap a pre-session token, then sign in (which rotates the token
        # to the session-bound value), then try to reuse the old one.
        anonymous = TestClient(raw_client.app, base_url="https://testserver")
        pre_login = anonymous.get("/api/v1/auth/csrf").json()["csrf_token"]
        _login(raw_client)
        response = raw_client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": pre_login})
        assert response.status_code == 403

    def test_one_users_token_does_not_work_for_another(
        self, raw_client: TestClient, analyst_client: TestClient
    ) -> None:
        """A CSRF token is bound to its session, not merely to the browser."""
        from malguard.security.session_store import session_store
        from malguard.security.user_store import user_store

        me = analyst_client.get("/api/v1/auth/me").json()["user"]
        analyst_id = user_store.get_by_username(me["username"])["id"]
        analyst_sid = session_store.list_for_user(analyst_id)[0][0]
        analyst_token = session_store.read_csrf(analyst_sid)
        assert analyst_token

        _login(raw_client, ADMIN_USERNAME, ADMIN_PASSWORD)
        response = raw_client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_token})
        assert response.status_code == 403

    def test_safe_methods_do_not_require_a_token(self, client: TestClient) -> None:
        for path in ("/api/v1/models/", "/api/v1/auth/me", "/api/v1/health/live"):
            assert client.get(path).status_code in (200, 503)

    def test_bearer_requests_are_exempt(self, client: TestClient) -> None:
        raw = client.post("/api/v1/auth/tokens", json={"name": "exempt"}).json()["token"]
        assert client.post(
            "/api/v1/analyze/upload",
            files={"file": ("a.exe", b"MZ", "application/x-dosexec")},
            headers={"Authorization": f"Bearer {raw}"},
        ).status_code in (200, 422, 429)

    def test_a_bearer_request_does_not_disturb_the_session_cookie(self, client: TestClient) -> None:
        """A token request sharing a browser's cookie jar must not rotate it.

        A bearer request has no ambient authority, so it is exempt from CSRF --
        but it used to be handed a fresh pre-session token and a ``Set-Cookie``
        anyway, because ``_resolve_csrf`` saw no session on the principal. In a
        browser that holds both a session and a token, that silently replaced
        the session's token with an anonymous one, and the next state-changing
        session request failed with "CSRF validation failed. Reload the page and
        try again." This pins both halves: the cookie is untouched, and the
        session still works afterwards.
        """
        from config.settings import settings

        raw = client.post("/api/v1/auth/tokens", json={"name": "pipeline"}).json()["token"]
        before = client.cookies.get(settings.csrf_cookie_name)
        assert before

        assert (
            client.get("/api/v1/models/", headers={"Authorization": f"Bearer {raw}"}).status_code
            == 200
        )
        assert client.cookies.get(settings.csrf_cookie_name) == before

        minted = client.post("/api/v1/auth/tokens", json={"name": "after-bearer"})
        assert minted.status_code == 201, minted.text


class TestPreSessionCsrf:
    def test_csrf_endpoint_issues_a_signed_token(self, anonymous_client: TestClient) -> None:
        from malguard.security.csrf import verify_signed_token

        response = anonymous_client.get("/api/v1/auth/csrf")
        token = response.json()["csrf_token"]
        assert verify_signed_token(token)
        # Also readable by the browser's JavaScript.
        assert anonymous_client.cookies.get("malguard_csrf") == token

    def test_csrf_cookie_is_not_httponly(self, anonymous_client: TestClient) -> None:
        from config.settings import settings

        response = anonymous_client.get("/api/v1/auth/csrf")
        raw = [v for k, v in response.headers.raw if k == b"set-cookie"]
        csrf_cookie = next(
            v.decode() for v in raw if v.decode().startswith(settings.csrf_cookie_name)
        )
        # The dashboard has to read this one to echo it in the header.
        assert "HttpOnly" not in csrf_cookie
        assert "Path=/" in csrf_cookie
        assert "SameSite=" in csrf_cookie

    def test_forged_pre_session_token_is_refused(self, anonymous_client: TestClient) -> None:
        response = anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
            headers={"X-CSRF-Token": "forged.token"},
        )
        assert response.status_code == 403

    def test_login_without_any_token_is_refused(self, anonymous_client: TestClient) -> None:
        response = anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
        )
        assert response.status_code == 403

    def test_header_must_match_the_cookie(self, anonymous_client: TestClient) -> None:
        anonymous_client.get("/api/v1/auth/csrf")
        # A valid, correctly signed token -- but not the one in the cookie.
        from malguard.security.csrf import issue_signed_token

        response = anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
            headers={"X-CSRF-Token": issue_signed_token()},
        )
        assert response.status_code == 403


class TestCsrfUnit:
    def test_signed_tokens_round_trip(self) -> None:
        from malguard.security.csrf import issue_signed_token, verify_signed_token

        token = issue_signed_token()
        assert verify_signed_token(token)
        assert not verify_signed_token(token + "x")
        assert not verify_signed_token(token.split(".")[0])
        assert not verify_signed_token("")
        assert not verify_signed_token(None)
        assert not verify_signed_token("no-separator")

    def test_requires_csrf_only_for_unsafe_cookie_auth(self) -> None:
        from malguard.security.csrf import requires_csrf

        assert requires_csrf("POST", ambient_credentials=True)
        assert not requires_csrf("GET", ambient_credentials=True)
        assert not requires_csrf("POST", ambient_credentials=False)
        assert not requires_csrf("HEAD", ambient_credentials=True)

    def test_tokens_match_is_fail_closed(self) -> None:
        from malguard.security.csrf import tokens_match

        assert tokens_match("abc", "abc")
        assert not tokens_match("abc", "abd")
        assert not tokens_match(None, "abc")
        assert not tokens_match("abc", None)
        assert not tokens_match("", "")


class TestCsrfSurvivesSessionExpiry:
    """A stale CSRF cookie must not make signing in again impossible.

    Found by driving the real browser in ``scripts/verify_browser_workflows.py``:
    sign in, lose the session, come back to ``/login``, and every attempt failed
    with "CSRF validation failed. Reload the page and try again." -- advice that
    cannot help, because the reload hits the same code path.

    The cause is the cookie-reuse rule in ``SecurityMiddleware._resolve_csrf``. It
    handed back any cookie already present, and after a sign-in that cookie holds
    a *session-bound* token. A later pre-session request (the login POST) is
    validated against a *server-signed* token, so the leftover one never matches
    and the user is locked out of this browser until they clear cookies by hand.
    """

    def test_relogin_after_session_loss_succeeds(self, raw_client: TestClient) -> None:
        from config.settings import settings

        assert _login(raw_client, ADMIN_USERNAME, ADMIN_PASSWORD).status_code == 200

        # Losing the session the way an expiry does: the session cookie goes,
        # the CSRF cookie is left behind, which is the whole point.
        raw_client.cookies.delete(settings.session_cookie_name)
        assert raw_client.get("/api/v1/auth/me").status_code == 401
        assert raw_client.cookies.get(settings.csrf_cookie_name), (
            "the stale CSRF cookie is what makes this a realistic test"
        )

        page = raw_client.get("/login")
        assert page.status_code == 200
        token = raw_client.cookies.get(settings.csrf_cookie_name)
        assert token, "the login page must hand the browser a usable CSRF token"

        again = raw_client.post(
            "/api/v1/auth/login",
            json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
            headers={"X-CSRF-Token": token},
        )
        assert again.status_code == 200, again.text
        assert raw_client.get("/api/v1/auth/me").status_code == 200

    def test_stale_session_token_is_replaced_not_echoed(self) -> None:
        """The middleware must not return a leftover cookie it cannot validate."""
        from config.settings import settings
        from malguard.security import csrf as csrf_module
        from malguard.security.middleware import SecurityMiddleware

        middleware = SecurityMiddleware(app=None)
        session_token = csrf_module.new_token()  # a session-bound token: unsigned

        header, token = middleware._resolve_csrf({settings.csrf_cookie_name: session_token}, None)
        assert header is not None, "a stale cookie must be replaced, not reused"
        assert token != session_token
        assert csrf_module.verify_signed_token(token), (
            "a pre-session request needs a server-signed token, so the login POST can be validated"
        )

    def test_a_valid_signed_cookie_is_still_reused(self) -> None:
        """The fix must not mint a new token on every anonymous request."""
        from config.settings import settings
        from malguard.security import csrf as csrf_module
        from malguard.security.middleware import SecurityMiddleware

        middleware = SecurityMiddleware(app=None)
        existing = csrf_module.issue_signed_token()
        header, token = middleware._resolve_csrf({settings.csrf_cookie_name: existing}, None)
        assert header is None
        assert token == existing

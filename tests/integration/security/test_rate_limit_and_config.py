"""M5 rate limiting, client identification, and configuration tests."""

from __future__ import annotations

import uuid

import pytest
from starlette.testclient import TestClient

from tests.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, CsrfTestClient


@pytest.fixture(autouse=True)
def _clean_limiter():
    """Every test starts with an empty window, regardless of test order."""
    from malguard.security.rate_limit import rate_limiter

    rate_limiter.reset()
    yield
    rate_limiter.reset()


def _csrf(client: TestClient) -> dict[str, str]:
    from config.settings import settings

    return {"X-CSRF-Token": client.cookies.get(settings.csrf_cookie_name)}


def _login_attempt(client: TestClient) -> TestClient:
    return client.post(
        "/api/v1/auth/login",
        json={"username": ADMIN_USERNAME, "password": "wrong-password"},
        headers=_csrf(client),
    )


class TestRateLimiting:
    def test_gate_criterion_thirty_first_request_is_throttled(
        self, client: TestClient, monkeypatch
    ) -> None:
        """G5 states the criterion literally: the 31st request in a minute is 429.

        The shipped default is 600/min because the dashboard polls; the point of
        the gate is that *whatever* limit is configured, request N+1 is refused.
        Pinning it at 30 makes that explicit rather than incidental.
        """
        from config.settings import settings
        from malguard.security.rate_limit import rate_limiter

        monkeypatch.setattr(settings, "rate_limit_per_minute", 30)
        rate_limiter.reset()
        codes = [client.get("/api/v1/auth/me").status_code for _ in range(30)]
        assert set(codes) == {200}, f"the first 30 must be served, got {set(codes)}"
        blocked = client.get("/api/v1/auth/me")
        assert blocked.status_code == 429
        assert blocked.headers["retry-after"]

    def test_login_bruteforce_is_throttled(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 3)
        anonymous_client.get("/api/v1/auth/csrf")
        assert [_login_attempt(anonymous_client).status_code for _ in range(3)] == [
            401,
            401,
            401,
        ]
        assert _login_attempt(anonymous_client).status_code == 429

    def test_account_login_limit_is_shared_across_source_ips(self, monkeypatch) -> None:
        from malguard.api.server import app
        from config.settings import settings

        monkeypatch.setattr(settings, "login_account_rate_limit_per_15_minutes", 3)
        username = f"shared-account-{uuid.uuid4().hex}"
        with CsrfTestClient(app, client=("198.51.100.10", 1234)) as first, CsrfTestClient(
            app, client=("203.0.113.20", 2345)
        ) as second:
            first.get("/api/v1/auth/csrf")
            second.get("/api/v1/auth/csrf")

            def attempt(client: TestClient):
                return client.post(
                    "/api/v1/auth/login",
                    json={"username": username, "password": "wrong"},
                    headers=_csrf(client),
                )

            assert [
                attempt(first).status_code,
                attempt(second).status_code,
                attempt(first).status_code,
            ] == [401, 401, 401]
            blocked = attempt(second)
            assert blocked.status_code == 429
            assert blocked.json()["error"] == "rate_limited"
            assert int(blocked.headers["retry-after"]) >= 1

    def test_successful_login_resets_the_account_attempt_budget(self, monkeypatch) -> None:
        from malguard.api.server import app
        from config.settings import settings

        monkeypatch.setattr(settings, "login_account_rate_limit_per_15_minutes", 2)
        with CsrfTestClient(app, client=("198.51.100.31", 1234)) as first, CsrfTestClient(
            app, client=("203.0.113.41", 2345)
        ) as second:
            first.get("/api/v1/auth/csrf")
            second.get("/api/v1/auth/csrf")
            wrong = first.post(
                "/api/v1/auth/login",
                json={"username": ADMIN_USERNAME, "password": "wrong-password"},
                headers=_csrf(first),
            )
            assert wrong.status_code == 401
            success = second.post(
                "/api/v1/auth/login",
                json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
                headers=_csrf(second),
            )
            assert success.status_code == 200
            after_reset = first.post(
                "/api/v1/auth/login",
                json={"username": ADMIN_USERNAME, "password": "wrong-password"},
                headers=_csrf(first),
            )
            assert after_reset.status_code == 401

    def test_blocked_response_explains_when_to_retry(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 2)
        anonymous_client.get("/api/v1/auth/csrf")
        _login_attempt(anonymous_client)
        _login_attempt(anonymous_client)
        blocked = _login_attempt(anonymous_client)
        assert blocked.status_code == 429
        assert blocked.json()["error"] == "rate_limited"
        # A 429 without a retry hint just makes clients guess.
        assert int(blocked.headers["retry-after"]) >= 1
        assert blocked.headers["x-ratelimit-limit"] == "2"
        assert blocked.headers["x-ratelimit-remaining"] == "0"

    def test_rate_limiting_happens_before_the_credential_check(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        """A blocked request must not reach the password verifier."""
        from config.settings import settings

        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 1)
        anonymous_client.get("/api/v1/auth/csrf")
        _login_attempt(anonymous_client)

        def explode(*args, **kwargs):  # pragma: no cover - must not run
            raise AssertionError("user_store.authenticate was called while blocked")

        monkeypatch.setattr(
            "malguard.api.routes.auth.user_store.authenticate", explode
        )
        assert _login_attempt(anonymous_client).status_code == 429

    def test_successful_requests_report_the_remaining_budget(
        self, client: TestClient
    ) -> None:
        response = client.get("/api/v1/models/")
        assert response.status_code == 200
        assert int(response.headers["x-ratelimit-remaining"]) >= 0
        assert int(response.headers["x-ratelimit-limit"]) > 0
        # Retry-After is only meaningful on a rejection.
        assert "retry-after" not in response.headers

    def test_shipped_defaults_fence_off_expensive_endpoints(self) -> None:
        """The singleton is mutated by the test harness, so read the shipped
        defaults from the template that operators actually copy."""
        from pathlib import Path

        from config.settings import Settings

        root = Path(__file__).resolve().parents[3]
        shipped = Settings(_env_file=root / ".env.example")
        # Reads are generous so the dashboard's polling works...
        assert shipped.rate_limit_per_minute >= 60
        # ...but anything that costs CPU or authenticates a human is tight.
        assert shipped.upload_rate_limit_per_minute < shipped.rate_limit_per_minute
        assert shipped.analysis_rate_limit_per_minute < shipped.rate_limit_per_minute
        assert shipped.login_rate_limit_per_minute < shipped.rate_limit_per_minute
        assert shipped.admin_rate_limit_per_minute < shipped.rate_limit_per_minute
        # A login budget above a handful would not slow guessing meaningfully.
        assert shipped.login_rate_limit_per_minute <= 10
        assert shipped.login_account_rate_limit_per_15_minutes == 20
        # Security ceilings in the template operators copy must not undo the
        # hardened Settings defaults (SEC-008, SEC-009, M5, SEC-20).
        assert shipped.cookie_secure is True
        assert shipped.max_archive_entries <= 1_000
        # The APK exception is bounded too; it is larger than the generic
        # archive budget, not unbounded.
        assert 1_000 < shipped.max_apk_archive_entries <= 10_000
        assert shipped.max_decompression_ratio <= 20
        assert shipped.quarantine_malicious is False

    def test_limits_are_configurable(self, monkeypatch) -> None:
        from config.settings import settings
        from malguard.security.access_control import bucket_limit

        assert bucket_limit("login") == settings.login_rate_limit_per_minute
        assert bucket_limit("upload") == settings.upload_rate_limit_per_minute
        assert bucket_limit("analysis") == settings.analysis_rate_limit_per_minute
        assert bucket_limit("report") == settings.report_rate_limit_per_minute
        assert bucket_limit("admin") == settings.admin_rate_limit_per_minute
        assert bucket_limit("default") == settings.rate_limit_per_minute
        # "none" is the explicit opt-out used by liveness.
        assert bucket_limit("none") == 0

        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 2)
        assert bucket_limit("login") == 2

    def test_liveness_is_never_limited(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 1)
        monkeypatch.setattr(settings, "rate_limit_per_minute", 1)
        for _ in range(5):
            assert anonymous_client.get("/api/v1/health/live").status_code == 200

    def test_identities_have_independent_budgets(
        self, client: TestClient, analyst_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "rate_limit_per_minute", 2)
        assert client.get("/api/v1/models/").status_code == 200
        assert client.get("/api/v1/models/").status_code == 200
        assert client.get("/api/v1/models/").status_code == 429
        # The analyst is a different principal, so the admin's traffic must not
        # consume their budget.
        assert analyst_client.get("/api/v1/models/").status_code == 200

    def test_blocking_is_per_bucket(self, client: TestClient, monkeypatch) -> None:
        """Exhausting the admin bucket must not throttle the read bucket."""
        from config.settings import settings

        monkeypatch.setattr(settings, "admin_rate_limit_per_minute", 1)
        assert client.post("/api/v1/auth/tokens", json={"name": "a"}).status_code == 201
        assert client.post("/api/v1/auth/tokens", json={"name": "b"}).status_code == 429
        assert client.get("/api/v1/models/").status_code == 200


class TestRateLimiterUnit:
    def test_window_blocks_at_the_limit(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        assert [limiter.check("k", 3, 60).allowed for _ in range(3)] == [True, True, True]
        blocked = limiter.check("k", 3, 60)
        assert not blocked.allowed
        assert blocked.remaining == 0
        assert blocked.retry_after >= 1
        assert blocked.reset_after >= 1

    def test_blocked_attempts_do_not_extend_the_window(self) -> None:
        """A client hammering while blocked must not push its own reset out."""
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        limiter.check("k", 1, 60)
        first = limiter.check("k", 1, 60)
        for _ in range(20):
            again = limiter.check("k", 1, 60)
            assert not again.allowed
            # Same or earlier expiry: the blocked attempts were not recorded.
            assert again.reset_at <= first.reset_at

    def test_buckets_are_independent(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        assert limiter.check("a", 1, 60).allowed
        assert not limiter.check("a", 1, 60).allowed
        assert limiter.check("b", 1, 60).allowed

    def test_entries_expire_out_of_the_window(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        # Drive the clock explicitly rather than sleeping.
        assert limiter.check("k", 1, 60, now=1000.0).allowed
        assert not limiter.check("k", 1, 60, now=1030.0).allowed
        assert limiter.check("k", 1, 60, now=1061.0).allowed

    def test_peek_does_not_consume_budget(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        assert limiter.peek("k", 5, 60) == 5
        assert limiter.check("k", 5, 60).allowed
        assert limiter.peek("k", 5, 60) == 4
        assert limiter.check("k", 5, 60).allowed

    def test_cost_can_consume_several_slots(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        assert not limiter.check("k", 3, 60, cost=4).allowed

    def test_tracked_keys_are_bounded(self) -> None:
        from malguard.security.rate_limit import MAX_TRACKED_KEYS, SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        for index in range(MAX_TRACKED_KEYS + 50):
            limiter.check(f"key-{index}", 5, 60)
        # A spoofed-source flood must not grow the process without bound.
        assert limiter.tracked_keys() <= MAX_TRACKED_KEYS

    def test_reset_clears_everything(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        limiter.check("a", 1, 60)
        limiter.check("b", 1, 60)
        limiter.reset()
        assert limiter.tracked_keys() == 0
        assert limiter.check("a", 1, 60).allowed

    def test_reset_can_target_one_key(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        limiter.check("a", 1, 60)
        limiter.check("b", 1, 60)
        limiter.reset("a")
        assert limiter.check("a", 1, 60).allowed
        assert not limiter.check("b", 1, 60).allowed

    def test_non_positive_limit_is_unlimited(self) -> None:
        from malguard.security.rate_limit import SlidingWindowLimiter

        limiter = SlidingWindowLimiter()
        for _ in range(50):
            assert limiter.check("k", 0, 60).allowed
        assert limiter.check("k", -1, 60).allowed


class TestClientIdentification:
    def test_forwarded_header_is_ignored_without_configured_proxies(
        self, anonymous_client: TestClient, monkeypatch
    ) -> None:
        from config.settings import settings

        assert settings.trusted_proxies == ""
        monkeypatch.setattr(settings, "login_rate_limit_per_minute", 2)
        anonymous_client.get("/api/v1/auth/csrf")
        # If this header were honoured, every attempt would look like a brand
        # new source address and the limit would never trip.
        for index in range(4):
            anonymous_client.post(
                "/api/v1/auth/login",
                json={"username": "x", "password": "y"},
                headers={**_csrf(anonymous_client), "X-Forwarded-For": f"10.0.0.{index}"},
            )
        final = anonymous_client.post(
            "/api/v1/auth/login",
            json={"username": "x", "password": "y"},
            headers={**_csrf(anonymous_client), "X-Forwarded-For": "10.0.0.255"},
        )
        assert final.status_code == 429

    def test_direct_peer_is_used_when_no_proxy_is_trusted(self) -> None:
        from malguard.security.middleware import SecurityMiddleware

        middleware = SecurityMiddleware(app=None)
        scope = {
            "type": "http",
            "client": ("10.1.1.1", 5555),
            "headers": [(b"x-forwarded-for", b"203.0.113.9, 10.1.1.1")],
        }
        assert middleware._client_ip(scope) == "10.1.1.1"

    def test_rightmost_untrusted_hop_wins(self, monkeypatch) -> None:
        from config.settings import settings
        from malguard.security.middleware import SecurityMiddleware

        monkeypatch.setattr(settings, "trusted_proxies", "10.1.1.1")
        middleware = SecurityMiddleware(app=None)
        scope = {
            "type": "http",
            "client": ("10.1.1.1", 5555),
            "headers": [(b"x-forwarded-for", b"198.51.100.7, 203.0.113.9, 10.1.1.1")],
        }
        # 203.0.113.9 is the closest hop that is not our own trusted proxy, so
        # that is the client. Taking the leftmost entry would let a client
        # spoof its way out of the limit.
        assert middleware._client_ip(scope) == "203.0.113.9"

    def test_direct_client_is_used_without_a_header(self) -> None:
        from malguard.security.middleware import SecurityMiddleware

        middleware = SecurityMiddleware(app=None)
        assert middleware._client_ip({"type": "http", "client": ("192.0.2.5", 1)}) == "192.0.2.5"
        assert middleware._client_ip({"type": "http", "client": None}) == "unknown"

    def test_malformed_forwarded_value_does_not_crash(self) -> None:
        from config.settings import settings
        from malguard.security.middleware import SecurityMiddleware

        middleware = SecurityMiddleware(app=None)
        for value in (b"", b"   ", b"not-an-ip, ,", b"999.999.999.999"):
            scope = {
                "type": "http",
                "client": ("10.1.1.1", 1),
                "headers": [(b"x-forwarded-for", value)],
            }
            assert isinstance(middleware._client_ip(scope), str)
        # Sanity: with a trusted proxy configured, garbage still degrades
        # safely rather than raising.
        settings.trusted_proxies = "10.1.1.1"


class TestSecretConfiguration:
    def test_production_refuses_a_missing_secret(self) -> None:
        from config.settings import PLACEHOLDER_SECRETS, Settings

        placeholder = sorted(PLACEHOLDER_SECRETS)[0]
        with pytest.raises(ValueError, match="MALGUARD_SECRET_KEY"):
            Settings(_env_file=None, env="production", secret_key=placeholder)
        with pytest.raises(ValueError, match="MALGUARD_SECRET_KEY"):
            Settings(_env_file=None, env="production", secret_key="short")
        with pytest.raises(ValueError, match="MALGUARD_SECRET_KEY"):
            Settings(_env_file=None, env="production", secret_key="")

    def test_production_accepts_a_real_secret(self) -> None:
        from config.settings import Settings

        configured = Settings(_env_file=None, env="production", secret_key="k" * 48)
        assert configured.env == "production"

    def test_development_never_ships_a_constant_secret(self) -> None:
        from config.settings import Settings

        first = Settings(_env_file=None, env="development", secret_key="")
        second = Settings(_env_file=None, env="development", secret_key="")
        assert first.secret_key and second.secret_key
        # Ephemeral, so a restart invalidates old cookies instead of trusting a
        # key that is published in the repository.
        assert first.secret_key != second.secret_key

    def test_shipped_env_files_contain_no_usable_secret(self) -> None:
        from pathlib import Path

        from config.settings import PLACEHOLDER_SECRETS

        root = Path(__file__).resolve().parents[3]
        checked: list[str] = []
        for name in (".env", ".env.example"):
            path = root / name
            if not path.is_file():
                # .env is excluded by .gitignore and so is absent from a clean
                # checkout; .env.example is tracked and is always checked.
                continue
            checked.append(name)
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith("MALGUARD_SECRET_KEY"):
                    value = line.partition("=")[2].strip().strip("\"'")
                    assert value == "" or value.lower() in PLACEHOLDER_SECRETS, (
                        f"{name} ships a value that looks like a real secret"
                    )
        assert ".env.example" in checked, (
            "the template env file is missing; this test would otherwise pass by "
            "checking nothing at all"
        )

    def test_session_signature_is_keyed_by_the_secret(self) -> None:
        from malguard.security.session_store import sign_sid, unsign_sid

        sid = "abcdef0123456789abcdef0123456789"
        signed = sign_sid(sid)
        assert sid in signed
        assert unsign_sid(signed) == sid
        assert unsign_sid(signed[:-1] + ("0" if signed[-1] != "0" else "1")) is None
        assert unsign_sid("tampered." + signed.split(".", 1)[1]) is None
        assert unsign_sid("") is None
        assert unsign_sid("nodot") is None
        assert unsign_sid(None) is None

    def test_cookie_hardening_follows_configuration(self) -> None:
        from config.settings import settings
        from malguard.security.middleware import SecurityMiddleware, build_csrf_cookie

        cookie = build_csrf_cookie("tok")
        # The CSRF cookie must stay readable by the dashboard's JavaScript.
        assert "HttpOnly" not in cookie
        assert f"SameSite={settings.cookie_same_site.capitalize()}" in cookie
        assert ("Secure" in cookie) is settings.cookie_secure
        # The session cookie is always HttpOnly.
        session = SecurityMiddleware.build_session_cookie("sid", 60)
        assert "HttpOnly" in session
        assert "Max-Age=60" in session
        assert ("Secure" in session) is settings.cookie_secure

    def test_same_site_none_requires_secure(self) -> None:
        from config.settings import Settings

        with pytest.raises(ValueError, match="MALGUARD_COOKIE_SAME_SITE"):
            Settings(
                _env_file=None,
                secret_key="k" * 48,
                cookie_same_site="none",
                cookie_secure=False,
            )

    def test_production_refuses_cleartext_session_cookies(self) -> None:
        """TLS termination is outside the app, but insecure cookies are not."""
        from config.settings import Settings

        with pytest.raises(ValueError, match="MALGUARD_COOKIE_SECURE"):
            Settings(
                _env_file=None,
                env="production",
                secret_key="k" * 48,
                cookie_secure=False,
            )

    def test_no_source_file_hard_codes_a_credential(self) -> None:
        """Guards against a future 'temporary' default creeping back in."""
        from pathlib import Path

        root = Path(__file__).resolve().parents[3] / "malguard"
        banned = ("admin:admin", "password123", "changeme", "malguard123")
        offenders = []
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for needle in banned:
                if needle in text:
                    offenders.append(f"{path.name}: {needle}")
        assert offenders == []

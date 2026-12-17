"""M5 authorization regression tests.

The claim under test is that *the request* is authorized, not the page that
rendered a link: every endpoint is checked centrally, and a direct API call is
treated exactly like a page load.
"""

from __future__ import annotations

from typing import Any

import pytest
from starlette.testclient import TestClient

from malguard.security.access_control import (
    AUXILIARY_PATHS,
    POLICY,
    PROTECTED_PREFIXES,
    match_rule,
)
from malguard.security.route_inventory import all_endpoints
from tests.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, requires_models


class TestPolicyCoverage:
    def test_every_endpoint_has_a_policy_rule(self) -> None:
        """Deny-by-default: an endpoint with no rule is never served."""
        missing = sorted(
            f"{method} {path}"
            for method, path in all_endpoints()
            if match_rule(method, path) is None
        )
        assert missing == [], (
            f"endpoints with no policy rule (they would 404 by deny-by-default): {missing}"
        )

    def test_spa_deep_link_pages_have_a_policy_rule(self) -> None:
        """The React shells are registered after this table; a miss 404s the page."""
        from malguard.frontend.spa import _PAGE_PATHS

        paths = [*_PAGE_PATHS, "/dashboard/analysis/{analysis_id}/findings/{finding_id}"]
        missing = sorted(
            path
            for path in paths
            if match_rule(
                "GET",
                path.replace("{analysis_id}", "0" * 32).replace("{finding_id}", "0" * 16),
            )
            is None
        )
        assert missing == [], f"SPA page shells without a policy rule: {missing}"

    @pytest.mark.parametrize("method,path", sorted(all_endpoints()))
    def test_no_protected_prefix_endpoint_is_public(self, method: str, path: str) -> None:
        if not path.startswith(PROTECTED_PREFIXES):
            return
        rule = match_rule(method, path)
        assert rule is not None
        if rule.access == "public":
            # The only public endpoints under those prefixes are the two that
            # must be reachable before anyone can sign in, plus liveness and
            # the console bootstrap (capabilities and signup state, no user data).
            assert path in {
                "/api/v1/auth/login",
                "/api/v1/auth/csrf",
                "/api/v1/auth/setup",
                "/api/v1/health/live",
                "/api/v1/ui/bootstrap",
            }, f"{method} {path} is unexpectedly public"

    def test_policy_paths_are_all_real_endpoints(self) -> None:
        """No stale rules: every table entry matches a live route."""

        def norm(path: str) -> str:
            return path.rstrip("/") or "/"

        real = {norm(path) for _method, path in all_endpoints()}
        stale = [
            f"{rule.method} {rule.path}"
            for rule in POLICY
            if norm(rule.path) not in real and rule.path not in AUXILIARY_PATHS
        ]
        assert stale == []

    def test_auxiliary_paths_are_declared(self) -> None:
        assert set(AUXILIARY_PATHS) <= {rule.path for rule in POLICY}

    def test_every_rule_declares_a_rate_bucket(self) -> None:
        assert all(rule.bucket is not None for rule in POLICY)

    def test_admin_rules_are_the_most_privileged(self) -> None:
        admin_paths = {rule.path for rule in POLICY if rule.access == "admin"}
        # Kept as an exact set on purpose: adding an admin route is a deliberate
        # decision that must show up as a diff here, not slip in unnoticed.
        # M8 added two, both for the same reason -- each performs bulk I/O over
        # multi-GB local data rather than reading a sidecar:
        #   datasets/{name}/validate  re-scans dataset content
        #   models/provenance/verify  re-hashes every model artifact (1.4 GB RF)
        # The cheap sibling routes (reading the *recorded* digest) stay
        # authenticated, so provenance remains inspectable without admin rights.
        assert admin_paths == {
            "/api/v1/models/activate",
            # Model lifecycle exact-identity routes: each mutates the active
            # model set, so they carry the same privilege as activate.
            "/api/v1/models/activate-exact",
            "/api/v1/models/deactivate-exact",
            "/api/v1/models/deactivate-subtype",
            "/api/v1/models/refresh",
            "/api/v1/models/candidates/{name}/{version}",
            "/api/v1/auth/tokens",
            "/api/v1/auth/tokens/{token_id}",
            "/api/v1/datasets/{name}/validate",
            "/api/v1/models/provenance/verify",
            # Route-model overrides and re-evaluation change which model scores
            # production traffic, so they are administrator-only decisions.
            "/api/v1/models/selection/{route}/override",
            "/api/v1/models/selection/reevaluate",
            # Three-algorithm coverage: selecting an exact algorithm and
            # verifying an artifact both change/inspect served model identity.
            "/api/v1/models/selection/{route}/algorithm",
            "/api/v1/models/candidates/{name}/{version}/verify",
            # Global detection policy: one analyst must not be able to change
            # what every later analysis will be matched against.
            "/api/v1/yara/rules/{rule_id}/activate",
            "/api/v1/yara/rules/{rule_id}/deactivate",
            "/api/v1/yara/ruleset/rollback",
            # Rescan schedules and destructive retention cleanup are global
            # policy/operations, not a user's own job.
            "/api/v1/rescan/schedules",
            "/api/v1/rescan/schedules/{schedule_id}",
            "/api/v1/rescan/retention/cleanup",
            # Notification configuration is an administrator decision.
            "/api/v1/notifications/config",
        }

    def test_heavy_m8_routes_are_admin_but_their_cheap_siblings_are_not(self) -> None:
        """Reading a recorded digest is cheap; recomputing it is not. Both halves
        of provenance must be reachable, at different privilege levels."""

        # match_rule returns None for an undeclared path, so go through a helper
        # that fails with the offending path instead of raising on `.access`.
        def access_of(path: str) -> str:
            rule = match_rule("GET", path)
            assert rule is not None, f"no policy rule for GET {path}"
            return str(rule.access)

        assert access_of("/api/v1/models/provenance") == "authenticated"
        assert access_of("/api/v1/models/provenance/verify") == "admin"
        assert access_of("/api/v1/datasets/{name}/inventory") == "authenticated"
        assert access_of("/api/v1/datasets/{name}/validate") == "admin"

    def test_literal_provenance_route_is_not_shadowed_by_the_wildcard(self) -> None:
        """match_rule is first-match, so /models/provenance must be declared
        before /models/{target_analyzer} or it is treated as an analyzer name."""
        paths = [rule.path for rule in POLICY]
        assert paths.index("/api/v1/models/provenance") < paths.index(
            "/api/v1/models/{target_analyzer}"
        )


class TestRoleEnforcement:
    @pytest.mark.parametrize(
        "method,path,body",
        [
            ("POST", "/api/v1/models/activate", {"name": "x", "version": "1"}),
            ("POST", "/api/v1/auth/tokens", {"name": "ci"}),
        ],
    )
    def test_analyst_is_refused_admin_operations(
        self, analyst_client: TestClient, method: str, path: str, body: dict
    ) -> None:
        response = analyst_client.request(method, path, json=body)
        assert response.status_code == 403
        assert response.json()["error"] == "forbidden"

    def test_admin_may_activate_a_model(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/models/activate", json={"name": "does-not-exist", "version": "0"}
        )
        # 404 from the route, not 403 from the policy: authorization passed.
        assert response.status_code == 404
        assert response.json()["detail"]["code"] == "model_not_found"

    def test_analyst_may_use_the_analysis_workflow(self, analyst_client: TestClient) -> None:
        assert analyst_client.get("/api/v1/models/").status_code == 200
        assert analyst_client.get("/api/v1/datasets/").status_code == 200
        assert analyst_client.get("/api/v1/health").status_code in (200, 503)

    def test_admin_only_token_revocation(self, client: TestClient) -> None:
        created = client.post("/api/v1/auth/tokens", json={"name": "revoke-me"})
        assert created.status_code == 201
        token_id = created.json()["id"]
        assert client.delete(f"/api/v1/auth/tokens/{token_id}").status_code == 200
        assert client.delete(f"/api/v1/auth/tokens/{token_id}").status_code == 404


class TestDirectApiBypass:
    """A direct API request must not be able to skip what the UI hides."""

    def test_hidden_activate_button_does_not_hide_the_rule(
        self, analyst_client: TestClient
    ) -> None:
        # The dashboard only renders "Activate" for admins, but the endpoint
        # itself refuses an analyst regardless of how it is called.
        assert (
            analyst_client.post(
                "/api/v1/models/activate", json={"name": "universal", "version": "latest"}
            ).status_code
            == 403
        )

    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/api/v1/analyze/does-not-exist"),
            ("GET", "/api/v1/reports/does-not-exist"),
            ("GET", "/api/v1/reports/does-not-exist/download"),
            ("GET", "/api/v1/datasets/does-not-exist"),
            ("GET", "/api/v1/models/universal"),
            ("GET", "/dashboard/analysis/does-not-exist"),
        ],
    )
    def test_guessing_an_id_without_a_session_is_refused(
        self, anonymous_client: TestClient, method: str, path: str
    ) -> None:
        assert anonymous_client.request(method, path).status_code == 401

    def test_dashboard_pages_are_not_reachable_by_direct_request(
        self, anonymous_client: TestClient
    ) -> None:
        for path in (
            "/dashboard",
            "/dashboard/upload",
            "/dashboard/history",
            "/dashboard/reports",
            "/dashboard/models",
            "/dashboard/about",
        ):
            assert anonymous_client.get(path).status_code == 401


class TestResultConfidentiality:
    def test_results_are_not_readable_by_id_without_a_session(
        self, anonymous_client: TestClient, client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        upload = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("probe.exe", realistic_pe_bytes, "application/x-dosexec")},
        )
        assert upload.status_code == 200
        analysis_id = upload.json()["analysis_id"]

        # The owner can read it.
        assert client.get(f"/api/v1/analyze/{analysis_id}").status_code == 200
        # An anonymous caller cannot, and learns nothing about whether the id
        # exists: authorization runs before the lookup.
        assert anonymous_client.get(f"/api/v1/analyze/{analysis_id}").status_code == 401
        assert anonymous_client.get(f"/api/v1/reports/{analysis_id}/download").status_code == 401

    def test_a_different_analyst_cannot_read_someone_elses_analysis(
        self, client: TestClient, analyst_client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        """M10 replaced the shared-history limitation with per-user ownership.

        This test previously asserted the opposite -- that a different analyst
        *could* read the analysis -- as a "documented limitation, pinned so it
        cannot drift silently". M10 is the milestone that closed it: uploads
        record their submitter, and ``authorize_analysis`` enforces it. The test
        is inverted rather than deleted so the new policy is pinned just as
        firmly, including the fact that a refusal is a 404 and not a 403.
        """
        upload = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("private.exe", realistic_pe_bytes, "application/x-dosexec")},
        )
        assert upload.status_code == 200
        analysis_id = upload.json()["analysis_id"]

        # The submitting account can read it.
        assert client.get(f"/api/v1/analyze/{analysis_id}").status_code == 200
        # Another analyst cannot, and cannot distinguish "not yours" from
        # "does not exist" -- a 403 would confirm the id is real.
        assert analyst_client.get(f"/api/v1/analyze/{analysis_id}").status_code == 404

    def test_an_administrator_can_read_another_users_analysis(
        self, client: TestClient, analyst_client: TestClient, realistic_pe_bytes: bytes
    ) -> None:
        """The admin bypass is the documented, role-derived exception."""
        upload = analyst_client.post(
            "/api/v1/analyze/upload",
            files={"file": ("analyst.exe", realistic_pe_bytes, "application/x-dosexec")},
        )
        assert upload.status_code == 200
        analysis_id = upload.json()["analysis_id"]

        assert analyst_client.get(f"/api/v1/analyze/{analysis_id}").status_code == 200
        assert client.get(f"/api/v1/analyze/{analysis_id}").status_code == 200


class TestHealthAndApiSurface:
    def test_detailed_health_requires_a_session(self, anonymous_client: TestClient) -> None:
        assert anonymous_client.get("/api/v1/health").status_code == 401

    def test_liveness_discloses_nothing(self, anonymous_client: TestClient) -> None:
        body = anonymous_client.get("/api/v1/health/live").json()
        assert set(body) == {"status"}
        text = str(body).lower()
        for leak in ("version", "model", "path", "completed_analyses", "malguard"):
            assert leak not in text

    def test_openapi_schema_requires_a_session(self, anonymous_client: TestClient) -> None:
        assert anonymous_client.get("/openapi.json").status_code == 401
        assert anonymous_client.get("/docs").status_code == 401

    def test_openapi_can_be_disabled(self, client: TestClient) -> None:
        from config.settings import settings
        from malguard.api.server import create_app

        original = settings.enable_openapi
        settings.enable_openapi = False
        try:
            gated = create_app()
            with TestClient(gated) as c:
                # The route is genuinely gone: an authenticated caller gets a
                # 404 from the router, not the API surface.
                c.cookies.set("malguard_session", client.cookies.get("malguard_session"))
                c.cookies.set("malguard_csrf", client.cookies.get("malguard_csrf"), path="/")
                assert c.get("/openapi.json").status_code == 404
                assert c.get("/docs").status_code == 404
        finally:
            settings.enable_openapi = original


class TestErrorDisclosure:
    def test_unauthenticated_errors_do_not_describe_the_server(
        self, anonymous_client: TestClient
    ) -> None:
        for path in ("/api/v1/models/", "/api/v1/health", "/api/v1/reports/summary/download"):
            body = anonymous_client.get(path).json()
            assert set(body) == {"detail", "error"}
            assert body["detail"] == "Authentication required."
            text = str(body).lower()
            for leak in ("traceback", "malguard/", "c:\\", "line ", "sqlalchemy", "argon2"):
                assert leak not in text

    def test_missing_analysis_does_not_leak_internals(self, client: TestClient) -> None:
        response = client.get("/api/v1/analyze/00000000-0000-0000-0000-000000000000")
        assert response.status_code == 404
        assert response.json()["detail"] == "Analysis not found"


class TestOwnershipPolicyUnit:
    def test_authorize_analysis_requires_a_principal(self) -> None:
        from malguard.security.authorization import AuthorizationError, authorize_analysis

        with pytest.raises(AuthorizationError):
            authorize_analysis(None, "abc")

    def test_ownerless_legacy_analysis_is_admin_only(self) -> None:
        from malguard.security.access_control import Principal
        from malguard.security.authorization import AuthorizationError, authorize_analysis

        analyst = Principal(user_id="u1", username="a", role="analyst")
        admin = Principal(user_id="u9", username="root", role="admin")
        with pytest.raises(AuthorizationError, match="no verified owner"):
            authorize_analysis(analyst, "abc", owner_id=None)
        authorize_analysis(admin, "abc", owner_id=None)

    def test_authorize_analysis_enforces_ownership_when_present(self) -> None:
        from malguard.security.access_control import Principal
        from malguard.security.authorization import AuthorizationError, authorize_analysis

        owner = Principal(user_id="u1", username="a", role="analyst")
        other = Principal(user_id="u2", username="b", role="analyst")
        admin = Principal(user_id="u3", username="c", role="admin")

        authorize_analysis(owner, "abc", owner_id="u1")
        authorize_analysis(admin, "abc", owner_id="u1")
        with pytest.raises(AuthorizationError):
            authorize_analysis(other, "abc", owner_id="u1")

    def test_self_or_admin_guard(self) -> None:
        from malguard.security.access_control import Principal
        from malguard.security.authorization import AuthorizationError, authorize_self_or_admin

        me = Principal(user_id="u1", username="a", role="analyst")
        other = Principal(user_id="u2", username="b", role="analyst")
        admin = Principal(user_id="u9", username="z", role="admin")
        authorize_self_or_admin(me, "u1")
        authorize_self_or_admin(admin, "u1")
        with pytest.raises(AuthorizationError):
            authorize_self_or_admin(other, "u1")
        with pytest.raises(AuthorizationError):
            authorize_self_or_admin(None, "u1")


class TestApiTokenAuthorization:
    def test_bearer_requests_bypass_csrf(self, client: TestClient) -> None:
        created = client.post("/api/v1/auth/tokens", json={"name": "pipeline"})
        raw = created.json()["token"]
        # A token carries no ambient cookie, so no CSRF header is needed.
        response = client.get(
            "/api/v1/models/",
            headers={"Authorization": f"Bearer {raw}"},
        )
        assert response.status_code == 200

    def test_revoked_token_stops_working(self, client: TestClient) -> None:
        created = client.post("/api/v1/auth/tokens", json={"name": "temporary"})
        raw, token_id = created.json()["token"], created.json()["id"]
        headers = {"Authorization": f"Bearer {raw}"}
        assert client.get("/api/v1/models/", headers=headers).status_code == 200
        assert client.delete(f"/api/v1/auth/tokens/{token_id}").status_code == 200
        assert client.get("/api/v1/models/", headers=headers).status_code == 401

    def test_bogus_tokens_are_rejected(self, client: TestClient) -> None:
        for value in ("mg_nope", "not-a-token", "", "mg_"):
            response = client.get("/api/v1/models/", headers={"Authorization": f"Bearer {value}"})
            assert response.status_code == 401

    def test_raw_token_is_shown_exactly_once(self, client: TestClient) -> None:
        created = client.post("/api/v1/auth/tokens", json={"name": "once-only"})
        assert created.status_code == 201, created.text
        payload: dict[str, Any] = created.json()
        assert str(payload["token"]).startswith("mg_")
        listed = client.get("/api/v1/auth/tokens").json()["tokens"]
        assert all("token" not in t and "hash" not in t for t in listed)

    def test_a_disabled_user_cannot_use_their_token(self, client: TestClient) -> None:
        from malguard.security.user_store import user_store
        from tests.conftest import set_user_disabled

        created = client.post("/api/v1/auth/tokens", json={"name": "revoke-me-later"})
        assert created.status_code == 201, created.text
        raw = str(created.json()["token"])
        record = user_store.get_by_username(ADMIN_USERNAME)
        assert record is not None, f"no such user: {ADMIN_USERNAME}"
        user_id = record["id"]
        set_user_disabled(user_id, True)
        try:
            assert (
                client.get(
                    "/api/v1/models/", headers={"Authorization": f"Bearer {raw}"}
                ).status_code
                == 401
            )
        finally:
            set_user_disabled(user_id, False)


def test_admin_password_is_not_recoverable(client: TestClient) -> None:
    """The shared bootstrap admin must not be a backdoor into production."""
    from malguard.security.user_store import user_store

    record = user_store.get_by_username(ADMIN_USERNAME)
    assert record is not None
    assert ADMIN_PASSWORD not in str(record)


@requires_models
class TestProvenanceEndpoint:
    """The M8 provenance surface, exercised over real HTTP with a real login.

    Checks the two things that matter for a claim-carrying endpoint: the claim is
    actually present, and no local filesystem path escapes in the response.

    Guarded on the trained models: the endpoint reports on the shipped sidecars,
    so with no models registered it returns an empty record set. The
    authentication assertions are in the guarded set too -- the point of the
    class is that the claim-carrying surface is checked as a whole, and
    "unauthenticated callers get 401" is only meaningful against a surface that
    has something to authenticate for.
    """

    def test_provenance_requires_authentication(self) -> None:
        from starlette.testclient import TestClient as Bare

        from main import app

        with Bare(app) as anon:
            assert anon.get("/api/v1/models/provenance").status_code in (401, 403)
            assert anon.get("/api/v1/models/provenance/verify").status_code in (401, 403)

    def test_provenance_lists_every_model_with_an_evidence_class(self, client: TestClient) -> None:
        records = client.get("/api/v1/models/provenance").json()["records"]
        assert records
        for rec in records:
            # Every model must state a class. Models shipped before the M8
            # provenance schema are explicitly labelled "unprovenanced" rather
            # than silently omitted or given an invented grade.
            assert rec["worst_evidence_class"] in {"A", "B", "C", "D", "unprovenanced"}
            if rec["worst_evidence_class"] != "unprovenanced":
                assert rec["schema_id"]
                assert rec["n_features"] > 0
                assert rec["metrics"], "per-metric evidence must be exposed"

    def test_pooled_metrics_are_labelled_pooled(self, client: TestClient) -> None:
        """A pooled 6-format average must not be presented as per-format."""
        records = client.get("/api/v1/models/provenance").json()["records"]
        xgb = next(r for r in records if r["name"] == "xgboost")
        pooled = xgb["metrics"]["test_accuracy"]
        assert pooled["evidence_class"] == "C"
        assert "pooled" in pooled["scope"]
        assert "per-format" in pooled["note"]

    def test_reproduced_per_format_metrics_are_exposed(self, client: TestClient) -> None:
        records = client.get("/api/v1/models/provenance").json()["records"]
        xgb = next(r for r in records if r["name"] == "xgboost")
        for key in ("pdf_test_accuracy", "apk_test_auc_roc"):
            assert xgb["metrics"][key]["evidence_class"] == "A"
            assert xgb["metrics"][key]["value"] is not None

    def test_known_defects_are_reported(self, client: TestClient) -> None:
        records = client.get("/api/v1/models/provenance").json()["records"]
        # The TEST-SET MODEL SELECTION defect belongs to the three universal
        # models chosen on their own test set. Specialised per-format models
        # were not selected that way and must not inherit a claim about it.
        universal = [
            rec for rec in records if rec["name"] in {"xgboost", "random_forest", "lightgbm"}
        ]
        assert universal
        for rec in universal:
            assert any("TEST-SET MODEL SELECTION" in d for d in rec["defects"])

    def test_no_filesystem_paths_leak(self, client: TestClient) -> None:
        for path in ("/api/v1/models/provenance", "/api/v1/models/provenance/verify"):
            body = client.get(path).text
            assert "D:\\MalGuard" not in body, f"{path} leaked an absolute path"
            assert "MalGuard" not in body, f"{path} leaked the project name"
            assert ".joblib" not in body, f"{path} leaked an artifact filename"

    def test_binding_verification_passes_for_shipped_models(self, client: TestClient) -> None:
        body = client.get("/api/v1/models/provenance/verify").json()
        assert body["bindings"]
        assert all(body["bindings"].values()), body["bindings"]

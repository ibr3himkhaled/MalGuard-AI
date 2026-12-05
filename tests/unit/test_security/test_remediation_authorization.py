from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException

from malguard.db.models.audit_event import AUDIT_ACTIONS
from malguard.security.access_control import (
    Principal,
    bearer_scope_allowed,
    match_rule,
    required_scope,
)
from malguard.security.api_tokens import normalise_scopes
from malguard.security.route_inventory import all_endpoints


class YaraPrivilegeTests(unittest.TestCase):
    def _actions(self) -> tuple[tuple[str, str], ...]:
        return (
            ("POST", "/api/v1/yara/rules/abc/activate"),
            ("POST", "/api/v1/yara/rules/abc/deactivate"),
            ("POST", "/api/v1/yara/ruleset/rollback"),
        )

    def test_global_ruleset_changes_are_admin_only(self) -> None:
        for method, path in self._actions():
            with self.subTest(method=method, path=path):
                rule = match_rule(method, path)
                self.assertIsNotNone(rule)
                self.assertEqual(rule.access, "admin")

    def test_analyst_is_refused_at_store_boundary(self) -> None:
        from malguard.forensics.yara_rules import yara_rule_store
        from malguard.security.access_control import Principal

        analyst = Principal("u2", "analyst", "analyst")
        with self.assertRaises(PermissionError):
            yara_rule_store.activate_rule("00000000-0000-0000-0000-000000000000", owner=analyst)
        with self.assertRaises(PermissionError):
            yara_rule_store.deactivate_rule("00000000-0000-0000-0000-000000000000", owner=analyst)
        with self.assertRaises(PermissionError):
            yara_rule_store.rollback_ruleset(owner=analyst)


class TokenScopeTests(unittest.TestCase):
    def test_normalise_scopes_is_fail_closed(self) -> None:
        self.assertEqual(normalise_scopes(None), ())
        self.assertEqual(normalise_scopes([]), ())
        self.assertEqual(normalise_scopes(["nonsense"]), ())
        self.assertEqual(
            normalise_scopes(["write", "read", "write", "nonsense"]), ("read", "write")
        )

    def test_required_scope_follows_sensitivity(self) -> None:
        self.assertEqual(required_scope(match_rule("GET", "/api/v1/analyze")), "read")
        self.assertEqual(
            required_scope(match_rule("POST", "/api/v1/analyze/upload")), "write"
        )
        self.assertEqual(
            required_scope(match_rule("POST", "/api/v1/models/activate")), "admin"
        )

    def test_bearer_scopes_do_not_grant_role_privileges(self) -> None:
        read_only = Principal(
            "u1", "admin", "admin", auth_method="bearer", scopes=("read",)
        )
        write = Principal(
            "u1", "analyst", "analyst", auth_method="bearer", scopes=("read", "write")
        )
        self.assertFalse(
            bearer_scope_allowed(read_only, match_rule("POST", "/api/v1/analyze/upload"))
        )
        self.assertTrue(
            bearer_scope_allowed(write, match_rule("POST", "/api/v1/analyze/upload"))
        )
        self.assertFalse(
            bearer_scope_allowed(write, match_rule("POST", "/api/v1/models/activate"))
        )
        session = Principal("u1", "admin", "admin")
        self.assertTrue(
            bearer_scope_allowed(
                session, match_rule("POST", "/api/v1/models/activate")
            )
        )


class RouteCoverageTests(unittest.TestCase):
    def test_every_registered_endpoint_has_a_policy_rule(self) -> None:
        missing = sorted(
            (method, path)
            for method, path in all_endpoints()
            if match_rule(method, path) is None
        )
        self.assertEqual(missing, [])

    def test_bare_duplicate_yara_routes_are_removed(self) -> None:
        bare = sorted(path for _method, path in all_endpoints() if path.startswith("/rules") or path.startswith("/tests/") or path == "/ruleset")
        self.assertEqual(bare, [])


class FeedbackOwnershipTests(unittest.TestCase):
    def _principal(self, user_id: str, role: str = "analyst") -> Principal:
        return Principal(user_id, user_id, role)

    def test_owner_and_admin_allowed_other_user_denied(self) -> None:
        from malguard.api.routes import analyst_feedback as route

        with patch.object(route.analysis_store, "owner_identity_of", return_value="u1"):
            self.assertIsNone(
                route._authorize_feedback_analysis(self._principal("u1"), "a1")
            )
            self.assertIsNone(
                route._authorize_feedback_analysis(
                    self._principal("root", "admin"), "a1"
                )
            )
            with self.assertRaises(HTTPException) as caught:
                route._authorize_feedback_analysis(self._principal("u2"), "a1")
            self.assertEqual(caught.exception.status_code, 404)

    def test_anonymous_denied(self) -> None:
        from malguard.api.routes import analyst_feedback as route

        with self.assertRaises(HTTPException) as caught:
            route._authorize_feedback_analysis(None, "a1")
        self.assertEqual(caught.exception.status_code, 401)


class AuditVocabularyTests(unittest.TestCase):
    def test_security_actions_are_recordable(self) -> None:
        expected = {
            "auth.login",
            "auth.login_failed",
            "auth.password_changed",
            "token.created",
            "token.revoked",
            "yara.rule_activated",
            "yara.rule_deactivated",
            "yara.ruleset_rolled_back",
            "model.activated",
            "admin.security_policy_changed",
        }
        self.assertTrue(expected.issubset(set(AUDIT_ACTIONS)))


if __name__ == "__main__":
    unittest.main()

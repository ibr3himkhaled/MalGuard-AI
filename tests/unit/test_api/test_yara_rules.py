"""Focused API tests for YARA rule management endpoints.

Covers: list/create/get/update/delete rules, validation, versions, test,
ruleset, activate/deactivate, ownership isolation, and unauthorized access.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

VALID_SOURCE = 'rule test_rule { strings: $a = "test" condition: $a }'
INVALID_SOURCE = 'rule bad_rule { condition: $a and }'


def _rule_payload(**overrides) -> dict:
    payload = {
        "name": f"API Rule {uuid.uuid4().hex[:8]}",
        "description": "A rule created via the API",
        "author": "analyst",
        "category": "trojan",
        "namespace": "API",
        "version": "1.0.0",
        "source": VALID_SOURCE,
    }
    payload.update(overrides)
    return payload


def test_list_rules_empty(client):
    """Start-up seeds the shipped heuristics, so the store is not empty.

    Operator-created rules still start disabled; the shipped ones are stored
    enabled and valid because they are part of the product's detection logic.
    """
    from malguard.security_intelligence.yara.rules import MALGUARD_CUSTOM_RULES

    r = client.get("/api/v1/yara/rules")
    assert r.status_code == 200, r.text
    body = r.json()
    expected = sorted(rule.metadata.rule_name for rule in MALGUARD_CUSTOM_RULES)
    assert sorted(rule["name"] for rule in body) == expected
    assert all(rule["is_builtin"] is True for rule in body)
    assert all(rule["enabled"] == "enabled" for rule in body)
    assert all(rule["validation_status"] == "valid" for rule in body)


def test_create_rule(client):
    payload = _rule_payload()
    r = client.post("/api/v1/yara/rules", json=payload)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["name"] == payload["name"]
    assert body["enabled"] == "disabled"
    assert body["validation_status"] == "unvalidated"
    assert body["is_builtin"] is False
    assert "id" in body


def test_create_rule_invalid_category(client):
    r = client.post(
        "/api/v1/yara/rules",
        json=_rule_payload(category="not-a-category"),
    )
    assert r.status_code == 400, r.text


def test_get_rule_not_found(client):
    r = client.get(f"/api/v1/yara/rules/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_create_then_get_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.get(f"/api/v1/yara/rules/{rule_id}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == rule_id
    assert body["name"] == payload["name"]


def test_update_rule_bumps_version(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]
    old_version = create.json()["version"]

    r = client.patch(
        f"/api/v1/yara/rules/{rule_id}",
        json={"description": "Updated via API"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["description"] == "Updated via API"
    assert body["version"] != old_version
    assert body["validation_status"] == "unvalidated"


def test_update_rule_not_found(client):
    r = client.patch(
        f"/api/v1/yara/rules/{uuid.uuid4()}",
        json={"description": "nope"},
    )
    assert r.status_code == 404, r.text


def test_delete_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.delete(f"/api/v1/yara/rules/{rule_id}")
    assert r.status_code == 204, r.text

    # Gone after delete.
    r = client.get(f"/api/v1/yara/rules/{rule_id}")
    assert r.status_code == 404, r.text


def test_delete_rule_not_found(client):
    r = client.delete(f"/api/v1/yara/rules/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_validate_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.post(f"/api/v1/yara/rules/{rule_id}/validate")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["valid"] is True
    assert body["rule_count"] >= 1


def test_validate_rule_invalid_source(client):
    payload = _rule_payload(source=INVALID_SOURCE)
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.post(f"/api/v1/yara/rules/{rule_id}/validate")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["valid"] is False
    assert body["errors"]


def test_list_rule_versions(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.get(f"/api/v1/yara/rules/{rule_id}/versions")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 1
    assert body[0]["version"] == "1.0.0"


def test_test_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    r = client.post(f"/api/v1/yara/rules/{rule_id}/test", json={"fixture_id": "fix-1"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fixture_id"] == "fix-1"


def test_get_test_not_found(client):
    r = client.get(f"/api/v1/yara/tests/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_get_ruleset_before_activation(client):
    """The seeded shipped rules form an active ruleset at start-up."""
    from malguard.security_intelligence.yara.rules import MALGUARD_CUSTOM_RULES

    r = client.get("/api/v1/yara/ruleset")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["manifest_digest"] is not None
    assert len(body["manifest_digest"]) == 64
    assert body["rule_count"] >= len(MALGUARD_CUSTOM_RULES)


def test_activate_then_get_ruleset(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    # Must validate before activating.
    v = client.post(f"/api/v1/yara/rules/{rule_id}/validate")
    assert v.status_code == 200, v.text
    assert v.json()["valid"] is True

    a = client.post(f"/api/v1/yara/rules/{rule_id}/activate")
    assert a.status_code == 200, a.text
    assert a.json()["enabled"] == "enabled"

    rs = client.get("/api/v1/yara/ruleset")
    assert rs.status_code == 200, rs.text
    body = rs.json()
    assert body["manifest_digest"] is not None
    assert len(body["manifest_digest"]) == 64

    # Active rules should include the activated rule.
    rules = client.get("/api/v1/yara/rules?enabled=enabled")
    assert rules.status_code == 200, rules.text
    rule_ids = {r["id"] for r in rules.json()}
    assert rule_id in rule_ids


def test_deactivate_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    client.post(f"/api/v1/yara/rules/{rule_id}/validate")
    client.post(f"/api/v1/yara/rules/{rule_id}/activate")

    d = client.post(f"/api/v1/yara/rules/{rule_id}/deactivate")
    assert d.status_code == 200, d.text
    assert d.json()["enabled"] == "disabled"


def test_activate_unvalidated_rule(client):
    payload = _rule_payload()
    create = client.post("/api/v1/yara/rules", json=payload)
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]

    a = client.post(f"/api/v1/yara/rules/{rule_id}/activate")
    assert a.status_code == 400, a.text


def test_unauthenticated_access(anonymous_client):
    r = anonymous_client.get("/api/v1/yara/rules")
    assert r.status_code == 401, r.text

def test_rollback_returns_not_implemented_instead_of_claiming_success(client):
    response = client.post("/api/v1/yara/ruleset/rollback")
    assert response.status_code == 501, response.text
    assert "no rollback was performed" in response.json()["detail"].lower()



def test_yara_test_without_fixture_returns_explicit_not_run(client, monkeypatch):
    create = client.post("/api/v1/yara/rules", json=_rule_payload())
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]
    monkeypatch.delenv("MALGUARD_YARA_FIXTURE_DIR", raising=False)

    response = client.post(
        f"/api/v1/yara/rules/{rule_id}/test",
        json={"fixture_id": "missing"},
    )
    assert response.status_code == 404, response.text
    assert "no yara test was run" in response.json()["detail"].lower()


def test_yara_test_returns_completed_state_and_null_ground_truth_metrics(
    client, tmp_path, monkeypatch
):
    create = client.post("/api/v1/yara/rules", json=_rule_payload())
    assert create.status_code == 201, create.text
    rule_id = create.json()["id"]
    fixture_root = tmp_path / "fixtures"
    fixture_dir = fixture_root / "sample-set"
    fixture_dir.mkdir(parents=True)
    (fixture_dir / "sample.txt").write_text("sample", encoding="utf-8")
    monkeypatch.setenv("MALGUARD_YARA_FIXTURE_DIR", str(fixture_root))

    class FakeEngine:
        def is_available(self):
            return True

        def compile_rules(self, sources):
            return {"loaded": 1, "errors": []}

        def scan_file(self, file_path, timeout_seconds=30.0, max_matches=100):
            return SimpleNamespace(
                status="completed_no_findings", matches=[], error=None
            )

    monkeypatch.setattr(
        "malguard.forensics.yara_rules._load_yara_engine",
        lambda: FakeEngine(),
    )
    response = client.post(
        f"/api/v1/yara/rules/{rule_id}/test",
        json={"fixture_id": "sample-set"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["execution_status"] == "completed"
    assert body["evaluation_status"] == "not_evaluated"
    assert body["files_scanned"] == 1
    assert body["matches"] == 0
    assert body["true_positives"] is None
    assert body["false_positives"] is None
    result = client.get(f"/api/v1/yara/tests/{body['id']}")
    assert result.status_code == 200, result.text
    assert result.json()["execution_status"] == "completed"

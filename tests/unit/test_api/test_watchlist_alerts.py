"""Focused API tests for watchlist and alert endpoints.

Covers: entry CRUD, validation, ownership, alert lifecycle, and
unauthenticated access.
"""

from __future__ import annotations

import uuid

VALID_SHA256 = "a" * 64
VALID_DOMAIN = "example.com"


def _entry_payload(**overrides):
    payload = {
        "indicator_type": "sha256",
        "original_value": VALID_SHA256,
        "description": "Test entry",
        "severity": "medium",
        "tags": [],
    }
    payload.update(overrides)
    return payload


def test_create_watchlist_entry(client):
    r = client.post("/api/v1/watchlist", json=_entry_payload())
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["indicator_type"] == "sha256"
    assert body["normalized_value"] == VALID_SHA256
    assert body["enabled"] is True
    assert body["is_builtin"] is False
    assert "id" in body


def test_create_watchlist_entry_invalid_type(client):
    r = client.post(
        "/api/v1/watchlist",
        json=_entry_payload(indicator_type="not-a-type"),
    )
    assert r.status_code == 400, r.text


def test_create_watchlist_entry_invalid_hash(client):
    r = client.post(
        "/api/v1/watchlist",
        json=_entry_payload(original_value="not-a-hash"),
    )
    assert r.status_code == 400, r.text


def test_get_watchlist_entry_not_found(client):
    r = client.get(f"/api/v1/watchlist/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_create_then_get_watchlist_entry(client):
    create = client.post("/api/v1/watchlist", json=_entry_payload())
    assert create.status_code == 201, create.text
    entry_id = create.json()["id"]

    r = client.get(f"/api/v1/watchlist/{entry_id}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == entry_id


def test_update_watchlist_entry(client):
    create = client.post("/api/v1/watchlist", json=_entry_payload())
    assert create.status_code == 201, create.text
    entry_id = create.json()["id"]

    r = client.patch(
        f"/api/v1/watchlist/{entry_id}",
        json={"description": "Updated", "severity": "high"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["description"] == "Updated"
    assert body["severity"] == "high"


def test_update_watchlist_entry_not_found(client):
    r = client.patch(
        f"/api/v1/watchlist/{uuid.uuid4()}",
        json={"description": "nope"},
    )
    assert r.status_code == 404, r.text


def test_delete_watchlist_entry(client):
    create = client.post("/api/v1/watchlist", json=_entry_payload())
    assert create.status_code == 201, create.text
    entry_id = create.json()["id"]

    r = client.delete(f"/api/v1/watchlist/{entry_id}")
    assert r.status_code == 204, r.text

    r = client.get(f"/api/v1/watchlist/{entry_id}")
    assert r.status_code == 404, r.text


def test_delete_watchlist_entry_not_found(client):
    r = client.delete(f"/api/v1/watchlist/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_list_watchlist_entries(client):
    r = client.get("/api/v1/watchlist")
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


def test_list_alerts(client):
    r = client.get("/api/v1/alerts")
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


def test_get_alert_not_found(client):
    r = client.get(f"/api/v1/alerts/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_acknowledge_alert_not_found(client):
    r = client.post(f"/api/v1/alerts/{uuid.uuid4()}/acknowledge")
    assert r.status_code == 404, r.text


def test_resolve_alert_not_found(client):
    r = client.post(f"/api/v1/alerts/{uuid.uuid4()}/resolve")
    assert r.status_code == 404, r.text


def test_dismiss_alert_not_found(client):
    r = client.post(f"/api/v1/alerts/{uuid.uuid4()}/dismiss")
    assert r.status_code == 404, r.text


def test_unauthenticated_access(anonymous_client):
    for path in [
        "/api/v1/watchlist",
        "/api/v1/alerts",
        f"/api/v1/watchlist/{uuid.uuid4()}",
        f"/api/v1/alerts/{uuid.uuid4()}/acknowledge",
    ]:
        r = anonymous_client.get(path) if "acknowledge" not in path else anonymous_client.post(path)
        assert r.status_code == 401, f"{path}: {r.status_code}"

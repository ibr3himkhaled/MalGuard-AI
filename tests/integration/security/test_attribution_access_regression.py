"""Regression tests for the Phase 11 attribution read boundary.

The route called ``analysis_store.get`` with keyword arguments the method does
not accept, wrapped in a broad ``except``. Every attribution read therefore
returned 404, including for the analysis' own owner.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.integration.security.test_content_integrity import _upload


def test_owner_can_read_attribution_for_a_visible_analysis(
    client: TestClient, sample_pe_bytes: bytes
) -> None:
    analysis_id = _upload(client, "attribution.exe", sample_pe_bytes)

    response = client.get(f"/api/v1/analyze/{analysis_id}/attribution")

    assert response.status_code == 200
    assert response.json()["analysis_id"] == analysis_id


def test_attribution_read_is_ownership_scoped(
    client: TestClient, analyst_client: TestClient, sample_pe_bytes: bytes
) -> None:
    analysis_id = _upload(client, "admin-attribution.exe", sample_pe_bytes)

    response = analyst_client.get(f"/api/v1/analyze/{analysis_id}/attribution")

    assert response.status_code == 404

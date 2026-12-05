"""GUI + API end-to-end verification of the activated legacy Excel model.

Run inside the tests tree so tests.conftest fixtures (authenticated admin
client, isolated app state) are available:

    pytest temp_verify/test_gui_activation_e2e.py -q

Covers:
- normal .xls upload through the real /api/v1/analyze endpoint -> analysis
  completes with the legacy model's prediction/confidence/verdict;
- analysis detail page (/dashboard/analysis/<id>) renders without error;
- /api/v1/models/legacy_office lists the active model.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import ADMIN_PASSWORD, ADMIN_USERNAME

XLS = r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\extracted\xls__000030.xls"


def _login(client: TestClient) -> None:
    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200


def test_gui_end_to_end_legacy_excel(client: TestClient) -> None:
    with open(XLS, "rb") as fh:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("normal_sample.xls", fh, "application/vnd.ms-excel")},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    analysis_id = body["analysis_id"]

    detail = None
    for _ in range(120):
        time.sleep(0.5)
        detail = client.get(f"/api/v1/analyze/{analysis_id}")
        if detail.status_code == 200 and detail.json().get("status") == "completed":
            break
    assert detail is not None and detail.status_code == 200, "analysis never completed"
    data = detail.json()
    assert data["file_type"] == "legacy_office", data["file_type"]
    assert data["model_name"] == "legacy_excel_macro_robust_candidate", data["model_name"]
    assert data["ml_prediction"] in (0, 1)
    assert data["ml_confidence"] is not None
    assert data["verdict"] in ("benign", "malicious")

    page = client.get(f"/dashboard/analysis/{analysis_id}")
    assert page.status_code == 200, page.status_code
    assert "legacy_excel_macro_robust_candidate" in page.text

    models_page = client.get("/dashboard/models")
    assert models_page.status_code == 200

    models_api = client.get("/api/v1/models/legacy_office")
    assert models_api.status_code == 200
    payload = models_api.json()
    text = str(payload)
    assert "legacy_excel_macro_robust_candidate" in text
    assert "'is_active': True" in text or "'is_active': true" in text or "is_active" in text
    # explicit boolean check
    models_list = payload.get("models", payload if isinstance(payload, list) else [])
    active_records = [
        m for m in models_list
        if m.get("name") == "legacy_excel_macro_robust_candidate" and m.get("is_active") is True
    ]
    assert active_records, payload

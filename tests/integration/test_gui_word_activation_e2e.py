"""GUI + API end-to-end verification of the activated legacy Word model,
including confirmation that the Excel selection remains active and serving .xls.

The samples are part of the out-of-repo Govdocs1 corpus. Point
``MALGUARD_GOVDOCS_DIR`` at the corpus root instead of editing the default; the
module skips with an explicit reason when either sample is absent.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import (
    requires_external_corpus,
    requires_model_artifacts,
    selected_model,
)

GOVDOCS = Path(
    os.environ.get(
        "MALGUARD_GOVDOCS_DIR", r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB"
    )
)
DOC = GOVDOCS / "archives" / "doc_subset" / "000001.doc"
XLS = GOVDOCS / "extracted" / "xls__000030.xls"

pytestmark = [
    requires_model_artifacts,
    requires_external_corpus(str(DOC), str(XLS)),
]


def _wait_completed(client: TestClient, analysis_id: str):
    detail = None
    for _ in range(120):
        time.sleep(0.5)
        detail = client.get(f"/api/v1/analyze/{analysis_id}")
        if detail.status_code == 200 and detail.json().get("status") == "completed":
            return detail
    return detail


def test_gui_end_to_end_legacy_word_and_excel_coexistence(client: TestClient) -> None:
    with open(DOC, "rb") as fh:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("normal_word_sample.doc", fh,
                            "application/msword")},
        )
    assert response.status_code == 200, response.text
    analysis_id = response.json()["analysis_id"]
    detail = _wait_completed(client, analysis_id)
    assert detail is not None and detail.status_code == 200, "word analysis never completed"
    data = detail.json()
    expected_word, _ = selected_model("legacy_word")
    assert data["file_type"] == "legacy_office", data["file_type"]
    assert data["model_name"] == expected_word, data["model_name"]
    assert data["ml_prediction"] in (0, 1)
    assert data["ml_confidence"] is not None
    assert data["verdict"] in ("benign", "malicious")

    page = client.get(f"/dashboard/analysis/{analysis_id}")
    assert page.status_code == 200, page.status_code
    assert expected_word in page.text

    # Excel regression: a .xls upload must still use the Excel selection.
    with open(XLS, "rb") as fh:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("normal_excel_sample.xls", fh,
                            "application/vnd.ms-excel")},
        )
    assert response.status_code == 200, response.text
    excel_detail = _wait_completed(client, response.json()["analysis_id"])
    assert excel_detail is not None and excel_detail.status_code == 200
    excel_data = excel_detail.json()
    expected_excel, _ = selected_model("legacy_office")
    assert excel_data["model_name"] == expected_excel, excel_data["model_name"]
    excel_page = client.get(
        f"/dashboard/analysis/{response.json()['analysis_id']}"
    )
    assert excel_page.status_code == 200
    assert expected_excel in excel_page.text

    # Registry/API surfaces list both active models.
    models_page = client.get("/dashboard/models")
    assert models_page.status_code == 200
    word_api = client.get("/api/v1/models/legacy_word")
    assert word_api.status_code == 200
    word_models = word_api.json().get("models", [])
    active_word = [m for m in word_models
                   if m.get("name") == expected_word
                   and m.get("is_active") is True]
    assert active_word, word_api.json()
    excel_api = client.get("/api/v1/models/legacy_office")
    assert excel_api.status_code == 200
    excel_models = excel_api.json().get("models", [])
    active_excel = [m for m in excel_models
                    if m.get("name") == expected_excel
                    and m.get("is_active") is True]
    assert active_excel, excel_api.json()

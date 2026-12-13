"""Upload -> automatic route -> automatic winner -> disclosed analysis result.

No request in this workflow carries a route or algorithm choice; both are
backend decisions. The manifest and bootstrap are checked against the real
repository artifacts, never synthesised.
"""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from malguard.ml.verification import load_manifest
from tests.conftest import requires_model_artifacts
from malguard.ml.unified_matrix import PRIMARY_ALGORITHMS
from malguard.ml.model_selection import PRODUCTION_ROUTES


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "hello")
    return buf.getvalue()


@pytest.mark.parametrize(
    ("name", "data", "expected_route"),
    [
        ("sample.zip", _zip_bytes(), "archive"),
        ("sample.pdf", b"%PDF-1.4" + b"\x00" * 200, "pdf"),
        ("sample.exe", b"MZ" + b"\x00" * 200, "pe"),
    ],
)
def test_upload_auto_detects_route_without_any_selection_input(
    client: TestClient, name: str, data: bytes, expected_route: str
) -> None:
    # No route or algorithm field is sent: the backend decides both.
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (name, data, "application/octet-stream")},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["file_type"] == expected_route
    assert payload["analysis_id"]
    # The result names the model that actually produced it (or explicitly none);
    # it never asks the caller to choose one.
    assert "model_name" in payload
    assert "route" not in payload
    assert "algorithm" not in payload


@requires_model_artifacts
def test_bootstrap_reports_full_backend_derived_coverage(client: TestClient) -> None:
    payload = client.get("/api/v1/ui/bootstrap").json()
    caps = payload["capabilities"]
    assert len(caps["routes"]) == 20
    assert len(caps["matrix"]) == 60

    for family in PRIMARY_ALGORITHMS:
        row = caps["matrix_algorithms"][family]
        with_candidate = 20 if family == "XGBoost" else 18
        assert row["production_routes"] == 20
        assert row["technically_available_routes"] == with_candidate
        assert row["model_route_combinations"] == with_candidate

    # Exactly one automatic winner per production route, never "unavailable".
    winners = [r for r in caps["routes"] if r["selected_candidate"]]
    assert len(winners) == 20
    assert {r["route"] for r in winners} == set(PRODUCTION_ROUTES)
    assert all(r["selection_status"] in {"active", "degraded"} for r in winners)


@requires_model_artifacts
def test_manifest_proves_every_combination_executes() -> None:
    manifest = load_manifest()
    assert manifest is not None
    assert len(manifest.records) == 60
    assert {r.route for r in manifest.records} == set(PRODUCTION_ROUTES)
    assert {r.algorithm for r in manifest.records} == set(PRIMARY_ALGORITHMS)
    executable = [r for r in manifest.records if r.candidate_id]
    assert all(
        r.load_success and r.schema_match and r.inference_success
        for r in executable
    )
    # The only non-executable cells are the APK and PowerShell families with no
    # candidate.
    assert {
        (r.route, r.algorithm)
        for r in manifest.records
        if not r.candidate_id
    } == {
        ("apk", "Random Forest"),
        ("apk", "LightGBM"),
        ("powershell", "Random Forest"),
        ("powershell", "LightGBM"),
    }
    # Smoke evidence is execution proof only; the manifest never stores accuracy.
    assert all("accuracy" not in r.to_dict() for r in manifest.records)

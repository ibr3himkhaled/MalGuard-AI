from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models


class TestAnalysisWorkflow:
    def test_health_endpoint(self, client: TestClient) -> None:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "MalGuard AI"

    def test_upload_pe_file(self, client: TestClient, sample_pe_bytes: bytes) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.exe", sample_pe_bytes, "application/x-msdownload")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "pe"
        assert data["status"] in ("queued", "processing")

    def test_upload_pdf_file(self, client: TestClient, sample_pdf_bytes: bytes) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.pdf", sample_pdf_bytes, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "pdf"

    def test_upload_unsupported_returns_error(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.xyz", b"data", "application/octet-stream")},
        )
        assert response.status_code in (400, 422)

    def test_models_list_endpoint(self, client: TestClient) -> None:
        response = client.get("/api/v1/models/")
        assert response.status_code == 200
        assert "models" in response.json()

    def test_datasets_list_endpoint(self, client: TestClient) -> None:
        response = client.get("/api/v1/datasets/")
        assert response.status_code == 200
        assert "datasets" in response.json()

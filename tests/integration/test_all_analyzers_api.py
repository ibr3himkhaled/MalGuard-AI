from __future__ import annotations

import io
import zipfile

from fastapi.testclient import TestClient


class TestAllAnalyzersAPI:
    def test_upload_apk(self, client: TestClient) -> None:
        # An APK is a ZIP with an Android package structure; recognition reads
        # the central directory for AndroidManifest.xml (no extraction).
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("classes.dex", "dex")
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.apk", buf.getvalue(), "application/octet-stream")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "apk"
        assert data["status"] == "queued"

    def test_upload_generic_zip_named_apk_is_archive(self, client: TestClient) -> None:
        # A generic ZIP renamed .apk must not be routed to the APK model.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("payload.txt", "not an android package")
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("fake.apk", buf.getvalue(), "application/octet-stream")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "archive"

    def test_upload_script_ps1(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.ps1", b'Write-Host "hello"', "text/plain")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "script"

    def test_upload_script_bat(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.bat", b"@echo off\necho test", "text/plain")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "script"

    def test_upload_archive_zip(self, client: TestClient) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("test.txt", "hello")
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.zip", buf.getvalue(), "application/zip")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "archive"

    def test_get_analysis_returns_404(self, client: TestClient) -> None:
        response = client.get("/api/v1/analyze/nonexistent-id")
        assert response.status_code == 404

    def test_upload_invalid_extension(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("test.xyz", b"data", "application/octet-stream")},
        )
        assert response.status_code in (400, 422)

    def test_dashboard_index(self, client: TestClient) -> None:
        response = client.get("/dashboard")
        assert response.status_code == 200
        assert "MalGuard" in response.text

    def test_dashboard_upload_page(self, client: TestClient) -> None:
        # The console serves the upload page; the groups it offers come from the
        # bootstrap projection, which is where the server still owns the answer.
        assert client.get("/dashboard/upload").status_code == 200
        bootstrap = client.get("/api/v1/ui/bootstrap")
        assert bootstrap.status_code == 200
        body = bootstrap.json()
        # The groups the upload page offers are the capabilities the server
        # publishes, plus the size limit it will enforce.
        assert body["capabilities"], "the upload page has no formats to offer"
        assert body["max_upload_mb"] > 0
        assert body["extension_count"] > 0

    def test_dashboard_history(self, client: TestClient) -> None:
        assert client.get("/dashboard/analyses").status_code == 200
        history = client.get("/api/v1/analyze")
        assert history.status_code == 200
        assert "items" in history.json()

    def test_models_endpoint(self, client: TestClient) -> None:
        response = client.get("/api/v1/models/")
        assert response.status_code == 200
        assert "models" in response.json()

    def test_datasets_endpoint(self, client: TestClient) -> None:
        response = client.get("/api/v1/datasets/")
        assert response.status_code == 200
        data = response.json()
        assert "datasets" in data

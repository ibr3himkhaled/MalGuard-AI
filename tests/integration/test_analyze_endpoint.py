from __future__ import annotations

import io
import zipfile

from fastapi.testclient import TestClient


class TestAnalyzeEndpoint:
    def test_analyze_pe(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.exe", b"MZ" + b"\x00" * 200, "application/x-msdownload")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "pe"
        assert "analysis_id" in data
        assert "risk_score" in data
        assert "explanation" in data

    def test_analyze_pdf(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.pdf", b"%PDF-1.4" + b"\x00" * 200, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "pdf"

    def test_analyze_script(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.ps1", b'Write-Host "hello world"', "text/plain")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "script"

    def test_analyze_archive(self, client: TestClient) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("readme.txt", "hello")
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.zip", buf.getvalue(), "application/zip")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "archive"

    def test_analyze_invalid_file(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.xyz", b"data", "application/octet-stream")},
        )
        assert response.status_code in (400, 422)

    def test_analyze_apk(self, client: TestClient) -> None:
        # An APK is a ZIP carrying an Android package structure. A bare
        # PK local-file header is not one and is classified as an archive.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("classes.dex", "dex")
        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("test.apk", buf.getvalue(), "application/octet-stream")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["file_type"] == "apk"

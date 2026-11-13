"""End-to-end analysis flow readiness.

Verifies the real production flow from upload to final result -- detection,
capability resolution, production inference where an active model exists,
inactive candidate blocking, static fallback, risk coherence, persistence and
result honesty. Sampling of the live code path only; this is a focused contract
check, not a substitution for the unit and worker-protocol suites.

The module asserts against the *deployed* registry (an active universal model
and inactive PE candidates), so it is skipped on a clean checkout the same way
``test_pe_inference.py`` is. Where no model can answer, the assertions are about
the refusal, never about a fabricated number.
"""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from tests.conftest import (
    _build_minimal_pe,  # noqa: E402 - deterministic PE32 fixture
    requires_models,
    wait_for_analysis,
)

#: These assertions describe a deployment with a shipped registry.
pytestmark = requires_models


def _zip_bytes(*names: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in names:
            zf.writestr(name, "hello world")
    return buf.getvalue()


def _apk_bytes() -> bytes:
    """A minimal Android package: a ZIP with an ``AndroidManifest.xml``.

    Detection recognises an APK by that structure, not by the ``.apk`` name, so
    a bare ``PK`` local-file header would now be classified as a generic
    archive. Feature extraction degrades to a zero vector if androguard cannot
    parse the synthetic manifest, which is exactly what the routing test needs
    to pin: a *valid* APK still reaches the active production model.
    """
    return _zip_bytes("AndroidManifest.xml", "classes.dex")


def _upload(client: TestClient, name: str, payload: bytes) -> dict:
    """POST the file and wait for the terminal result payload."""
    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": (name, payload, "application/octet-stream")},
    )
    assert created.status_code == 200, created.text
    upload = created.json()
    assert upload["status"] == "queued"
    result = wait_for_analysis(client, upload["analysis_id"])
    assert result["status"] in ("completed", "failed")
    return result


class TestUploadAndDetectionSafety:
    """Phases 1-3 + 7: the upload is validated before anything is queued."""

    def test_a_supported_file_queues_then_completes(
        self, client: TestClient
    ) -> None:
        body = _zip_bytes("readme.txt")
        payload = _upload(client, "clean.zip", body)

        assert payload["status"] == "completed"
        assert payload["file_type"] == "archive"
        assert payload["file_name"] == "clean.zip"
        assert payload["sha256"]
        assert payload["file_size"] == len(body)
        assert payload["completed_at"]
        assert payload["explanation"]
        assert isinstance(payload["breakdown"], list)

    def test_unsupported_extensions_are_rejected_at_the_upload_gate(
        self, client: TestClient
    ) -> None:
        # ``.docx`` is a supported extension since OOXML analysis landed: a
        # bare ZIP named ``report.docx`` is *accepted* and honestly analysed as
        # an archive (see test_ooxml_validation.py), so the refused cases here
        # are the extensions the gate still refuses outright.
        for name, body in (
            ("sample.elf", b"\x7fELF" + b"\x00" * 64),
            ("report.doc", b"\xd0\xcf\x11\xe0legacy OLE bytes"),
            ("mystery.xyz", b"not a known type"),
        ):
            response = client.post(
                "/api/v1/analyze/upload",
                files={"file": (name, body, "application/octet-stream")},
            )
            assert response.status_code == 422, (name, response.text)
            assert response.json()["error"] == "file_type_not_supported"
            assert response.json()["detail"]

        # A rejected upload never creates an analysis row.
        assert analysis_store.count() == 0

    def test_an_oversized_upload_is_rejected_with_413(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "max_upload_size_mb", 1)
        big = b"\x00" * (2 * 1024 * 1024)
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("big.zip", big, "application/octet-stream")},
        )
        assert response.status_code == 413, response.text
        assert response.json()["error"] == "file_too_large"
        assert analysis_store.count() == 0

    def test_a_malformed_pe_completes_inconclusive_and_the_server_survives(
        self, client: TestClient
    ) -> None:
        # A PE-named file whose body cannot be parsed is a safe ``inconclusive``
        # with an explanation -- never a 500 and never a fabricated probability.
        result = _upload(client, "broken.exe", b"MZ" + b"\x00" * 2048)
        assert result["status"] == "completed"
        assert result["verdict"] == "inconclusive"
        assert result["ml_confidence"] is None
        assert result["model_name"] is None
        assert result["ml_error"], "a refusal reason must be preserved"

        # The same worker pipeline still serves the next upload.
        second = _upload(client, "after-exe.zip", _zip_bytes("ok.txt"))
        assert second["status"] == "completed"


class TestCapabilityAndMLSurface:
    """Phases 3-5: production inference where active, honest fallback elsewhere."""

    def test_archive_scored_static_only(self, client: TestClient) -> None:
        result = _upload(client, "clean.zip", _zip_bytes("readme.txt"))

        assert result["status"] == "completed"
        assert result["file_type"] == "archive"
        assert result["verdict"] == "inconclusive"
        assert result["ml_prediction"] is None
        assert result["ml_confidence"] is None
        assert result["model_name"] is None
        assert "archive" in result["ml_error"]
        assert result["is_scored"] is True
        assert "static analysis indicators only" in result["risk_score_basis"]

    def test_script_scored_static_only(self, client: TestClient) -> None:
        result = _upload(client, "drol.ps1", b'$x = Invoke-Expression "x"')

        assert result["status"] == "completed"
        assert result["file_type"] == "script"
        assert result["verdict"] == "inconclusive"
        assert result["ml_prediction"] is None
        assert "model_inactive" in result["ml_error"]
        assert result["is_scored"] is True

    def test_apk_scored_by_the_active_production_model(
        self, client: TestClient
    ) -> None:
        result = _upload(client, "sample.apk", _apk_bytes())

        assert result["status"] == "completed"
        assert result["file_type"] == "apk"
        assert result["ml_prediction"] in (0, 1)
        assert result["ml_confidence"] is not None
        assert 0.0 <= result["ml_confidence"] <= 1.0
        assert result["model_name"] == "xgboost"
        assert result["model_version"] == "1.0"
        assert result["schema_id"]
        assert result["verdict"] in ("malicious", "benign")
        assert result["is_scored"] is True
        assert result["risk_level"] in ("low", "medium", "high", "critical")

    def test_pdf_scored_by_the_active_production_model(
        self, client: TestClient
    ) -> None:
        result = _upload(client, "sample.pdf", b"%PDF-1.4" + b"\x00" * 200)

        assert result["status"] == "completed"
        assert result["file_type"] == "pdf"
        assert result["ml_prediction"] in (0, 1)
        # The dedicated pdf family serves PDF since the pdf pipeline split.
        assert result["model_name"] == "pdf_malware_candidate"
        assert result["ml_confidence"] is not None
        assert result["verdict"] in ("malicious", "benign")
        assert result["is_scored"] is True

    def test_inactive_pe_candidate_is_never_invoked(
        self, client: TestClient
    ) -> None:
        result = _upload(client, "realistic.exe", _build_minimal_pe())

        assert result["status"] == "completed"
        assert result["file_type"] == "pe"
        assert result["pe_subtype"] == "win32"
        # The candidate is experimental and inactive: it must not produce any
        # number, only a refusal that names it and its deployment state.
        assert result["verdict"] == "inconclusive"
        assert result["ml_prediction"] is None
        assert result["ml_confidence"] is None
        assert result["model_name"] is None
        assert "withheld" in result["ml_error"]
        assert "win32_candidate v0.1.0" in result["ml_error"]
        assert "is_active=false" in result["ml_error"]
        # Static analysis was still scored.
        assert result["is_scored"] is True
        assert "static analysis indicators only" in result["risk_score_basis"]

    def test_ml_state_is_internally_consistent(self, client: TestClient) -> None:
        """The verdict fields never mix a scored and an unscored prediction."""

        def _assert_consistent(result: dict) -> None:
            scored = result["ml_prediction"] is not None
            if scored:
                assert result["ml_confidence"] is not None
                assert result["model_name"]
                assert result["model_version"]
                assert result["schema_id"]
                assert result["verdict"] in ("malicious", "benign")
                assert result["ml_error"] is None
            else:
                assert result["ml_confidence"] is None
                assert result["model_name"] is None
                assert result["model_version"] is None
                assert result["schema_id"] is None
                assert result["verdict"] == "inconclusive"
                assert result["ml_error"], "a refusal must be recorded"

        _assert_consistent(_upload(client, "sample.apk", _apk_bytes()))
        _assert_consistent(_upload(client, "evil.ps1", b'Invoke-Expression "x"'))
        _assert_consistent(
            _upload(client, "broken.exe", b"MZ" + b"\x00" * 4096)
        )


class TestHistoryAndResultPresentation:
    """Phases 6-8: persistence and rendering must not invent state."""

    def test_history_exposes_detection_ml_status_and_timestamps(
        self, client: TestClient
    ) -> None:
        _upload(client, "sample.apk", _apk_bytes())
        _upload(client, "realistic.exe", _build_minimal_pe())

        history = client.get("/api/v1/analyze?page_size=10")
        assert history.status_code == 200, history.text
        page = history.json()
        names = {item["file_name"] for item in page["items"]}
        assert {"sample.apk", "realistic.exe"} <= names

        by_name = {item["file_name"]: item for item in page["items"]}
        apk = by_name["sample.apk"]
        assert apk["file_type"] == "apk"
        assert apk["status"] == "completed"
        assert apk["verdict"] in ("malicious", "benign")
        assert apk["risk_score"] is not None
        assert apk["ml_available"] is True
        assert apk["model_name"] == "xgboost"
        assert apk["started_at"] and apk["completed_at"]
        assert apk["detail_url"]

        pe = by_name["realistic.exe"]
        assert pe["file_type"] == "pe"
        assert pe["verdict"] == "inconclusive"
        assert pe["ml_available"] is False
        assert pe["model_name"] is None
        assert pe["ml_error"] and "withheld" in pe["ml_error"]

    def test_detail_pages_render_the_backend_state_without_fabrication(
        self, client: TestClient
    ) -> None:
        pe_result = _upload(client, "realistic.exe", _build_minimal_pe())
        apk_result = _upload(client, "sample.apk", _apk_bytes())

        pe_page = client.get(
            f"/dashboard/analysis/{pe_result['analysis_id']}"
        )
        assert pe_page.status_code == 200, pe_page.text
        assert "withheld" in pe_page.text
        assert "conclusive" in pe_page.text  # verdict is inconclusive
        # No fabricated probability: the page header only prints "Model score:"
        # when a confidence exists, and no ML verdict produces one here.
        assert "Model score:" not in pe_page.text
        assert "AI detected malware" not in pe_page.text

        apk_page = client.get(
            f"/dashboard/analysis/{apk_result['analysis_id']}"
        )
        assert apk_page.status_code == 200, apk_page.text
        assert "xgboost" in apk_page.text
        assert "Model score:" in apk_page.text
        assert "AI detected malware" not in apk_page.text

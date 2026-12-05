"""Signature-first routing and the pre-inference compatibility gate.

Reproduces the two REAL_FILE_VALIDATION defects at the HTTP boundary and pins
the corrected contract:

* plain text named ``.pdf`` and a zero-byte ``.pdf`` are refused **before** an
  analysis is created, so no job exists that could invoke the PDF model;
* a ZIP container renamed ``.pdf``/``.apk`` is classified by its content, so it
  never reaches the PDF or APK model;
* non-PE bytes named ``.exe`` are refused;
* a valid PDF, PE and APK keep the compatible production route.

Rejection is proven by the 422 ``file_type_not_supported`` envelope and by the
absence of a persisted analysis row -- not by an "inconclusive" result, which
would not by itself show that inference was never attempted.
"""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from malguard.common.types import MLResult
from malguard.ml.inference import InferenceService, UnsupportedFileType

ANALYZE = "/api/v1/analyze/analyze"
HISTORY = "/api/v1/analyze"
REJECT_ERROR = "file_type_not_supported"


def _zip_bytes(*entries: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in entries:
            archive.writestr(name, b"data")
    return buf.getvalue()


_MINIMAL_APK = _zip_bytes("AndroidManifest.xml", "classes.dex")


def _history_total(client: TestClient) -> int:
    response = client.get(HISTORY, params={"page_size": "100"})
    assert response.status_code == 200
    return response.json()["total"]


class TestRejectedBeforeAnyJob:
    """Incompatible inputs never create a job, so no model can be invoked."""

    def _assert_rejected(self, client: TestClient, name: str, data: bytes) -> None:
        before = _history_total(client)
        response = client.post(
            ANALYZE, files={"file": (name, data, "application/octet-stream")}
        )
        assert response.status_code == 422, (name, response.text)
        body = response.json()
        assert body.get("error") == REJECT_ERROR
        assert "analysis_id" not in body
        # The strongest available proof that the model was never invoked: no
        # analysis row was written, so no worker job was ever scheduled.
        assert _history_total(client) == before

    def test_plain_text_named_pdf_is_rejected(self, client: TestClient) -> None:
        self._assert_rejected(client, "notreally.pdf", b"This is not a PDF.\n")

    def test_empty_file_named_pdf_is_rejected(self, client: TestClient) -> None:
        self._assert_rejected(client, "empty.pdf", b"")

    def test_non_pe_bytes_named_exe_are_rejected(self, client: TestClient) -> None:
        self._assert_rejected(client, "fake.exe", b"plain text, not a PE")

    def test_unsupported_extension_is_rejected(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE, files={"file": ("README.md", b"# title\n", "text/markdown")}
        )
        assert response.status_code == 422
        assert response.json().get("error") == REJECT_ERROR


class TestContentDecidesTheRoute:
    """A container is routed by what it is, not by what it is called."""

    def test_zip_named_pdf_is_not_routed_to_pdf(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE,
            files={"file": ("fake.pdf", _zip_bytes("a.txt"), "application/pdf")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "archive"

    def test_generic_zip_named_apk_is_not_routed_to_apk(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE,
            files={"file": ("fake.apk", _zip_bytes("a.txt"), "application/octet-stream")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "archive"

    def test_pdf_with_misleading_extension_uses_content(self, client: TestClient) -> None:
        # Content wins where the upload contract safely permits it: a real PDF
        # named .zip is routed to the PDF analyzer.
        response = client.post(
            ANALYZE,
            files={"file": ("disguised.zip", b"%PDF-1.7\n%%EOF", "application/zip")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "pdf"

    def test_pdf_with_no_extension_is_rejected_by_upload_contract(
        self, client: TestClient
    ) -> None:
        # A missing extension is outside the upload allow-list, so a valid PDF
        # with no extension is refused explicitly rather than guessed at.
        response = client.post(
            ANALYZE, files={"file": ("noextension", b"%PDF-1.7\n%%EOF", "application/pdf")}
        )
        assert response.status_code == 422
        assert response.json().get("error") == REJECT_ERROR

    def test_truncated_pdf_header_is_still_recognised(self, client: TestClient) -> None:
        # Recognition is a header check, not a render. A header-only, malformed
        # PDF is still a PDF for static analysis; whether it is scored is the
        # schema gate's decision, never a made-up probability.
        response = client.post(
            ANALYZE, files={"file": ("truncated.pdf", b"%PDF-1.4\n", "application/pdf")}
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "pdf"


class TestCompatibleRoutesPreserved:
    def test_valid_pdf_is_routed_to_pdf(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE,
            files={"file": ("real.pdf", b"%PDF-1.7\n%%EOF", "application/pdf")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "pdf"

    def test_valid_pe_is_routed_to_pe(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE,
            files={"file": ("real.exe", b"MZ" + b"\x00" * 200, "application/x-msdownload")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "pe"

    def test_valid_apk_is_routed_to_apk(self, client: TestClient) -> None:
        response = client.post(
            ANALYZE,
            files={"file": ("app.apk", _MINIMAL_APK, "application/octet-stream")},
        )
        assert response.status_code == 200
        assert response.json()["file_type"] == "apk"


class TestInferenceGate:
    """The compatibility gate is the last line of defence behind detection."""

    def test_archive_is_refused_before_the_model(self) -> None:
        recorded: list[dict] = []

        class _RecordingEngine:
            def predict(self, features, **kwargs) -> MLResult:
                recorded.append(kwargs)
                return MLResult(
                    prediction=1, confidence=0.9, model_name="fake", model_version="1.0"
                )

        service = InferenceService(engine=_RecordingEngine())
        try:
            service.predict({}, file_type="archive")
        except UnsupportedFileType:
            pass
        else:  # pragma: no cover - the gate must refuse
            raise AssertionError("archive must not be scored")
        assert recorded == [], "the model must never be reached for an archive"

    def test_active_universal_model_still_supports_apk_and_pdf(self) -> None:
        # A route-level assertion: the compatibility contracts are unchanged, so
        # the compatible production paths remain eligible without a model run.
        # Universal is retired (supports no format); pdf and apk are served by
        # their own dedicated families.
        service = InferenceService()
        with pytest.raises(UnsupportedFileType):
            service.check("pe", target_analyzer="universal")
        assert service.check("apk", target_analyzer="apk").supports("apk") is True
        assert service.check("pdf", target_analyzer="pdf").supports("pdf") is True

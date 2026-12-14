"""Acceptance: generated Office documents through the real application flow.

Companion suite to ``scripts/ooxml_browser_acceptance.py`` (which drove the
browser-level run). The documents here are built with the installed Office
libraries — *generated_with_office_library* — or are deterministic labelled
structural shells — *synthetic_structural_fixture*. No real-world malware
claims are made about any of them; every analysis is static-only.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from malguard.api.analysis_store import analysis_store
from tests.conftest import (
    drain_in_flight_analyses,
    requires_model_artifacts,
    selected_model,
    wait_for_analysis,
)

SIDE_CAR = Path("experiments/exp-010-document-model/document_type_candidate.sidecar.json")


@pytest.fixture(autouse=True)
def _drain() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


def _upload_and_wait(
    client: TestClient, filename: str, data: bytes
) -> tuple[dict, dict]:
    created = client.post(
        "/api/v1/analyze/upload",
        files={"file": (filename, data, "application/octet-stream")},
    )
    assert created.status_code == 200, created.text
    submitted = created.json()
    return submitted, wait_for_analysis(client, submitted["analysis_id"])


def _generate_docx(tmp_path) -> bytes:
    pytest.importorskip("docx", reason="office generator library not installed")
    import docx

    document = docx.Document()
    document.add_paragraph("MalGuard AI acceptance sample document.")
    path = tmp_path / "mg-intro.docx"
    document.save(str(path))
    return path.read_bytes()


def _generate_xlsx(tmp_path) -> bytes:
    pytest.importorskip("openpyxl", reason="office generator library not installed")
    import openpyxl

    workbook = openpyxl.Workbook()
    workbook.active["A1"] = "MalGuard AI acceptance sample worksheet."
    path = tmp_path / "mg-sheet.xlsx"
    workbook.save(str(path))
    return path.read_bytes()


def _generate_pptx(tmp_path) -> bytes:
    pytest.importorskip("pptx", reason="office generator library not installed")
    from pptx import Presentation

    deck = Presentation()
    deck.slides.add_slide(deck.slide_layouts[1])
    path = tmp_path / "mg-deck.pptx"
    deck.save(str(path))
    return path.read_bytes()


@requires_model_artifacts
class TestGeneratedDocumentsDedicatedInference:
    """GEN: the generator-built standard documents, end to end.

    Since the dedicated Office candidates were activated, a generated document
    is scored by the one model registered for its structural subtype. DOCX and
    PPTX are scored, not withheld. DOCX is report-only (its held-out benign and
    malicious support are below the enforcement floor), so its stored prediction
    is 0 with the would-be verdict carried in the shadow field; the API exposes
    the scoring model and the score regardless.
    """

    def test_generated_docx_uses_the_dedicated_docx_candidate(
        self, client: TestClient, tmp_path
    ) -> None:
        data = _generate_docx(tmp_path)
        submitted, done = _upload_and_wait(client, "mg-intro.docx", data)
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        expected_name, expected_version = selected_model("docx_ooxml")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] == 0
        assert done["is_scored"] is True
        assert done["ml_error"] is None

    def test_generated_xlsx_uses_the_dedicated_xlsx_candidate(
        self, client: TestClient, tmp_path
    ) -> None:
        data = _generate_xlsx(tmp_path)
        submitted, done = _upload_and_wait(client, "mg-sheet.xlsx", data)
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        expected_name, expected_version = selected_model("xlsx_ooxml")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] == 0
        assert done["ml_error"] is None

    def test_generated_pptx_keeps_the_powerpoint_candidate(
        self, client: TestClient, tmp_path
    ) -> None:
        data = _generate_pptx(tmp_path)
        submitted, done = _upload_and_wait(client, "mg-deck.pptx", data)
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        assert done["model_name"] == "pptx_candidate"
        assert done["model_version"] == "0.6.0"
        assert done["ml_prediction"] == 0
        assert done["ml_error"] is None


class TestMacroFixtureIsObservationOnly:
    """FIX: the labelled structural DOCM shell -- VBA is an observation."""

    @requires_model_artifacts
    def test_macro_fixture_docm_counts_vba_once_and_stays_report_only(
        self, client: TestClient
    ) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0"?><Types><Override PartName="/word/document.xml" '
                'ContentType="application/vnd.ms-word.document.macroEnabled.12"/></Types>',
            )
            archive.writestr("word/document.xml", '<?xml version="1.0"?><w:document/>')
            archive.writestr(
                "word/vbaProject.bin",
                b"SYNTHETIC FIXTURE: inert vbaProject stand-in; never executed",
            )
        submitted, done = _upload_and_wait(client, "mg-fixture.docm", buffer.getvalue())
        assert submitted["file_type"] == "ooxml"
        assert done["status"] == "completed"
        # The static risk contract is unchanged by activation.
        assert done["risk_score"] == 12.0
        assert done["risk_level"] == "low"
        breakdown = done["breakdown"]
        assert [f["factor_name"] for f in breakdown] == ["Office Macro Project (VBA)"]
        assert breakdown[0]["severity"] == "medium"
        assert "not a verdict of malicious behaviour" in breakdown[0]["description"]
        # The dedicated DOCM candidate scored it. It is active in report-only
        # mode: the API publishes the model's actual (advisory) answer while
        # the enforcement-safe stored value stays visible and non-enforcing.
        expected_name, expected_version = selected_model("docm_ooxml")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] == 1
        assert done["ml_predicted_class"] == "malicious"
        assert done["ml_prediction_status"] == "advisory"
        assert done["ml_stored_prediction"] == 0
        assert done["ml_enforcement_eligible"] is False
        assert done["ml_error"] is None
        assert "report-only" in done["risk_score_basis"]


class TestNegativeControls:
    """NEG: disguise, emptiness, corruption and unsupported names."""

    def test_zip_renamed_docx_is_analyzed_as_an_archive(
        self, client: TestClient
    ) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("notes.txt", "plain contents\n")
        submitted, done = _upload_and_wait(client, "zip-renamed.docx", buf.getvalue())
        assert submitted["file_type"] == "archive"
        assert done["file_type"] == "archive"
        assert done["status"] == "completed"

    def test_empty_docx_is_refused_and_creates_no_analysis(
        self, client: TestClient
    ) -> None:
        before = analysis_store.count()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("empty.docx", b"", "application/octet-stream")},
        )
        assert response.status_code == 422, response.text
        assert analysis_store.count() == before, (
            "a refused upload must never create an analysis row"
        )

    def test_malformed_docx_is_analyzed_as_a_broken_archive_and_the_server_lives(
        self, client: TestClient
    ) -> None:
        submitted, done = _upload_and_wait(
            client, "malformed.docx", b"PK\x03\x04" + b"\xff" * 80
        )
        assert submitted["file_type"] == "archive"
        assert done["file_type"] == "archive"
        health = client.get("/api/v1/health")
        assert health.status_code in (200, 503)
        body = health.json()
        assert body["status"] in ("healthy", "degraded")
        assert all(c.get("ok") for name, c in body["checks"].items() if name != "model")

    def test_valid_docx_renamed_pdf_is_never_claimed_to_be_a_pdf(
        self, client: TestClient, tmp_path
    ) -> None:
        docx_bytes = _generate_docx(tmp_path)
        submitted, done = _upload_and_wait(client, "renamed.pdf", docx_bytes)
        assert submitted["file_type"] == "archive"
        assert done["file_type"] == "archive"

    def test_pdf_content_named_docx_stays_pdf(
        self, client: TestClient, sample_pdf_bytes: bytes
    ) -> None:
        submitted, done = _upload_and_wait(
            client, "pdf-renamed.docx", sample_pdf_bytes
        )
        assert submitted["file_type"] == "pdf"

    def test_unsupported_extension_is_refused_and_creates_no_analysis(
        self, client: TestClient
    ) -> None:
        before = analysis_store.count()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("mystery.xyz", b"plain text, unknown type\n")},
        )
        assert response.status_code == 422, response.text
        assert analysis_store.count() == before


class TestHonestPresentationAndCandidates:
    """HON: the detail page and the ML registry stay truthful."""

    @requires_model_artifacts
    def test_detail_page_renders_dedicated_model_attribution(
        self, client: TestClient, tmp_path
    ) -> None:
        data = _generate_docx(tmp_path)
        _submitted, done = _upload_and_wait(client, "mg-intro.docx", data)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        expected_name, expected_version = selected_model("docx_ooxml")
        assert "OOXML" in html
        assert f"{expected_name} v{expected_version}" in html
        # The model is experimental and report-only; the page must not present
        # its score as a confirmed verdict.
        assert "Confirmed malicious" not in html
        assert "No model verdict for this file." not in html

    def test_document_type_candidate_sidecar_is_still_inactive(self) -> None:
        assert SIDE_CAR.is_file(), "candidate sidecar must exist to be checked"
        payload = json.loads(SIDE_CAR.read_text(encoding="utf-8"))
        assert payload["name"] == "document_type_candidate"
        assert payload["version"] == "0.1.0"
        assert payload["is_active"] is False
        assert payload["experimental"] is True

    def test_the_universal_contract_refuses_ooxml_at_runtime(self) -> None:
        from malguard.ml.inference import InferenceService, UnsupportedFileType

        service = InferenceService()
        with pytest.raises(UnsupportedFileType) as refused:
            service.check("ooxml")
        assert "was not trained on 'ooxml' files" in str(refused.value)

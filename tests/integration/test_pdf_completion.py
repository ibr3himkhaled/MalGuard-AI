"""A fully analysed PDF reads Complete; a real gap still reads Incomplete.

The PDF path used to record the universal contract's PE-structural columns
(ac_num_certs, ac_parse_error, ac_self_signed, checksum, dll_chars, file_align,
image_base, machine, ...) as policy fills. Those names describe a Windows image
and no PDF can carry them, so a fully analysed PDF read "Analysis Incomplete"
with a reason listing columns it could never have produced -- the same wrong
schema the APK route had before it declared PE structure not applicable.

These tests drive the real pipeline end to end with a real PDF, so the claim is
about the artefact a user gets, not about the record builder in isolation.
"""

from __future__ import annotations

import io

from tests.conftest import wait_for_analysis

#: The PE-structural columns the old reason named. None of them can exist in a
#: PDF, so none of them may bound its completeness.
PE_ONLY_NAMES = {
    "ac_num_certs",
    "ac_parse_error",
    "ac_self_signed",
    "checksum",
    "dll_chars",
    "file_align",
    "image_base",
    "machine",
}


def _pdf_bytes(*, encrypted: bool = False) -> bytes:
    """A real one-page PDF, built by the same library the reports use."""
    from reportlab.lib import pdfencrypt
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    encrypt = (
        pdfencrypt.StandardEncryption("user", "owner", canPrint=0)
        if encrypted
        else None
    )
    pdf = canvas.Canvas(buffer, encrypt=encrypt)
    pdf.drawString(72, 720, "MalGuard completeness fixture")
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def _analyse(client, payload: bytes, name: str) -> dict:
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (name, payload, "application/pdf")},
    )
    assert response.status_code == 200, response.text
    return wait_for_analysis(client, response.json()["analysis_id"], timeout=60)


def test_a_fully_analysed_pdf_reads_complete(client) -> None:
    body = _analyse(client, _pdf_bytes(), "one-page.pdf")
    completion = body["completion"]

    assert completion["structural_validation"] == "validated"
    assert completion["static_extraction"] == "complete"
    # No fill bounds it, so there is no policy-fill reason to report.
    assert completion["static_extraction_reason"] is None
    assert completion["core_analysis"]["status"] == "complete"
    assert completion["core_analysis"]["label"] == "Analysis Complete"
    assert completion["core_analysis"]["incomplete_reasons"] == []


def test_the_pe_columns_are_not_applicable_rather_than_missing(client) -> None:
    from malguard.api.analysis_store import analysis_store

    body = _analyse(client, _pdf_bytes(), "columns.pdf")
    completion = body["completion"]
    record = analysis_store.get(body["analysis_id"]).extraction_provenance

    # The completion payload lists the first few names for display; the record is
    # the whole answer, so the full set is asserted there.
    not_applicable = set(record["not_applicable_names"])
    assert PE_ONLY_NAMES <= not_applicable, sorted(PE_ONLY_NAMES - not_applicable)
    # ... and none of them is recorded as a fill, which is what would bound it.
    assert not (PE_ONLY_NAMES & set(record["default_value_names"]))
    assert not (PE_ONLY_NAMES & set(record["contract_default_value_names"]))
    # The display line still reports them, separately from the reason.
    assert completion["static_extraction_not_applicable"]
    assert "checksum" not in (completion["static_extraction_reason"] or "")


def test_an_encrypted_pdf_is_still_fully_analysed(client) -> None:
    """Encryption is not an extraction gap: the bytes are all there to measure."""
    body = _analyse(client, _pdf_bytes(encrypted=True), "encrypted.pdf")
    completion = body["completion"]
    assert completion["static_extraction"] == "complete"
    assert completion["core_analysis"]["incomplete_reasons"] == []


def test_a_structurally_broken_pdf_still_reads_incomplete(client) -> None:
    """A genuine gap is not reclassified away: this one is a real defect."""
    body = _analyse(
        client,
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 9 0 R >>\nendobj\n%%EOF\n",
        "broken.pdf",
    )
    completion = body["completion"]
    assert completion["structural_validation"] == "invalid"
    assert completion["core_analysis"]["status"] == "partial"
    assert completion["core_analysis"]["label"] == "Analysis Incomplete"
    assert "structural_validation:invalid" in completion["core_analysis"]["incomplete_reasons"]


def test_a_genuine_fill_still_reads_incomplete() -> None:
    """The reclassification is narrow: a fill the PDF path really made still counts.

    Only the documented PE-structural names are not applicable. A fill outside
    that set is a measurement the extraction skipped, and it still bounds the
    record at partial -- otherwise this change would be a way to turn any gap
    into Complete.
    """
    from malguard.validation.extraction import build_extraction_record

    record = build_extraction_record(
        "pdf",
        {
            "file_size": 1024.0,
            "entropy": 7.1,
            "num_objects": 3,
            "some_pdf_feature_the_extractor_skipped": 0.0,
            "checksum": 0.0,
        },
        default_value_names=["some_pdf_feature_the_extractor_skipped"],
        not_applicable_names=["checksum"],
    )
    assert record.status.value == "partial"
    assert "checksum" in record.not_applicable_names
    assert "some_pdf_feature_the_extractor_skipped" in record.default_value_names

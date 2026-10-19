"""Regression: OOXML root-part confirmation must survive member ordering.

A library-generated XLSX (openpyxl) stores ``[Content_Types].xml`` last, while
Word-produced DOCX ordering differs -- the confirmation step must not depend on
where in the central directory the content-types entry sits. The original
implementation consumed the lower-cased name iterator in its first ``any`` and
then re-scanned the exhausted remainder for the root part, so valid workbooks
silently degraded into plain archives.

The fixtures are library-generated documents (``sample_origin:
generated_with_office_library``) plus deterministic hand-built shells
(``synthetic_structural_fixture``) -- nothing is executed, nothing real-world.
"""

from __future__ import annotations

import io
import zipfile

import pytest

#: openpyxl writes ``[Content_Types].xml`` as the final member, which is what
#: exposed the exhaustion defect -- keep the "last entry" shape of this fixture.
XLSX_LAST = ["docProps/app.xml", "xl/workbook.xml", "[Content_Types].xml"]
XLSX_FIRST = ["[Content_Types].xml", "docProps/app.xml", "xl/workbook.xml"]


def _zip_bytes(entry_names: list[str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in entry_names:
            archive.writestr(name, "content")
    return buffer.getvalue()


@pytest.mark.parametrize(
    "entry_names",
    (XLSX_LAST, XLSX_FIRST),
    ids=["content-types-last", "content-types-first"],
)
def test_structurally_valid_xlsx_is_ooxml_in_any_member_order(
    entry_names: list[str],
) -> None:
    from malguard.core.file_type_detector import file_type_detector

    verdict = file_type_detector.detect_from_bytes(
        _zip_bytes(entry_names), "sample.xlsx"
    )
    assert verdict.file_type == "ooxml", (
        "member ordering must not change classification: "
        f"{entry_names} classified as {verdict.file_type!r}"
    )


def test_a_library_generated_xlsx_is_recognized(tmp_path) -> None:
    openpyxl = pytest.importorskip(
        "openpyxl", reason="generator library not installed in this venv"
    )
    from malguard.core.file_type_detector import file_type_detector

    path = tmp_path / "generated.xlsx"
    workbook = openpyxl.Workbook()
    workbook.active["A1"] = "generated for acceptance"
    workbook.save(str(path))

    verdict = file_type_detector.detect_from_bytes(path.read_bytes(), path.name)
    assert verdict.file_type == "ooxml"

    from malguard.analyzers.ooxml.features import extract_ooxml_features

    features = extract_ooxml_features(path)
    assert features["ooxml_subtype"] == "xlsx"
    assert features["analysis_mode"] == "static_heuristic"
    assert features["has_vba_project"] is False


def test_a_library_generated_docx_is_recognized(tmp_path) -> None:
    pytest.importorskip("docx", reason="generator library not installed in this venv")
    import docx

    from malguard.core.file_type_detector import file_type_detector

    path = tmp_path / "generated.docx"
    document = docx.Document()
    document.add_paragraph("generated for acceptance")
    document.save(str(path))

    verdict = file_type_detector.detect_from_bytes(path.read_bytes(), path.name)
    assert verdict.file_type == "ooxml"

    from malguard.analyzers.ooxml.features import extract_ooxml_features

    features = extract_ooxml_features(path)
    assert features["ooxml_subtype"] == "docx"


def test_a_library_generated_pptx_is_recognized(tmp_path) -> None:
    pytest.importorskip("pptx", reason="generator library not installed in this venv")
    from pptx import Presentation

    from malguard.core.file_type_detector import file_type_detector

    path = tmp_path / "generated.pptx"
    deck = Presentation()
    deck.slides.add_slide(deck.slide_layouts[1])
    deck.save(str(path))

    verdict = file_type_detector.detect_from_bytes(path.read_bytes(), path.name)
    assert verdict.file_type == "ooxml"

    from malguard.analyzers.ooxml.features import extract_ooxml_features

    features = extract_ooxml_features(path)
    assert features["ooxml_subtype"] == "pptx"

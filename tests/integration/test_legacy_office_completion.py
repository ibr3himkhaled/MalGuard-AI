"""A real Word 97 document and Excel 97 workbook read Analysis Complete.

Both used to read ``structural_validation:indeterminate`` while a PowerPoint
document of the same family read Complete. The cause was in the shared
compound-file reader, not in the files: a stream below the 4 KiB mini-stream
cutoff was read through the regular allocation table, which returns nothing, so
the Word FIB and the workbook stream were reported as unreadable. PowerPoint
documents carry their stream above the cutoff, which is why only they passed.

The fixtures are real documents written by LibreOffice in the legacy formats.
"""

from __future__ import annotations

from pathlib import Path

from tests.conftest import wait_for_analysis

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "legacy_office"


def _analyse(client, path: Path, content_type: str) -> dict:
    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (path.name, path.read_bytes(), content_type)},
    )
    assert response.status_code == 200, response.text
    return wait_for_analysis(client, response.json()["analysis_id"], timeout=90)


def test_a_real_word_97_document_reads_complete(client) -> None:
    body = _analyse(client, FIXTURES / "note.doc", "application/msword")
    completion = body["completion"]

    assert completion["structural_validation"] == "validated"
    assert completion["static_extraction"] == "complete"
    assert completion["core_analysis"]["label"] == "Analysis Complete"
    assert completion["core_analysis"]["incomplete_reasons"] == []


def test_a_real_excel_97_workbook_reads_complete(client) -> None:
    body = _analyse(
        client, FIXTURES / "sheet.xls", "application/vnd.ms-excel"
    )
    completion = body["completion"]

    assert completion["structural_validation"] == "validated"
    assert completion["static_extraction"] == "complete"
    assert completion["core_analysis"]["label"] == "Analysis Complete"
    assert completion["core_analysis"]["incomplete_reasons"] == []

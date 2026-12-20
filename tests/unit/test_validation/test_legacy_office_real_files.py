"""Real Word 97 and Excel 97 files validate; the mini-stream is why they did not.

The compound-file reader walked the regular FAT from the entry's start sector,
which is where streams at or above the 4 KiB mini-stream cutoff live. A small
``WordDocument`` or ``Workbook`` stream is not stored there: its bytes sit in
64-byte mini sectors inside the root entry's own stream, addressed by a second
allocation table. Reading it through the regular FAT returned nothing, so both
families reported "the stream body could not be read" -- an indeterminate
structure for a perfectly good file. A PowerPoint document's stream is over the
cutoff, which is exactly why only PowerPoint read Complete.

The fixtures are real documents: one page of text saved as Word 97 and a small
sheet saved as Excel 97 by LibreOffice. Nothing is executed or converted here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.validation.result import StructuralStatus
from malguard.validation.legacy_office import validate_legacy_office_structure

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "legacy_office"
WORD = FIXTURES / "note.doc"
EXCEL = FIXTURES / "sheet.xls"


def _checks(result) -> dict[str, bool]:
    return {check.name: check.passed for check in result.checks}


def test_a_real_word_97_document_validates() -> None:
    result = validate_legacy_office_structure(WORD)

    assert result.status is StructuralStatus.VALIDATED, result.reason
    checks = _checks(result)
    assert checks["cfb_signature"] is True
    assert checks["legacy_subtype"] is True
    # The FIB, its variable arrays, the text range, the table stream and the
    # piece table are all read from the mini-stream.
    assert checks["word_document"] is True
    assert checks["word_fib"] is True
    assert checks["word_table_stream"] is True
    assert checks["word_clx"] is True


def test_a_real_excel_97_workbook_validates() -> None:
    result = validate_legacy_office_structure(EXCEL)

    assert result.status is StructuralStatus.VALIDATED, result.reason
    checks = _checks(result)
    assert checks["legacy_subtype"] is True
    assert checks["excel_workbook"] is True


def test_the_small_stream_is_read_through_the_mini_stream() -> None:
    """The stream body is the file's own bytes, not an empty read."""
    from malguard.analyzers.legacy_office.package import inspect_cfb_file
    from malguard.ml.powerpoint_features import _cfb_directory, _read_cfb_stream

    window = WORD.read_bytes()
    directory = _cfb_directory(window)
    assert directory is not None

    declared = directory[3][directory[0].index("worddocument")]
    body = _read_cfb_stream(window, directory, "worddocument")

    # Both families store this stream below the 4 KiB cutoff, which is the case
    # that used to return nothing.
    assert 0 < declared < 4096
    assert len(body) == declared
    # A Word 97 document body starts with its FIB magic.
    assert int.from_bytes(body[0:2], "little") == 0xA5EC
    # And the same inventory the analyzer uses sees it too.
    assert inspect_cfb_file(WORD) is not None


def test_a_truncated_word_document_is_not_validated(tmp_path: Path) -> None:
    """The fix must not turn an unreadable container into a pass."""
    truncated = tmp_path / "cut.doc"
    truncated.write_bytes(WORD.read_bytes()[:2048])

    result = validate_legacy_office_structure(truncated)
    assert result.status is not StructuralStatus.VALIDATED

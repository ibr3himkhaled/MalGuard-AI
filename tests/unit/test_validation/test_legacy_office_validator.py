"""Honesty tests for the legacy OLE Office structural validator.

The validator may only claim what a bounded, static inspection established:
a PowerPoint whose directory, Document stream and record headers were read is
``validated``; a demonstrated defect is ``invalid``; an inspection that could
not read the container is ``indeterminate`` -- never upgraded to either.

Record length anomalies and suspicious record types are *observations*, not
structural defects: a file that carries them is still validated, and the
counts are reported beside the passing check.
"""

from __future__ import annotations

import struct
from pathlib import Path

from malguard.validation.legacy_office import (
    content_coverage_gap,
    validate_legacy_office_structure,
)
from malguard.validation.result import StructuralStatus
from tests.conftest import build_legacy_office_cfb

_PPT_STREAM = "PowerPoint Document"


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.ppt"
    path.write_bytes(data)
    return path


def _entry_offset(raw: bytes, name: str) -> int:
    sector_size = 1 << int.from_bytes(raw[30:32], "little")
    directory_start = int.from_bytes(raw[48:52], "little")
    base = (directory_start + 1) * sector_size
    for slot in range(sector_size // 128):
        offset = base + slot * 128
        name_len = int.from_bytes(raw[offset + 64 : offset + 66], "little")
        if name_len > 2 and raw[offset : offset + name_len - 2].decode(
            "utf-16-le"
        ) == name:
            return offset
    raise AssertionError(f"no directory entry named {name!r}")


def _attach_stream(
    raw: bytes,
    name: str,
    body: bytes,
    *,
    start: int | None = None,
    declared_size: int | None = None,
) -> bytes:
    """Give a directory stream entry a real FAT-chain sector holding ``body``."""
    out = bytearray(raw)
    sector_size = 1 << int.from_bytes(out[30:32], "little")
    entry = _entry_offset(out, name)
    stream_id = (len(out) // sector_size - 1) if start is None else start
    if start is None:
        # The FAT sector's own id comes from the header DIFAT.
        fat_sector = int.from_bytes(out[76:80], "little")
        fat_offset = (fat_sector + 1) * sector_size + 4 * stream_id
        struct.pack_into("<I", out, fat_offset, 0xFFFFFFFE)
        out += body.ljust(sector_size, b"\x00")
    struct.pack_into("<I", out, entry + 116, stream_id)
    struct.pack_into(
        "<I", out, entry + 120, len(body) if declared_size is None else declared_size
    )
    return bytes(out)


def _record(rec_type: int, payload: bytes = b"\x00" * 8) -> bytes:
    return struct.pack("<HHI", 0, rec_type, len(payload)) + payload


def _valid_ppt() -> bytes:
    raw = build_legacy_office_cfb(
        ((_PPT_STREAM, 2), ("Current User", 1))
    )
    return _attach_stream(
        raw, _PPT_STREAM, _record(0x0FF0) + _record(0x1011)
    )


def test_valid_powerpoint_is_validated(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(_write(tmp_path, _valid_ppt()))

    assert result.status is StructuralStatus.VALIDATED
    assert result.complete is True
    assert [check.name for check in result.checks] == [
        "cfb_signature",
        "cfb_directory",
        "legacy_subtype",
        "powerpoint_document",
        "record_headers",
    ]
    assert all(check.passed for check in result.checks)
    # A validated structure is a completed inspection, not a coverage gap.
    assert content_coverage_gap(result) is None


def test_record_anomalies_and_suspicious_types_do_not_invalidate(
    tmp_path: Path,
) -> None:
    raw = build_legacy_office_cfb(((_PPT_STREAM, 2), ("Current User", 1)))
    body = struct.pack("<HHI", 0, 0x0FF5, 1 << 25)  # len far beyond the window
    result = validate_legacy_office_structure(
        _write(tmp_path, _attach_stream(raw, _PPT_STREAM, body))
    )

    assert result.status is StructuralStatus.VALIDATED
    evidence = next(
        check.evidence for check in result.checks if check.name == "record_headers"
    )
    assert "1 length anomalies" in evidence
    assert "1 suspicious type hit(s)" in evidence


def test_wrong_signature_is_a_demonstrated_defect(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(_write(tmp_path, b"not a CFB file"))

    assert result.status is StructuralStatus.INVALID
    assert [check.name for check in result.checks if not check.passed] == [
        "cfb_signature"
    ]
    assert result.checks[-1].evidence


def test_powerpoint_without_document_stream_is_invalid(tmp_path: Path) -> None:
    # "Current User" resolves the PowerPoint family, but the binary Document
    # stream is absent, so the record structure cannot exist.
    raw = build_legacy_office_cfb((("Current User", 1),))
    result = validate_legacy_office_structure(_write(tmp_path, raw))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["powerpoint_document"]


def test_empty_document_stream_is_invalid(tmp_path: Path) -> None:
    raw = build_legacy_office_cfb(((_PPT_STREAM, 2), ("Current User", 1)))
    result = validate_legacy_office_structure(_write(tmp_path, raw))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["powerpoint_document"]
    assert "empty" in failed[0].evidence


def test_non_record_body_is_invalid_when_fully_read(tmp_path: Path) -> None:
    raw = build_legacy_office_cfb(((_PPT_STREAM, 2), ("Current User", 1)))
    result = validate_legacy_office_structure(
        _write(tmp_path, _attach_stream(raw, _PPT_STREAM, b"\x00\x00\x00\x00"))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["record_headers"]


def test_unreadable_directory_is_indeterminate(tmp_path: Path) -> None:
    raw = bytearray(build_legacy_office_cfb(((_PPT_STREAM, 2),)))
    struct.pack_into("<I", raw, 48, 500)  # directory sector beyond the window
    result = validate_legacy_office_structure(_write(tmp_path, bytes(raw)))

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason
    gap = content_coverage_gap(result)
    assert gap is not None and "not fully verified" in gap


def test_unreadable_document_body_is_indeterminate(tmp_path: Path) -> None:
    raw = build_legacy_office_cfb(((_PPT_STREAM, 2), ("Current User", 1)))
    # Declares a body, but points the stream at a sector that does not exist.
    result = validate_legacy_office_structure(
        _write(tmp_path, _attach_stream(raw, _PPT_STREAM, b"\x00" * 8, start=99))
    )

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason is not None and "could not be read" in result.reason


def test_partially_read_document_stream_is_indeterminate(tmp_path: Path) -> None:
    """A bounded/truncated read is unverified even when the prefix parses."""
    raw = build_legacy_office_cfb(((_PPT_STREAM, 2), ("Current User", 1)))
    body = _record(0x0FF0) + _record(0x1011)
    result = validate_legacy_office_structure(
        _write(
            tmp_path,
            _attach_stream(raw, _PPT_STREAM, body, declared_size=1024),
        )
    )

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason is not None and "not read in full" in result.reason
    assert content_coverage_gap(result) is not None


def test_not_checked_structure_is_a_gap() -> None:
    assert content_coverage_gap({"status": "not_checked"}) is not None
    assert content_coverage_gap(None) is None


def test_demonstrated_defect_is_not_a_coverage_gap() -> None:
    assert content_coverage_gap({"status": "invalid"}) is None


def test_uninspected_vba_project_is_a_gap() -> None:
    gap = content_coverage_gap(
        {"status": "validated"},
        {
            "status": "failed",
            "errors": ["vba inspection incomplete: VBA parser library is unavailable"],
        },
    )

    assert gap is not None and "VBA project" in gap


def test_other_deobfuscation_failure_is_not_a_coverage_gap() -> None:
    assert (
        content_coverage_gap(
            {"status": "validated"},
            {"status": "failed", "errors": ["decoder timed out"]},
        )
        is None
    )


# ---------------------------------------------------------------------------
# Word: the CFB header alone is not a Word structure. The FIB and the piece
# table are the file's own claims about its text, so they are what is checked.
# ---------------------------------------------------------------------------

_WORD_STREAM = "WordDocument"
_WORD_TABLE = "1Table"


def _word_fib(
    *,
    magic: int = 0xA5EC,
    n_fib: int = 0x0101,
    fc_clx: int = 0,
    lcb_clx: int = 21,
) -> bytes:
    body = bytearray(310)
    struct.pack_into("<H", body, 0, magic)
    struct.pack_into("<H", body, 2, n_fib)
    struct.pack_into("<H", body, 10, 0x0200)  # fWhichTblStm -> 1Table
    struct.pack_into("<I", body, 24, 0)  # fcMin
    struct.pack_into("<I", body, 28, len(body))  # fcMac
    struct.pack_into("<H", body, 32, 0)  # csw
    struct.pack_into("<H", body, 34, 0)  # cslw
    struct.pack_into("<H", body, 36, 34)  # cbRgFcLcb
    struct.pack_into("<I", body, 38 + 33 * 8, fc_clx)
    struct.pack_into("<I", body, 38 + 33 * 8 + 4, lcb_clx)
    return bytes(body)


def _clx(token: int = 0x02) -> bytes:
    return bytes([token]) + struct.pack("<I", 16) + b"\x00" * 16


def _word_document(
    *,
    magic: int = 0xA5EC,
    n_fib: int = 0x0101,
    fc_clx: int = 0,
    lcb_clx: int = 21,
    table: bytes | None = None,
    table_entry: bool = True,
    declared_size: int | None = None,
) -> bytes:
    entries = [(_WORD_STREAM, 2)]
    if table_entry:
        entries.append((_WORD_TABLE, 2))
    raw = build_legacy_office_cfb(tuple(entries))
    raw = _attach_stream(
        raw,
        _WORD_STREAM,
        _word_fib(magic=magic, n_fib=n_fib, fc_clx=fc_clx, lcb_clx=lcb_clx),
        declared_size=declared_size,
    )
    if table_entry:
        raw = _attach_stream(raw, _WORD_TABLE, _clx() if table is None else table)
    return raw


def test_a_word_file_with_a_fib_and_piece_table_is_validated(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(_write(tmp_path, _word_document()))

    assert result.status is StructuralStatus.VALIDATED
    assert result.complete is True
    assert [check.name for check in result.checks] == [
        "cfb_signature",
        "cfb_directory",
        "legacy_subtype",
        "word_document",
        "word_fib",
        "word_fib_arrays",
        "word_text_range",
        "word_table_stream",
        "word_clx",
    ]
    assert all(check.passed for check in result.checks)
    assert content_coverage_gap(result) is None


def test_word_validation_accepts_the_shared_byte_snapshot(tmp_path: Path) -> None:
    """The worker passes ``data=``; the validator must not reject the kwarg."""
    raw = _word_document()

    via_file = validate_legacy_office_structure(_write(tmp_path, raw))
    via_data = validate_legacy_office_structure(
        tmp_path / "sample.doc", data=raw, context=None
    )

    assert via_file.status is via_data.status is StructuralStatus.VALIDATED


def test_word_without_the_selected_table_stream_is_invalid(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(table_entry=False))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["word_table_stream"]
    assert "1table" in failed[0].evidence


def test_word_with_a_bad_fib_magic_is_invalid(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(magic=0x0000))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["word_fib"]
    assert "wIdent" in failed[0].evidence


def test_word_clx_beyond_the_table_stream_is_invalid(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(fc_clx=1000))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["word_clx"]
    assert "outside" in failed[0].evidence


def test_word_clx_that_does_not_parse_is_invalid(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(table=_clx(token=0x03)))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["word_clx"]
    assert "does not parse" in failed[0].evidence


def test_pre_97_word_fib_is_indeterminate_not_guessed(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(n_fib=0x0065))
    )

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.reason is not None and "pre-97" in result.reason
    assert content_coverage_gap(result) is not None


def test_partially_read_word_document_is_indeterminate(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(
        _write(tmp_path, _word_document(declared_size=4096))
    )

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason is not None and "not read in full" in result.reason


def test_malformed_vba_inspection_is_a_gap() -> None:
    gap = content_coverage_gap(
        {"status": "validated"},
        {"status": "failed", "vba_inspection": "malformed"},
    )

    assert gap is not None and "unverified" in gap


def test_absent_vba_is_not_a_coverage_gap() -> None:
    assert (
        content_coverage_gap(
            {"status": "validated"},
            {"status": "not_detected", "vba_inspection": "absent"},
        )
        is None
    )


# ---------------------------------------------------------------------------
# Excel: the workbook stream is the workbook's own claim that it holds a
# workbook. Word and PowerPoint have always been checked this way; Excel was
# not, so a hollow stub stamped validated on the strength of its directory
# entry alone. These mirror the two Word/PowerPoint tests above.
# ---------------------------------------------------------------------------

_XLS_STREAM = "Workbook"


def _excel(entries: tuple[tuple[str, int], ...] = ((_XLS_STREAM, 2),)) -> bytes:
    return build_legacy_office_cfb(entries)


def test_a_file_with_no_workbook_stream_is_not_called_excel(tmp_path: Path) -> None:
    # "Book" and "Workbook" are the only names a BIFF workbook stream takes, so
    # a compound file without either has no Excel evidence at all: the family is
    # undetermined and the validator says so instead of guessing a subtype.
    raw = _excel((("SummaryInformation", 2),))
    result = validate_legacy_office_structure(_write(tmp_path, raw))

    assert result.status is StructuralStatus.INDETERMINATE
    assert "could not be determined" in (result.reason or "")


def test_empty_workbook_stream_is_invalid(tmp_path: Path) -> None:
    result = validate_legacy_office_structure(_write(tmp_path, _excel()))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["excel_workbook"]
    assert "empty" in failed[0].evidence


def test_a_workbook_stream_with_content_is_validated(tmp_path: Path) -> None:
    raw = _attach_stream(_excel(), _XLS_STREAM, b"\x09\x08\x10\x00" + b"\x00" * 12)
    result = validate_legacy_office_structure(_write(tmp_path, raw))

    assert result.status is StructuralStatus.VALIDATED
    assert all(check.passed for check in result.checks)

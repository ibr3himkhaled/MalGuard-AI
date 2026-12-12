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

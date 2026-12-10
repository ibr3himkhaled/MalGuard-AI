"""Honesty tests for the OOXML (OPC) structural validator.

The validator declares what bounded package inspection can establish: a
readable package whose declarations and main part verify is ``validated``;
a demonstrated structural defect is ``invalid``; an inspection that could
not see the whole package is ``indeterminate`` -- never silently upgraded.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from malguard.analyzers.ooxml.package import PackageSummary
from malguard.validation import ooxml as validator_module
from malguard.validation.ooxml import validate_ooxml_structure
from malguard.validation.result import StructuralStatus

_CT = "[Content_Types].xml"
_DOC_CT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _package(*, content_types: str | None) -> bytes:
    entries: dict[str, str] = {"word/document.xml": "<w:document/>"}
    if content_types is not None:
        entries[_CT] = content_types
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, text in entries.items():
            archive.writestr(name, f'<?xml version="1.0"?>{text}')
    return buf.getvalue()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.docx"
    path.write_bytes(data)
    return path


def test_minimal_word_package_is_validated(tmp_path: Path) -> None:
    data = _package(
        content_types=(
            f'<Types><Override PartName="/word/document.xml" '
            f'ContentType="{_DOC_CT}"/></Types>'
        )
    )
    result = validate_ooxml_structure(_write(tmp_path, data))

    assert result.status is StructuralStatus.VALIDATED
    assert result.complete is True
    names = {check.name for check in result.checks}
    assert {"package_readable", "content_types", "root_part", "member_paths"} <= names


def test_missing_content_types_is_a_demonstrated_defect(tmp_path: Path) -> None:
    result = validate_ooxml_structure(_write(tmp_path, _package(content_types=None)))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["content_types"]
    assert failed[0].evidence


def test_unreadable_container_is_invalid_not_indeterminate(tmp_path: Path) -> None:
    result = validate_ooxml_structure(_write(tmp_path, b"not an OPC package"))

    assert result.status is StructuralStatus.INVALID
    assert [check.name for check in result.checks if not check.passed] == [
        "package_readable"
    ]


def test_opc_container_without_a_known_family_is_indeterminate(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(_CT, '<?xml version="1.0"?><Types/>')
        archive.writestr("customxml/item1.xml", "<item/>")
    result = validate_ooxml_structure(_write(tmp_path, buf.getvalue()))

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert result.reason and "family" in result.reason


def test_truncated_inspection_is_never_validated(tmp_path: Path, monkeypatch) -> None:
    summary = PackageSummary(
        limits_truncated=True, truncated_reason="max_archive_entries"
    )
    monkeypatch.setattr(validator_module, "inspect_package", lambda _path: summary)

    result = validate_ooxml_structure(_write(tmp_path, b"ignored"))

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.complete is False
    assert "max_archive_entries" in (result.reason or "")


def test_macro_presence_is_recorded_as_a_passing_observation(
    tmp_path: Path,
) -> None:
    data = _package(
        content_types=(
            f'<Types><Override PartName="/word/document.xml" '
            f'ContentType="{_DOC_CT}"/></Types>'
        )
    )
    # Add a named VBA part: inspection counts it without opening it.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            for name in source.namelist():
                archive.writestr(name, source.read(name))
        archive.writestr("word/vbaProject.bin", b"inert fixture")
    result = validate_ooxml_structure(_write(tmp_path, buf.getvalue()))

    assert result.status is StructuralStatus.VALIDATED
    assert all(check.passed for check in result.checks)
    assert "macro_parts" in {check.name for check in result.checks}

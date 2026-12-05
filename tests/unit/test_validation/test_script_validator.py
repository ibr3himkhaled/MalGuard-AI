"""Structural validation for scripts: text in, honest states out."""

from __future__ import annotations

from pathlib import Path

from malguard.validation.result import StructuralStatus
from malguard.validation.script import validate_script_structure


def _validate(tmp_path: Path, body: bytes, name: str = "sample.ps1"):
    path = tmp_path / name
    path.write_bytes(body)
    return validate_script_structure(path)


def test_empty_script_is_invalid(tmp_path: Path) -> None:
    result = _validate(tmp_path, b"")

    assert result.status is StructuralStatus.INVALID
    assert result.downstream_eligible is False
    assert any(check.name == "non_empty" and not check.passed for check in result.checks)


def test_whitespace_only_script_is_invalid(tmp_path: Path) -> None:
    result = _validate(tmp_path, b" \r\n\t\r\n")

    assert result.status is StructuralStatus.INVALID
    assert any(check.name == "has_content" and not check.passed for check in result.checks)


def test_binary_upload_is_not_treated_as_text(tmp_path: Path) -> None:
    result = _validate(tmp_path, b"MZ\x90\x00\x03\x00\x00\x00\x00\x00binary")

    assert result.status is StructuralStatus.INVALID
    assert result.downstream_eligible is False
    assert any(
        check.name == "text_content" and not check.passed for check in result.checks
    )


def test_plain_text_script_is_validated(tmp_path: Path) -> None:
    result = _validate(tmp_path, b"Write-Output 'hello'\r\n")

    assert result.status is StructuralStatus.VALIDATED
    assert result.downstream_eligible is True


def test_utf16_bom_script_is_validated(tmp_path: Path) -> None:
    result = _validate(tmp_path, "Write-Output 'hello'\r\n".encode("utf-16"))

    assert result.status is StructuralStatus.VALIDATED


def test_unreadable_upload_is_indeterminate_not_validated(tmp_path: Path) -> None:
    result = validate_script_structure(tmp_path / "does-not-exist.ps1")

    assert result.status is StructuralStatus.INDETERMINATE
    assert result.downstream_eligible is False
    assert result.reason

"""VBA presence honesty for legacy OLE Office when the parser is absent.

``oletools`` is optional. Without it, an answer about macros may only come
from the compound file's own directory: a file that names no VBA project is
macro-free (a completed answer), while a file that names one but cannot be
parsed is reported as present *and* incomplete -- never as "no macros", and
never as an incomplete inspection merely because the library is missing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.analyzers.deobfuscation import run_static_deobfuscation, vba
from tests.conftest import build_legacy_office_cfb_fixture


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.ppt"
    path.write_bytes(data)
    return path


@pytest.fixture
def parser_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise() -> None:
        raise vba.VbaExtractionUnavailable("VBA parser library is unavailable")

    monkeypatch.setattr(vba, "_load_parser", _raise)


def test_macro_free_ole_file_is_a_completed_answer(
    tmp_path: Path, parser_unavailable: None
) -> None:
    path = _write(tmp_path, build_legacy_office_cfb_fixture("ppt"))

    extraction = vba.extract_legacy_office_vba(path)

    assert extraction.macros_present is False
    assert extraction.incomplete_reason is None
    assert extraction.streams == ()
    # The answer came from the directory, not from the missing parser.
    assert extraction.inspected is False


def test_present_but_unparsed_vba_project_is_incomplete(
    tmp_path: Path, parser_unavailable: None
) -> None:
    path = _write(tmp_path, build_legacy_office_cfb_fixture("ppt", vba=True))

    extraction = vba.extract_legacy_office_vba(path)

    assert extraction.macros_present is True
    assert extraction.incomplete_reason is not None
    assert "could not be inspected" in extraction.incomplete_reason


def test_unreadable_container_is_not_reported_as_macro_free(
    tmp_path: Path, parser_unavailable: None
) -> None:
    """An unknown container must re-raise, not claim the file has no macros."""
    path = _write(tmp_path, b"not a compound file")

    with pytest.raises(vba.VbaExtractionUnavailable) as raised:
        vba.extract_legacy_office_vba(path)

    assert raised.value.malformed is True


def test_engine_reports_absent_vba_explicitly(
    tmp_path: Path, parser_unavailable: None
) -> None:
    path = _write(tmp_path, build_legacy_office_cfb_fixture("doc"))

    result = run_static_deobfuscation(path, file_type="legacy_office")

    assert result is not None
    assert result["vba_inspection"] == "absent"
    assert any("absent" in warning for warning in result["warnings"])


def test_engine_reports_a_malformed_container_explicitly(
    tmp_path: Path, parser_unavailable: None
) -> None:
    path = _write(tmp_path, b"not a compound file")

    result = run_static_deobfuscation(path, file_type="legacy_office")

    assert result is not None
    assert result["vba_inspection"] == "malformed"
    assert result["status"] == "failed"

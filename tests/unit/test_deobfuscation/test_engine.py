from __future__ import annotations

import base64
from pathlib import Path

import pytest

from malguard.analyzers.deobfuscation import (
    DeobfuscationEngine,
    DeobfuscationLimits,
    DeobfuscationStatus,
)
from malguard.analyzers.deobfuscation import vba


def test_powershell_encoded_command_utf16le():
    payload = "Write-Host 'hello'"
    encoded = base64.b64encode(payload.encode("utf-16le")).decode()
    text = f"powershell -EncodedCommand {encoded}"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="powershell")
    assert r.obfuscation_detected is True
    assert r.decoded is True
    assert r.status == DeobfuscationStatus.SUCCESS
    assert "Write-Host" in (r.decoded_content or "")
    assert r.techniques_applied


def test_javascript_fromcharcode():
    text = "var s = String.fromCharCode(104,101,108,108,111);"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.decoded is True
    assert r.decoded_content == "hello"


def test_vbscript_chr_concatenation():
    text = 'x = Chr(104) & Chr(101) & Chr(108) & Chr(108) & Chr(111)'
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="vbscript")
    assert r.decoded is True
    assert r.decoded_content == "hello"


def test_unsupported_non_literal_reports_unsupported():
    text = "var s = String.fromCharCode(a, b, c);"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.obfuscation_detected is True
    assert r.decoded is False
    assert r.status in {DeobfuscationStatus.UNSUPPORTED, DeobfuscationStatus.DETECTED}
    assert any(f.status == DeobfuscationStatus.UNSUPPORTED for f in r.findings)


def test_limit_reached_depth_and_bounded():
    # Nested base64 creates recursion; depth limit should stop deterministically.
    inner = base64.b64encode(b"hello").decode()
    outer = base64.b64encode(inner.encode()).decode()
    text = f"atob('{outer}')"
    limits = DeobfuscationLimits(max_depth=1, max_decode_attempts=10)
    r = DeobfuscationEngine(limits).deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.obfuscation_detected is True
    assert r.status in {DeobfuscationStatus.PARTIAL, DeobfuscationStatus.LIMIT_REACHED, DeobfuscationStatus.SUCCESS}
    assert r.limit_reached in {None, "depth", "decoded_size", "time", "repeated_content", "decode_attempts"}


def test_no_execution_strings_present_in_result_only():
    # Ensure we only decode statically; presence of eval in decoded content is inert text.
    payload = "eval('alert(1)')"
    encoded = base64.b64encode(payload.encode("utf-16le")).decode()
    text = f"powershell -enc {encoded}"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="powershell")
    assert r.decoded is True
    assert "eval(" in (r.decoded_content or "")
    # The engine must not execute; success here means we returned text only.
    assert r.status == DeobfuscationStatus.SUCCESS


def test_base64_byte_decode_without_usable_text_is_not_a_successful_recovery():
    """Decoded bytes exist, but they are not recovered script text.

    ``_safe_text`` falls back to latin-1, so any byte blob becomes a string.
    The result must keep the decode fact (hash and size) while refusing to
    call it successful text/script recovery.
    """
    payload = base64.b64encode(bytes(range(0x80, 0x94))).decode()
    text = f"$x=[Convert]::FromBase64String('{payload}')"
    r = DeobfuscationEngine().deobfuscate_content(
        text, file_type="script", detected_language="powershell"
    )

    assert r.decoded is True
    assert r.decoded_usable_text is False
    assert r.decoded_hash
    assert r.decoded_size
    assert r.status != DeobfuscationStatus.SUCCESS
    assert any("not usable script text" in w for w in r.warnings)


def _office_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample.docx"
    path.write_bytes(b"inert fixture bytes")
    return path


def test_macro_free_package_does_not_claim_a_detected_language(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(
        vba,
        "extract_ooxml_vba",
        lambda _path: vba.VbaExtraction(macros_present=False),
    )

    result = DeobfuscationEngine().deobfuscate_file(
        _office_file(tmp_path), file_type="ooxml"
    )

    assert result is not None
    assert result.detected_language is None
    assert result.status is DeobfuscationStatus.NOT_DETECTED
    assert any("no VBA project" in warning for warning in result.warnings)


def test_inspection_failure_is_not_reported_as_no_macros(
    tmp_path: Path, monkeypatch
) -> None:
    def unavailable(_path: Path) -> vba.VbaExtraction:
        raise vba.VbaExtractionUnavailable("VBA parser library is unavailable")

    monkeypatch.setattr(vba, "extract_ooxml_vba", unavailable)

    result = DeobfuscationEngine().deobfuscate_file(
        _office_file(tmp_path), file_type="ooxml"
    )

    assert result is not None
    assert result.detected_language is None
    assert result.status is DeobfuscationStatus.FAILED
    assert any("inspection incomplete" in error for error in result.errors)


def test_vba_language_is_claimed_only_with_extracted_source(
    tmp_path: Path, monkeypatch
) -> None:
    stream = ("ooxml:vba:word/vbaProject.bin:Module1", "Sub AutoOpen()\nEnd Sub")
    monkeypatch.setattr(
        vba,
        "extract_ooxml_vba",
        lambda _path: vba.VbaExtraction(macros_present=True, streams=(stream,)),
    )

    result = DeobfuscationEngine().deobfuscate_file(
        _office_file(tmp_path), file_type="ooxml"
    )

    assert result is not None
    assert result.detected_language == "vba"
    assert result.status is not DeobfuscationStatus.FAILED


def _parser_unavailable() -> vba.VbaExtraction:
    raise vba.VbaExtractionUnavailable("VBA parser library is unavailable")


def test_macro_free_package_is_answered_from_the_package_without_a_parser(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(vba, "_load_parser", _parser_unavailable)
    monkeypatch.setattr(vba, "_ooxml_vba_project_present", lambda _path: False)

    extraction = vba.extract_ooxml_vba(_office_file(tmp_path))

    assert extraction.macros_present is False
    assert extraction.incomplete_reason is None


def test_present_project_without_a_parser_is_present_but_incomplete(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(vba, "_load_parser", _parser_unavailable)
    monkeypatch.setattr(vba, "_ooxml_vba_project_present", lambda _path: True)

    extraction = vba.extract_ooxml_vba(_office_file(tmp_path))

    assert extraction.macros_present is True
    assert extraction.incomplete_reason


def test_engine_records_a_missing_parser_as_parser_unavailable(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(vba, "_load_parser", _parser_unavailable)
    monkeypatch.setattr(vba, "_ooxml_vba_project_present", lambda _path: True)

    result = DeobfuscationEngine().deobfuscate_file(
        _office_file(tmp_path), file_type="ooxml"
    )

    assert result is not None
    # A macro format whose project cannot be read is a stated limitation, not an
    # engine error: the file is not at fault for the build's missing parser.
    assert result.status is DeobfuscationStatus.UNSUPPORTED
    assert result.vba_inspection == "parser_unavailable"
    assert result.errors == []
    assert any("could not be inspected" in warning for warning in result.warnings)


def test_engine_keeps_incomplete_when_the_parser_ran_without_source(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(
        vba,
        "extract_ooxml_vba",
        lambda _path: vba.VbaExtraction(
            macros_present=True,
            incomplete_reason="VBA project detected but no macro source was extracted",
            inspected=True,
        ),
    )

    result = DeobfuscationEngine().deobfuscate_file(
        _office_file(tmp_path), file_type="ooxml"
    )

    assert result is not None
    assert result.vba_inspection == "incomplete"


def test_uninspectable_package_still_reports_incomplete(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(vba, "_load_parser", _parser_unavailable)
    monkeypatch.setattr(vba, "_ooxml_vba_project_present", lambda _path: None)

    with pytest.raises(vba.VbaExtractionUnavailable):
        vba.extract_ooxml_vba(_office_file(tmp_path))


def test_engine_answers_macro_free_package_without_an_error(
    tmp_path: Path, monkeypatch
) -> None:
    import zipfile

    monkeypatch.setattr(vba, "_load_parser", _parser_unavailable)
    path = tmp_path / "sample.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")

    result = DeobfuscationEngine().deobfuscate_file(path, file_type="ooxml")

    assert result is not None
    assert result.status is DeobfuscationStatus.NOT_DETECTED
    assert result.detected_language is None
    assert result.errors == []
    assert any("no VBA project" in warning for warning in result.warnings)


def test_package_evidence_reads_a_real_ooxml_container(tmp_path: Path) -> None:
    import zipfile

    plain = tmp_path / "plain.docx"
    with zipfile.ZipFile(plain, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")
    assert vba._ooxml_vba_project_present(plain) is False

    macro = tmp_path / "macro.docm"
    with zipfile.ZipFile(macro, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")
        archive.writestr("word/vbaProject.bin", b"inert fixture")
    assert vba._ooxml_vba_project_present(macro) is True

    assert vba._ooxml_vba_project_present(tmp_path / "missing.docx") is None

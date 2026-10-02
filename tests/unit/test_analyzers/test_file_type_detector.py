from __future__ import annotations

from malguard.core.file_type_detector import file_type_detector


class TestFileTypeDetector:
    def test_detect_pe(self) -> None:
        result = file_type_detector.detect_from_bytes(b"MZ\x90\x00", "test.exe")
        assert result.file_type == "pe"
        assert result.valid is True

    def test_detect_pdf(self) -> None:
        result = file_type_detector.detect_from_bytes(b"%PDF-1.4", "test.pdf")
        assert result.file_type == "pdf"
        assert result.valid is True

    def test_detect_zip_archive(self) -> None:
        result = file_type_detector.detect_from_bytes(b"PK\x03\x04", "test.zip")
        assert result.file_type == "archive"
        assert result.valid is True

    def test_detect_script(self) -> None:
        result = file_type_detector.detect_from_bytes(b"", "test.ps1")
        assert result.file_type == "script"
        assert result.valid is True

    def test_detect_unknown(self) -> None:
        result = file_type_detector.detect_from_bytes(b"\x00\x01\x02\x03", "test.xyz")
        assert result.file_type == "unknown"
        assert result.valid is False

    def test_detect_apk(self) -> None:
        result = file_type_detector.detect_from_bytes(b"PK\x03\x04", "test.apk")
        assert result.file_type == "apk"
        assert result.valid is True

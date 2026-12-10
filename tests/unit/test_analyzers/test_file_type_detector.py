"""Signature-first file-type detection.

These tests lock in the fix for the REAL_FILE_VALIDATION defect: a filename
extension must never be the sole basis for routing a file to a model. Text
named ``.pdf`` and a zero-byte ``.pdf`` must not be classified as PDF, and a
generic ZIP renamed ``.apk`` must not be classified as an APK.
"""

from __future__ import annotations

import io
import zipfile

from malguard.core.file_type_detector import file_type_detector


def _zip_bytes(*entries: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in entries:
            archive.writestr(name, b"data")
    return buf.getvalue()


#: A minimal container that satisfies APK structural recognition: a ZIP with an
#: ``AndroidManifest.xml`` at the root. No DEX bytecode is present and nothing
#: is ever executed -- recognition reads the ZIP central directory only.
_MINIMAL_APK = _zip_bytes("AndroidManifest.xml", "classes.dex")


class TestDetectPE:
    def test_mz_header_is_pe(self) -> None:
        result = file_type_detector.detect_from_bytes(b"MZ\x90\x00", "test.exe")
        assert result.file_type == "pe"
        assert result.valid is True

    def test_non_pe_bytes_named_exe_are_refused(self) -> None:
        result = file_type_detector.detect_from_bytes(b"hello world", "fake.exe")
        assert result.file_type == "unknown"
        assert result.valid is False
        assert "MZ" in (result.error or "")

    def test_mz_content_with_misleading_pdf_extension_is_pe(self) -> None:
        result = file_type_detector.detect_from_bytes(b"MZ\x90\x00", "disguised.pdf")
        assert result.file_type == "pe"
        assert result.valid is True


class TestDetectPDF:
    def test_pdf_header_is_pdf(self) -> None:
        result = file_type_detector.detect_from_bytes(b"%PDF-1.4", "test.pdf")
        assert result.file_type == "pdf"
        assert result.valid is True

    def test_plain_text_named_pdf_is_refused(self) -> None:
        result = file_type_detector.detect_from_bytes(b"This is not a PDF.", "notreally.pdf")
        assert result.file_type == "unknown"
        assert result.valid is False
        assert "%PDF" in (result.error or "")

    def test_empty_file_named_pdf_is_refused(self) -> None:
        result = file_type_detector.detect_from_bytes(b"", "empty.pdf")
        assert result.file_type == "unknown"
        assert result.valid is False
        assert "empty" in (result.error or "").lower()

    def test_pdf_content_with_misleading_zip_extension_is_pdf(self) -> None:
        result = file_type_detector.detect_from_bytes(b"%PDF-1.7\n", "disguised.zip")
        assert result.file_type == "pdf"
        assert result.valid is True


class TestDetectArchive:
    def test_zip_container_named_pdf_is_archive_not_pdf(self) -> None:
        result = file_type_detector.detect_from_bytes(_zip_bytes("a.txt"), "fake.pdf")
        assert result.file_type == "archive"
        assert result.file_type != "pdf"
        assert result.valid is True

    def test_generic_zip_named_apk_is_archive_not_apk(self) -> None:
        result = file_type_detector.detect_from_bytes(_zip_bytes("a.txt", "b.txt"), "fake.apk")
        assert result.file_type == "archive"
        assert result.file_type != "apk"
        assert result.valid is True

    def test_zip_container_is_archive(self) -> None:
        result = file_type_detector.detect_from_bytes(_zip_bytes("a.txt"), "test.zip")
        assert result.file_type == "archive"
        assert result.valid is True

    def test_rar_and_gzip_signatures_are_archives(self) -> None:
        rar = file_type_detector.detect_from_bytes(b"Rar!\x1a\x07\x00", "x.rar")
        gzip = file_type_detector.detect_from_bytes(b"\x1f\x8b\x08\x00", "x.gz")
        assert rar.file_type == "archive"
        assert gzip.file_type == "archive"


class TestDetectAPK:
    def test_android_package_structure_is_apk(self) -> None:
        result = file_type_detector.detect_from_bytes(_MINIMAL_APK, "app.apk")
        assert result.file_type == "apk"
        assert result.valid is True

    def test_bare_zip_magic_named_apk_is_not_an_apk(self) -> None:
        # Four bytes of local-file-header magic with no central directory and no
        # AndroidManifest.xml is not an Android package.
        result = file_type_detector.detect_from_bytes(b"PK\x03\x04" + b"\x00" * 100, "test.apk")
        assert result.file_type == "archive"
        assert result.valid is True


class TestDetectScript:
    def test_script_extension_is_script(self) -> None:
        result = file_type_detector.detect_from_bytes(b'Write-Host "hi"', "test.ps1")
        assert result.file_type == "script"
        assert result.valid is True

    def test_empty_script_extension_still_script(self) -> None:
        # Preserved existing behavior: scripts have no offset-0 signature, so the
        # extension remains the contract for that family.
        result = file_type_detector.detect_from_bytes(b"", "test.ps1")
        assert result.file_type == "script"
        assert result.valid is True


class TestDetectUnknown:
    def test_unknown_binary_is_refused(self) -> None:
        result = file_type_detector.detect_from_bytes(b"\x00\x01\x02\x03\x04", "blob.bin")
        assert result.file_type == "unknown"
        assert result.valid is False

    def test_unsupported_text_extension_is_refused(self) -> None:
        result = file_type_detector.detect_from_bytes(b"# title\n", "README.md")
        assert result.file_type == "unknown"
        assert result.valid is False


class TestDetectPath:
    """The on-disk path is classified by the same policy as the bytes path."""

    def test_path_detection_matches_byte_detection(self, tmp_path) -> None:
        for name, data, expected in [
            ("real.pdf", b"%PDF-1.7\n", "pdf"),
            ("real.exe", b"MZ\x90\x00", "pe"),
            ("app.apk", _MINIMAL_APK, "apk"),
            ("fake.apk", _zip_bytes("a.txt"), "archive"),
            ("notreally.pdf", b"plain text", "unknown"),
            ("empty.pdf", b"", "unknown"),
        ]:
            path = tmp_path / name
            path.write_bytes(data)
            result = file_type_detector.detect(path)
            assert result.file_type == expected, name


class TestMachOSupportRemoved:
    """Mach-O static analysis was removed; it must be rejected as unsupported.

    A Mach-O magic (thin or fat) must be ``unknown`` whatever the extension,
    must not be routed to the PE analyzer, and must not produce a valid
    analysis. This locks the removal, not a feature toggle.
    """

    _THIN = b"\xcf\xfa\xed\xfe" + b"\x00" * 60  # MH_MAGIC_64 little-endian
    _FAT = b"\xca\xfe\xba\xbe" + b"\x00" * 60  # FAT_MAGIC big-endian

    def test_thin_macho_is_rejected(self) -> None:
        for name in ("sample.macho", "lib.dylib", "kernel.kext", "thing.bundle"):
            result = file_type_detector.detect_from_bytes(
                self._THIN + b"\x00" * 512, name
            )
            assert result.file_type == "unknown", name
            assert result.valid is False, name

    def test_fat_macho_is_rejected(self) -> None:
        result = file_type_detector.detect_from_bytes(
            self._FAT + b"\x00" * 512, "universal.macho"
        )
        assert result.file_type == "unknown"
        assert result.valid is False

    def test_macho_bytes_named_exe_are_not_routed_to_pe(self) -> None:
        result = file_type_detector.detect_from_bytes(
            self._THIN + b"\x00" * 512, "disguised.exe"
        )
        assert result.file_type != "pe"
        assert result.valid is False

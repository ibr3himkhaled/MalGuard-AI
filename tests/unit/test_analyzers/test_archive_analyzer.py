from __future__ import annotations

import zipfile
from pathlib import Path

from malguard.analyzers.archive.analyzer import ArchiveAnalyzer
from malguard.analyzers.archive.features import (
    SUSPICIOUS_ARCHIVE_EXTS,
    SUSPICIOUS_FILENAMES,
    extract_archive_features,
)
from malguard.common.constants import ARCHIVE_EXTENSIONS


class TestArchiveAnalyzer:
    def test_file_type(self) -> None:
        assert ArchiveAnalyzer().file_type == "archive"

    def test_supported_extensions(self) -> None:
        analyzer = ArchiveAnalyzer()
        assert ".zip" in analyzer.supported_extensions
        assert ".rar" in analyzer.supported_extensions
        assert analyzer.supported_extensions == ARCHIVE_EXTENSIONS


class TestArchiveFeatures:
    def test_suspicious_exts_populated(self) -> None:
        assert ".exe" in SUSPICIOUS_ARCHIVE_EXTS
        assert ".ps1" in SUSPICIOUS_ARCHIVE_EXTS
        assert len(SUSPICIOUS_ARCHIVE_EXTS) > 10

    def test_suspicious_filenames_populated(self) -> None:
        assert len(SUSPICIOUS_FILENAMES) > 5
        assert "password" in SUSPICIOUS_FILENAMES or "passwords" in SUSPICIOUS_FILENAMES

    def test_extract_empty_zip(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "empty.zip"
        # contextlib.suppress is not needed: closing an empty archive is the
        # whole point, and the unused `zf` binding was the only thing wrong.
        zipfile.ZipFile(zip_path, "w").close()
        features = extract_archive_features(zip_path)
        assert features["num_files"] == 0

    def test_extract_zip_with_files(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "test.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("document.txt", "hello world")
            zf.writestr("image.jpg", b"\xff\xd8\xff\xe0")
        features = extract_archive_features(zip_path)
        assert features["num_files"] == 2
        assert features["num_extensions_unique"] == 2

    def test_executable_and_script_flags_accumulate_independent_of_member_order(
        self, tmp_path: Path
    ) -> None:
        expected = {"has_executable": True, "has_script": True}
        for index, members in enumerate(
            (
                [("payload.exe", b"MZ"), ("launch.ps1", b"Write-Host")],
                [("launch.ps1", b"Write-Host"), ("payload.exe", b"MZ")],
            )
        ):
            archive = tmp_path / f"mixed-{index}.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                for name, payload in members:
                    zf.writestr(name, payload)

            features = extract_archive_features(archive)

            assert {key: features[key] for key in expected} == expected
            assert features["suspicious_file_count"] == 2

    def test_extract_zip_with_suspicious_file(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "suspicious.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("invoice.exe", b"MZ\x90\x00")
            zf.writestr("readme.txt", "hello")
        features = extract_archive_features(zip_path)
        assert features["has_executable"] is True
        assert features["suspicious_file_count"] >= 1

    def test_extract_zip_with_nested(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "nested.zip"
        nested_path = tmp_path / "inner.zip"
        with zipfile.ZipFile(nested_path, "w") as zf:
            zf.writestr("data.txt", "inner")
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.write(nested_path, "inner.zip")
        features = extract_archive_features(zip_path)
        assert features["nested_archive_depth"] >= 1

    def test_extract_zip_with_password_hint(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "password.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("passwords.txt", "admin:admin")
            zf.writestr("confidential.docx", "secret data")
        features = extract_archive_features(zip_path)
        assert features["has_suspicious_filename"] is True
        assert features["suspicious_filename_score"] > 0

    def test_extract_nonexistent(self) -> None:
        features = extract_archive_features(Path("/nonexistent/test.zip"))
        assert features["file_size"] == 0
        assert features["num_files"] == 0

    def test_compression_ratio_computed(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "ratio.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("large.txt", "A" * 10000)
        features = extract_archive_features(zip_path)
        assert features["compression_ratio"] > 1.0

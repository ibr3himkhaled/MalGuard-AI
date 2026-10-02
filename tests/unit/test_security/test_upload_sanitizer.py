from __future__ import annotations

import pytest

from malguard.core.exceptions import FileTooLarge, FileTypeNotSupported, PathTraversalDetected
from malguard.security.upload_sanitizer import (
    sanitize_upload,
    validate_file_extension,
    validate_filename_safe,
)


class TestUploadSanitizer:
    def test_valid_extension(self) -> None:
        ext = validate_file_extension("test.exe")
        assert ext == ".exe"

    def test_invalid_extension(self) -> None:
        with pytest.raises(FileTypeNotSupported):
            validate_file_extension("test.xyz")

    def test_path_traversal_detected(self) -> None:
        with pytest.raises(PathTraversalDetected):
            validate_filename_safe("../../etc/passwd")

    def test_safe_filename(self) -> None:
        assert validate_filename_safe("safe_file.exe") == "safe_file.exe"

    def test_sanitize_upload_valid(self) -> None:
        data = b"MZ" + b"\x00" * 100
        name, size, ext = sanitize_upload(data, "test.exe")
        assert name == "test.exe"
        assert size == len(data)
        assert ext == ".exe"

    def test_rejects_oversized(self) -> None:
        from config.settings import settings
        data = b"X" * (settings.max_upload_bytes + 1)
        with pytest.raises(FileTooLarge):
            sanitize_upload(data, "test.exe")

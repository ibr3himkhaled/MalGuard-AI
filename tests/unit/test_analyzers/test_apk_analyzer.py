from __future__ import annotations

from pathlib import Path

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.apk.features import DANGEROUS_PERMISSIONS, extract_apk_features
from malguard.common.constants import APK_EXTENSIONS


class TestAPKAnalyzer:
    def test_file_type(self) -> None:
        assert APKAnalyzer().file_type == "apk"

    def test_supported_extensions(self) -> None:
        analyzer = APKAnalyzer()
        assert ".apk" in analyzer.supported_extensions
        assert analyzer.supported_extensions == APK_EXTENSIONS

    def test_max_file_size(self) -> None:
        assert APKAnalyzer().max_file_size > 0


class TestAPKFeatures:
    def test_dangerous_permissions_populated(self) -> None:
        assert "android.permission.SEND_SMS" in DANGEROUS_PERMISSIONS
        assert "android.permission.CAMERA" in DANGEROUS_PERMISSIONS
        assert "android.permission.RECORD_AUDIO" in DANGEROUS_PERMISSIONS
        assert len(DANGEROUS_PERMISSIONS) > 20

    def test_extract_basic(self, tmp_path: Path) -> None:
        file_path = tmp_path / "test.apk"
        file_path.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
        features = extract_apk_features(file_path)
        assert features["file_size"] == 104
        assert "num_permissions" in features
        assert "dangerous_permissions" in features
        assert "num_activities" in features

    def test_extract_nonexistent(self) -> None:
        features = extract_apk_features(Path("/nonexistent/test.apk"))
        assert features["file_size"] == 0
        assert features["num_permissions"] == 0

    def test_analyzer_create(self) -> None:
        analyzer = APKAnalyzer()
        assert analyzer.file_type == "apk"

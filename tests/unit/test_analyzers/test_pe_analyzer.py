from __future__ import annotations

from pathlib import Path

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.features import (
    SUSPICIOUS_APIS,
    extract_pe_features,
)
from malguard.common.constants import PE_EXTENSIONS


class TestPEAnalyzer:
    def test_file_type(self) -> None:
        analyzer = PEAnalyzer()
        assert analyzer.file_type == "pe"

    def test_supported_extensions(self) -> None:
        analyzer = PEAnalyzer()
        assert ".exe" in analyzer.supported_extensions
        assert ".dll" in analyzer.supported_extensions
        assert analyzer.supported_extensions == PE_EXTENSIONS

    def test_max_file_size(self) -> None:
        analyzer = PEAnalyzer()
        assert analyzer.max_file_size > 0

    def test_suspicious_apis_populated(self) -> None:
        assert "CreateRemoteThread" in SUSPICIOUS_APIS
        assert "WinExec" in SUSPICIOUS_APIS
        assert "IsDebuggerPresent" in SUSPICIOUS_APIS
        assert len(SUSPICIOUS_APIS) > 20


class TestPEFeatureExtraction:
    def test_extract_basic_mz(self, sample_pe_bytes: bytes, tmp_path: Path) -> None:
        file_path = tmp_path / "test.exe"
        file_path.write_bytes(sample_pe_bytes)

        features = extract_pe_features(file_path)
        assert features["file_size"] == len(sample_pe_bytes)
        assert "entropy" in features
        assert "num_sections" in features
        assert "byte_histogram_0" in features

    def test_entropy_zero_for_empty(self) -> None:
        from malguard.analyzers.pe.features import _shannon_entropy
        assert _shannon_entropy(b"") == 0.0

    def test_entropy_max_for_uniform(self) -> None:
        from malguard.analyzers.pe.features import _shannon_entropy
        data = bytes(range(256)) * 100
        entropy = _shannon_entropy(data)
        assert abs(entropy - 8.0) < 0.1

    def test_byte_histogram_buckets(self, tmp_path: Path) -> None:
        file_path = tmp_path / "test.exe"
        file_path.write_bytes(bytes([0x00] * 100 + [0xFF] * 100))

        features = extract_pe_features(file_path)
        for i in range(16):
            assert f"byte_histogram_{i}" in features

    def test_extract_nonexistent_file(self) -> None:
        features = extract_pe_features(Path("/nonexistent/file.exe"))
        assert features["file_size"] == 0

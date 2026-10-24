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


class TestPEByteStatisticsValueIdentity:
    """M16: the single-pass byte statistics must equal the scanned originals.

    The reference implementations inside the tests are the *pre-change*
    arithmetic (``bytes.count`` per byte value; a per-byte Python loop for the
    histogram). The production functions must be bit-identical to them so no
    feature value consuming the risk engine moves by even one ulp.
    """

    @staticmethod
    def _reference_entropy(data: bytes) -> float:
        import math

        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = data.count(x) / len(data)
            if p_x > 0:
                entropy += -p_x * math.log2(p_x)
        return entropy

    @staticmethod
    def _reference_histogram(data: bytes, buckets: int = 16) -> list[float]:
        if not data:
            return [0.0] * buckets
        hist = [0.0] * buckets
        bucket_size = 256 // buckets
        for byte in data:
            idx = byte // bucket_size
            if idx >= buckets:
                idx = buckets - 1
            hist[idx] += 1
        total = len(data)
        return [round((count / total) * 100, 4) for count in hist]

    def test_entropy_matches_reference_exactly(self) -> None:
        import random

        rng = random.Random(1234)
        data = bytes(rng.randrange(256) for _ in range(4096))
        from malguard.analyzers.pe.features import _shannon_entropy

        assert _shannon_entropy(data) == self._reference_entropy(data)

    def test_histogram_matches_reference_exactly(self) -> None:
        import random

        rng = random.Random(4321)
        data = bytes(rng.randrange(256) for _ in range(4096))
        from malguard.analyzers.pe.features import _compute_byte_histogram

        assert _compute_byte_histogram(data) == self._reference_histogram(data)

    def test_one_pass_serves_entropy_and_histogram_identically(self) -> None:
        """The combined path equals both standalone helpers on the same bytes."""
        import random

        rng = random.Random(9)
        data = bytes(rng.randrange(256) for _ in range(8192))
        from malguard.analyzers.pe.features import (
            _compute_byte_histogram,
            _entropy_and_histogram,
            _shannon_entropy,
        )

        entropy, hist = _entropy_and_histogram(data)
        assert entropy == _shannon_entropy(data)
        assert hist == _compute_byte_histogram(data)
        assert abs(sum(hist) - 100.0) < 0.01  # percentages of the whole file

    def test_histogram_bucket_boundaries(self) -> None:
        """Bucket 0 owns 0x00-0x0F, bucket 15 owns 0xF0-0xFF; none spill."""
        from malguard.analyzers.pe.features import _compute_byte_histogram

        data = bytes(range(0x00, 0x10)) * 7 + bytes(range(0xF0, 0x100)) * 3
        hist = _compute_byte_histogram(data)
        assert hist[0] == 100 * (16 * 7) / (16 * 7 + 16 * 3)
        assert hist[15] == 100 * (16 * 3) / (16 * 7 + 16 * 3)
        for idx in range(1, 15):
            assert hist[idx] == 0.0

    def test_empty_and_single_byte_buffers(self) -> None:
        from malguard.analyzers.pe.features import (
            _compute_byte_histogram,
            _entropy_and_histogram,
            _shannon_entropy,
        )

        assert _shannon_entropy(b"") == 0.0
        assert _shannon_entropy(b"\x07") == 0.0  # zero variance: one symbol
        assert _compute_byte_histogram(b"") == [0.0] * 16
        entropy, hist = _entropy_and_histogram(b"")
        assert entropy == 0.0 and hist == [0.0] * 16
        entropy, hist = _entropy_and_histogram(b"\x07" * 5)
        assert entropy == 0.0 and hist[0] == 100.0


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

    def test_production_path_matches_helpers_on_a_real_image(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """The single-pass production path equals the helpers on the same file.

        ``extract_pe_features`` derives the file entropy and histogram from the
        one shared count pass; this pins that the emitted features are exactly
        what the standalone helpers return for the same bytes, so the risk
        engine never sees two views of one file.
        """
        from malguard.analyzers.pe.features import (
            _compute_byte_histogram,
            _shannon_entropy,
        )

        file_path = tmp_path / "image.exe"
        file_path.write_bytes(realistic_pe_bytes)
        features = extract_pe_features(file_path)

        data = file_path.read_bytes()
        assert features["entropy"] == round(_shannon_entropy(data), 4)
        expected_hist = _compute_byte_histogram(data)
        for i in range(16):
            assert features[f"byte_histogram_{i}"] == expected_hist[i]

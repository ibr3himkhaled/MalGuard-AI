from __future__ import annotations

from pathlib import Path

import pytest

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.features import (
    SUSPICIOUS_APIS,
    extract_pe_features,
)
from malguard.analyzers.pe.raw_record import (
    PEFeatureExtractionError,
    extract_pe_contract_features,
)
from malguard.common.constants import PE_EXTENSIONS
from malguard.common.types import FeatureVector
from malguard.ml.pe_schema import FEATURE_NAMES as PE_CONTRACT_NAMES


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


class TestSharedExtractionContext:
    """M17: the once-read shared context must be output-identical read-cheap.

    The pre-context pipeline read the input file once per extraction layer
    (LIEF path-parse + byte statistics + the EMBER2024 layer + the contract
    layer, which also reopened it for Authenticode: 3 ``read_bytes`` and 1
    binary open per analysis in instrumented runs). The context reads the
    file exactly once. Every test here proves either that the features are
    exactly the same, or that the reads actually disappeared -- never that a
    wrapper was merely bypassed.
    """

    @pytest.fixture
    def large_pe_bytes(self, realistic_pe_bytes: bytes) -> bytes:
        """The minimal PE with a 1 MB overlay, representative of real files."""
        return realistic_pe_bytes + bytes(range(256)) * 4096

    def _write(self, tmp_path: Path, name: str, data: bytes) -> Path:
        target = tmp_path / name
        target.write_bytes(data)
        return target

    # --- A. extraction parity ------------------------------------------------

    @pytest.mark.parametrize(
        "fixture_bytes_name",
        ["realistic_pe_bytes", "large_pe_bytes"],
    )
    def test_context_output_is_exactly_the_layer_composition(
        self,
        request: pytest.FixtureRequest,
        fixture_bytes_name: str,
        tmp_path: Path,
    ) -> None:
        """Analyzer-with-context == the independent layer composition.

        The reference is the documented pre-context precedence evaluated by
        hand, each layer reading the file itself: static indicators, then the
        EMBER2024 universal layer, then the PE contract (which overwrites the
        shared names from its own extractor). This is exactly what
        ``PEAnalyzer.extract_features`` did before the context existed. Exact
        equality -- floats included -- is required; every one of these values
        is a deterministic function of the file bytes.
        """
        from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
        from malguard.ml.universal_features import (
            extract_universal_features_from_path,
        )

        fixture_bytes = request.getfixturevalue(fixture_bytes_name)
        path = self._write(tmp_path, f"{fixture_bytes_name}.bin", fixture_bytes)

        reference: FeatureVector = dict(extract_pe_features(path))
        reference.update(extract_universal_features_from_path(path))
        row, zero_filled, _raw = extract_pe_contract_features(path, PE_FEATURE_NAMES)
        reference.update(zip(PE_FEATURE_NAMES, row))

        features = PEAnalyzer().extract_features(path)
        assert features == reference
        # and the contract genuinely contributes (the vector is not degenerate)
        assert "cc_RELOCS_STRIPPED" in features

    def test_pe_layer_with_context_equals_legacy_path_parse(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """LIEF-from-shared-bytes yields the exact same indicators as LIEF-from-path.

        The static-indicator layer parses with LIEF; byte parsing must be
        value-identical to the path parse, including the M16 entropy and
        histogram floats and the per-section entropies.
        """
        path = self._write(tmp_path, "parity.exe", realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)

        legacy = extract_pe_features(path)
        shared = extract_pe_features(path, context=context)
        assert shared == legacy
        assert shared["entropy"] == legacy["entropy"] != 0.0
        assert shared["byte_histogram_0"] == legacy["byte_histogram_0"]

    # --- B. read reuse -------------------------------------------------------

    def test_analyzer_reads_the_file_exactly_once(
        self, large_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One production analysis = one read of the file and nothing else.

        Counts are of the underlying operations: ``Path.read_bytes`` calls and
        binary ``open()``s of the input. Before the context this was 3 reads
        plus 1 binary open (Authenticode) per analysis in instrumented runs.
        """
        import builtins
        import pathlib

        path = self._write(tmp_path, "single-read.exe", large_pe_bytes)
        counts = {"read_bytes": 0, "binary_open": 0}
        real_read = pathlib.Path.read_bytes
        real_open = builtins.open

        def counting_read(self, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == path.resolve():
                counts["binary_open"] += 1
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(pathlib.Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)

        features = PEAnalyzer().extract_features(path)

        assert features  # a full extraction happened, not a fallback
        assert "cc_RELOCS_STRIPPED" in features
        assert counts["read_bytes"] == 1, counts
        assert counts["binary_open"] == 0, counts

    def test_contract_layer_explicitly_uses_the_shared_bytes(
        self, large_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``extract_pe_contract_features(data=...)`` must not touch the file.

        The contract layer feeds its ``pefile`` parse from the given snapshot
        and Authenticode reads from an in-memory stream. (``pefile.PE`` itself
        cannot be safely counted: replacing the class identity perturbs the
        extraction -- established during M17's instrumentation bisect -- so
        the *reads that feed it* are what is asserted here.)
        """
        import builtins
        import pathlib

        path = self._write(tmp_path, "contract-shared.exe", large_pe_bytes)
        data = path.read_bytes()
        counts = {"read_bytes": 0, "binary_open": 0}
        real_read = pathlib.Path.read_bytes
        real_open = builtins.open

        def counting_read(self, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == path.resolve():
                counts["binary_open"] += 1
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(pathlib.Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)
        try:
            row, zero_filled, raw = extract_pe_contract_features(
                path, PE_CONTRACT_NAMES, data=data
            )
        finally:
            assert counts["read_bytes"] == 0, counts
            assert counts["binary_open"] == 0, counts
        assert row and len(row) == 373
        assert raw["general"]["size"] == len(data)

    # --- C. parse reuse ------------------------------------------------------

    def test_static_layer_parses_the_snapshot_exactly_once(
        self, large_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One LIEF parse from the shared bytes per static-layer call.

        ``lief.PE.parse`` is patched only around :func:`extract_pe_features`
        here -- this layer does not use any other PE parser, so the counting
        wrapper cannot perturb third-party parse internals the way it did the
        full analyzer in the M17 bisect.
        """
        import lief

        path = self._write(tmp_path, "single-parse.exe", large_pe_bytes)
        context = PEExtractionContext.from_file(path)
        calls: list[tuple] = []
        real_parse = lief.PE.parse
        monkeypatch.setattr(
            lief.PE,
            "parse",
            lambda obj, *a, **kw: calls.append((type(obj),)) or real_parse(obj, *a, **kw),
        )

        features = extract_pe_features(path, context=context)

        assert features["num_sections"] >= 1
        byte_parsed = [c for c in calls if c[0] is bytes]
        assert len(byte_parsed) == 1, calls

    # --- D. failure handling -------------------------------------------------

    def test_missing_file_returns_the_legacy_partial_vector(
        self, tmp_path: Path
    ) -> None:
        """Missing input: static defaults, no universal keys, no contract keys."""
        path = tmp_path / "gone.exe"
        features = PEAnalyzer().extract_features(path)
        assert features["file_size"] == 0
        assert features["entropy"] == 0.0
        assert "cc_RELOCS_STRIPPED" not in features
        assert len(features) == 30  # the static layer's default set only

    def test_truncated_and_broken_pe_handled_without_invention(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Malformed input: measured where parseable, refused where not.

        Two truncation grades, both honest:
        - half the file: LIEF and pefile still parse the remaining structure
          (lief logs a padding warning and continues), so the emitted vector
          must still be *exactly* the legacy layer composition -- a real
          measurement of the real bytes, never a fabricated one;
        - a 64-byte stub (a partial DOS header): the contract layer's own
          classification raises ``PEFeatureExtractionError``, and the analyzer
          emits the static defaults plus nothing invented.
        """
        from malguard.ml.universal_features import extract_universal_features_from_path

        half_path = self._write(
            tmp_path, "half.exe", realistic_pe_bytes[: len(realistic_pe_bytes) // 2]
        )
        reference: FeatureVector = dict(extract_pe_features(half_path))
        reference.update(extract_universal_features_from_path(half_path))
        row, _zero, _raw = extract_pe_contract_features(half_path, PE_CONTRACT_NAMES)
        reference.update(zip(PE_CONTRACT_NAMES, row))
        features = PEAnalyzer().extract_features(half_path)
        assert features == reference
        assert "cc_RELOCS_STRIPPED" in features  # the structure was measurable

        stub_path = self._write(tmp_path, "stub.exe", realistic_pe_bytes[:64])
        with pytest.raises(PEFeatureExtractionError):
            extract_pe_contract_features(stub_path, PE_CONTRACT_NAMES)
        stub_features = PEAnalyzer().extract_features(stub_path)
        assert "cc_RELOCS_STRIPPED" not in stub_features

    def test_unreadable_file_propagates_read_errors_as_before(
        self, large_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An existing but unreadable file raises OSError, exactly as before.

        The raw ``read_bytes`` OSError from the static layer historically
        propagated out of ``extract_features``; the context's single read
        failing must not swallow or reclassify that.
        """
        import pathlib

        path = self._write(tmp_path, "locked.exe", large_pe_bytes)

        def failing_read(self, *args, **kwargs):
            raise PermissionError(13, "access denied")

        monkeypatch.setattr(pathlib.Path, "read_bytes", failing_read)
        with pytest.raises(PermissionError):
            PEAnalyzer().extract_features(path)

    def test_non_pe_garbage_cannot_produce_contract_columns(
        self, tmp_path: Path
    ) -> None:
        """Bytes with an MZ magic but no valid PE structure stay partial."""
        path = self._write(tmp_path, "garbage.exe", b"MZ" + b"\xCC" * 300)
        features = PEAnalyzer().extract_features(path)
        assert "cc_RELOCS_STRIPPED" not in features
        assert features["file_size"] > 0

    # --- E. repeated and concurrent analyses ---------------------------------

    def test_repeated_analyses_do_not_share_bytes(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Two files, two contexts, no stale snapshot from the first."""
        from malguard.ml.universal_features import extract_universal_features_from_path

        file_a = self._write(tmp_path, "a.bin", realistic_pe_bytes)
        # same image with different trailing content: a different real file,
        # so every layer (including the byte statistics) must re-measure it
        file_b = self._write(tmp_path, "b.bin", realistic_pe_bytes + b"\x07" * 1024)

        def reference(path: Path) -> FeatureVector:
            # the full pre-context layer composition, each layer reading the
            # file itself (same composition as the parity test's reference)
            features = dict(extract_pe_features(path))
            features.update(extract_universal_features_from_path(path))
            row, _zero, _raw = extract_pe_contract_features(path, PE_CONTRACT_NAMES)
            features.update(zip(PE_CONTRACT_NAMES, row))
            return features

        analyzer = PEAnalyzer()
        first = analyzer.extract_features(file_a)
        second = analyzer.extract_features(file_b)
        assert first == reference(file_a)
        assert second == reference(file_b)
        # byte effects differ, proving no snapshot from A leaked into B
        assert first["entropy"] != second["entropy"]

    def test_concurrent_analyses_do_not_contaminate_each_other(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Two files extracted at once each equal their own sequential result."""
        import threading

        from malguard.ml.universal_features import extract_universal_features_from_path

        files = [
            self._write(tmp_path, f"c{i}.bin", realistic_pe_bytes + b"\x07" * (1024 * (i + 1)))
            for i in range(2)
        ]
        analyzer = PEAnalyzer()

        def reference(path: Path) -> FeatureVector:
            # the full pre-context layer composition, each layer reading the
            # file itself (same composition as the parity test's reference)
            features = dict(extract_pe_features(path))
            features.update(extract_universal_features_from_path(path))
            row, _zero, _raw = extract_pe_contract_features(path, PE_CONTRACT_NAMES)
            features.update(zip(PE_CONTRACT_NAMES, row))
            return features

        expected = [reference(path) for path in files]

        barrier = threading.Barrier(len(files))
        results: dict[str, FeatureVector] = {}
        errors: list[BaseException] = []

        def worker(path: Path) -> None:
            barrier.wait()
            try:
                results[path.name] = analyzer.extract_features(path)
            except BaseException as exc:  # noqa: BLE001 - surfaced by the test
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(path,)) for path in files]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        for path, want in zip(files, expected):
            got = results.pop(path.name)
            assert got == want
        assert not results  # every thread delivered exactly its own file's result

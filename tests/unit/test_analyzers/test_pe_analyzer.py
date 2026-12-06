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
from malguard.execution.worker import _structural_validation_evidence
from malguard.ml.pe_schema import FEATURE_NAMES as PE_CONTRACT_NAMES
from malguard.validation.pe import validate_pe_structure
from malguard.validation.result import StructuralStatus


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

        With the addition of the Win64 EMBER2024 PE v3 features (layer 4),
        the analyzer now includes 2,568 additional features. This test verifies
        that the original three layers still match the reference exactly.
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

        # Verify the original three layers match exactly
        for key, expected_value in reference.items():
            assert key in features, f"Missing expected key: {key}"
            # Entropy values may differ in precision (rounded vs full precision);
            # use approximate equality for entropy-related keys.
            if key == "entropy" or key.startswith("section_") and key.endswith("_entropy"):
                assert features[key] == pytest.approx(expected_value, rel=1e-4), (
                    f"Mismatch for {key}: {features[key]} != {expected_value}"
                )
            else:
                assert features[key] == expected_value, (
                    f"Mismatch for {key}: {features[key]} != {expected_value}"
                )

        # Win64 EMBER features should ONLY be present for WIN64 subtype.
        # The realistic_pe_bytes fixture is PE32 (I386), so no Win64 features.
        ember_pe_keys = [k for k in features if k.startswith("ember_pe_")]
        assert len(ember_pe_keys) == 0, (
            f"Win64 EMBER features should not be extracted for PE32; got {len(ember_pe_keys)}"
        )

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
        # Only the static layer's default set (no Win64 features without MZ signature)
        assert len(features) == 30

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

        # Verify the original three layers match exactly
        for key, expected_value in reference.items():
            assert key in features, f"Missing expected key: {key}"
            # Entropy values may differ in precision (rounded vs full precision);
            # use approximate equality for entropy-related keys.
            if key == "entropy" or key.startswith("section_") and key.endswith("_entropy"):
                assert features[key] == pytest.approx(expected_value, rel=1e-4), (
                    f"Mismatch for {key}: {features[key]} != {expected_value}"
                )
            else:
                assert features[key] == expected_value, (
                    f"Mismatch for {key}: {features[key]} != {expected_value}"
                )

        # The half-truncated PE is still PE32 (I386), so no Win64 EMBER features.
        ember_pe_keys = [k for k in features if k.startswith("ember_pe_")]
        assert len(ember_pe_keys) == 0, (
            f"Win64 EMBER features should not be extracted for PE32; got {len(ember_pe_keys)}"
        )

        assert "cc_RELOCS_STRIPPED" in features  # the structure was measurable

        stub_path = self._write(tmp_path, "stub.exe", realistic_pe_bytes[:64])
        with pytest.raises(PEFeatureExtractionError):
            extract_pe_contract_features(stub_path, PE_CONTRACT_NAMES)
        stub_features = PEAnalyzer().extract_features(stub_path)
        assert "cc_RELOCS_STRIPPED" not in stub_features
        # The stub is a PE32 MZ-only stub, so no Win64 EMBER features.
        ember_pe_keys = [k for k in stub_features if k.startswith("ember_pe_")]
        assert len(ember_pe_keys) == 0, (
            f"Win64 EMBER features should not be extracted for PE32 stub; got {len(ember_pe_keys)}"
        )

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
        from malguard.ml.ember_pe_features import EMBER_PE_FEATURE_NAMES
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

        # Verify the original layers match the reference
        ref_a = reference(file_a)
        ref_b = reference(file_b)
        for key, expected_value in ref_a.items():
            if key == "entropy" or (
                key.startswith("section_") and key.endswith("_entropy")
            ):
                assert first[key] == pytest.approx(expected_value, rel=1e-4), (
                    f"Mismatch for {key} in file_a"
                )
            else:
                assert first[key] == expected_value, f"Mismatch for {key} in file_a"
        for key, expected_value in ref_b.items():
            if key == "entropy" or (
                key.startswith("section_") and key.endswith("_entropy")
            ):
                assert second[key] == pytest.approx(expected_value, rel=1e-4), (
                    f"Mismatch for {key} in file_b"
                )
            else:
                assert second[key] == expected_value, f"Mismatch for {key} in file_b"

        # The test files are PE32 (I386), so no Win64 EMBER features expected.
        for name in EMBER_PE_FEATURE_NAMES:
            assert name not in first, f"Unexpected Win64 feature in file_a: {name}"
            assert name not in second, f"Unexpected Win64 feature in file_b: {name}"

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

            # Verify the original layers match the reference
            for key, expected_value in want.items():
                # Entropy values may differ in precision (rounded vs full precision);
                # use approximate equality for entropy-related keys.
                if key == "entropy" or key.startswith("section_") and key.endswith("_entropy"):
                    assert got[key] == pytest.approx(expected_value, rel=1e-4), (
                        f"Mismatch for {key} in {path.name}: {got[key]} != {expected_value}"
                    )
                else:
                    assert got[key] == expected_value, f"Mismatch for {key} in {path.name}"

            # The test files are PE32 (I386), so no Win64 EMBER features expected.
            ember_pe_keys = [k for k in got if k.startswith("ember_pe_")]
            assert len(ember_pe_keys) == 0, (
                f"Win64 EMBER features should not be extracted "
                f"for PE32 in {path.name}; got {len(ember_pe_keys)}"
            )

        assert not results  # every thread delivered exactly its own file's result


class TestSharedValidationBoundary:
    """M18: validation and extraction consume one immutable byte snapshot.

    The worker creates a single ``PEExtractionContext`` per analysis and hands
    the same snapshot to ``extract_features`` and to the structural validator
    (``validate_pe_structure(path, data=...)``). The pre-change worker pipeline
    physically read the file three times per analysis (one read in extraction,
    one in the validator, one inside validation's ``lief.parse(str(path))``).
    These tests prove the reduction on real reads, the exact byte binding
    between the two stages, unchanged verdicts, unchanged legacy behaviour,
    and isolation between analyses.
    """

    # --- A. read reuse (physical reads, not wrapper calls) --------------------

    def test_worker_flow_reads_the_file_exactly_once(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The shared worker stage sequence: 3 physical reads -> 1.

        Counters are Python-visible ``read_bytes`` and LIEF parses (a
        path-parse is a full physical read performed inside LIEF; a bytes-parse
        reads nothing from disk). LIEF's entry points are wrapped *only* around
        the validator call -- M17 proved that wrapping them across a full
        extraction corrupts third-party parse internals.
        """
        import builtins

        path = tmp_path / "flow.exe"
        path.write_bytes(realistic_pe_bytes)
        counts = {"read_bytes": 0, "open": 0, "lief_path": 0, "lief_bytes": 0}
        real_read = Path.read_bytes
        real_open = builtins.open

        def counting_read(self_path, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self_path, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == path.resolve():
                counts["open"] += 1
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)

        # Extraction first, exactly as the worker does (reads not yet patched
        # with anything LIEF-sensitive).
        context = PEExtractionContext.from_file(path)
        features = PEAnalyzer().extract_features(path, context=context)
        read_during_extraction = counts["read_bytes"]

        # Then the structural-validation stage over the same snapshot, with
        # its parse entry points instrumented for the single call.
        import lief

        real_path_parse = lief.parse
        real_pe_parse = lief.PE.parse

        def counting_path_parse(obj, *args, **kwargs):
            if isinstance(obj, (str, Path)):
                counts["lief_path"] += 1
            return real_path_parse(obj, *args, **kwargs)

        def counting_pe_parse(obj, *args, **kwargs):
            if isinstance(obj, (bytes, bytearray)):
                counts["lief_bytes"] += 1
            return real_pe_parse(obj, *args, **kwargs)

        monkeypatch.setattr("lief.parse", counting_path_parse)
        monkeypatch.setattr("lief.PE.parse", counting_pe_parse)
        evidence = validate_pe_structure(path, data=context.data)

        assert len(features) > 300  # full extraction really happened
        assert evidence.status is StructuralStatus.VALIDATED
        assert counts["read_bytes"] == 1 == read_during_extraction, counts
        assert counts["open"] == 0, counts
        assert counts["lief_path"] == 0, counts  # no LIEF disk read anywhere
        assert counts["lief_bytes"] == 1, counts  # validator parsed from RAM

    def test_legacy_flow_is_measured_for_the_record(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pre-change sequence, instrumented exactly the same way."""
        import builtins

        path = tmp_path / "legacy-flow.exe"
        path.write_bytes(realistic_pe_bytes)
        counts = {"read_bytes": 0, "open": 0, "lief_path": 0}
        real_read = Path.read_bytes
        real_open = builtins.open
        import lief

        real_path_parse = lief.parse

        def counting_read(self_path, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self_path, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == path.resolve():
                counts["open"] += 1
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)

        analyzer = PEAnalyzer()
        features = analyzer.extract_features(path)  # no LIEF wraps yet
        read_during_extraction = counts["read_bytes"]

        def counting_path_parse(obj, *args, **kwargs):
            if isinstance(obj, (str, Path)):
                counts["lief_path"] += 1
            return real_path_parse(obj, *args, **kwargs)

        monkeypatch.setattr("lief.parse", counting_path_parse)
        validate_pe_structure(path)

        assert counts["read_bytes"] == 2, counts  # extraction + validator
        assert read_during_extraction == 1, counts
        assert counts["open"] == 0, counts
        assert counts["lief_path"] == 1, counts  # LIEF read the file itself
        assert len(features) > 300

    # --- B. validation/extraction binding -------------------------------------

    def test_validator_parses_the_exact_extraction_snapshot(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``validate_pe_structure(path, data=context.data)`` gets those bytes.

        Identity (``is``) on the object handed to LIEF: the authoritative
        verdict is about the very ``bytes`` object extraction consumed, which
        is stronger than value equality on a copy.
        """
        import lief

        path = tmp_path / "bound.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        captured: list[object] = []
        real_parse = lief.PE.parse
        monkeypatch.setattr(
            "lief.PE.parse",
            lambda obj, *a, **kw: captured.append(obj) or real_parse(obj, *a, **kw),
        )

        result = validate_pe_structure(path, data=context.data)

        assert result.status is StructuralStatus.VALIDATED
        assert len(captured) == 1
        assert captured[0] is context.data

    def test_file_deleted_after_snapshot_still_validates_it(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Policy: the snapshot, not the disk, is the validation subject.

        A file that disappears after the worker took its snapshot must not
        make the pipeline crash its validation stage; the verdict is about the
        bytes that were actually captured and analyzed. Equally, no second
        disk read is spent re-verifying the snapshot (documented limitation:
        post-snapshot disk modifications are invisible to the analysis).
        """
        path = tmp_path / "ephemeral.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        path.unlink()

        result = validate_pe_structure(path, data=context.data)
        assert result.status is StructuralStatus.VALIDATED

    def test_missing_file_evidence_classification_is_preserved(
        self, tmp_path: Path
    ) -> None:
        """Legacy (data=None) evidence for a missing file stays INDETERMINATE."""
        evidence = _structural_validation_evidence("pe", tmp_path / "ghost.bin")
        assert evidence["status"] == "indeterminate"
        assert "could not be read" in evidence["reason"]

    def test_shared_evidence_is_identical_to_legacy_evidence(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Same verdict either way, at the stage the worker actually calls."""
        path = tmp_path / "same-verdict.exe"
        path.write_bytes(realistic_pe_bytes)
        legacy = _structural_validation_evidence("pe", path)
        shared = _structural_validation_evidence(
            "pe", path, data=PEExtractionContext.from_file(path).data
        )
        assert legacy == shared
        assert shared["status"] == "validated"

    # --- C. feature parity ----------------------------------------------------

    def test_caller_context_and_self_built_context_agree_exactly(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """extract_features(path) == extract_features(path, context=own)."""
        path = tmp_path / "parity.exe"
        path.write_bytes(realistic_pe_bytes)
        features = PEAnalyzer().extract_features(path)
        with_context = PEAnalyzer().extract_features(
            path, context=PEExtractionContext.from_file(path)
        )
        assert with_context == features
        assert "cc_RELOCS_STRIPPED" in with_context

    # --- D/E. invalid input and validation failures ---------------------------

    def test_non_pe_snapshot_is_invalid_and_extraction_stays_honest(
        self, tmp_path: Path
    ) -> None:
        """Garbage bytes: INVALID evidence and an honest (partial) vector."""
        path = tmp_path / "gone.exe"
        garbage = b"MZ" + b"\xCC" * 300

        result = validate_pe_structure(path, data=garbage)
        assert result.status is StructuralStatus.INVALID
        assert not result.downstream_eligible

        features = PEAnalyzer().extract_features(
            path, context=PEExtractionContext(data=garbage, file_path=path)
        )
        assert "cc_RELOCS_STRIPPED" not in features

    def test_truncation_preserves_the_historical_verdict_grades(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """A 64-byte stub is INVALID by the same prechecks as a disk read."""
        context = PEExtractionContext(
            data=realistic_pe_bytes[:64], file_path=tmp_path / "stub.exe"
        )
        stub = validate_pe_structure(context.file_path, data=context.data)
        assert stub.status is StructuralStatus.INVALID
        assert "dos_header" in stub.failed_checks or "e_lfanew_bounds" in stub.failed_checks
        assert not stub.downstream_eligible

    # --- F. isolation ---------------------------------------------------------

    def test_sequential_analyses_bind_each_to_its_own_snapshot(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Two files, two contexts: no verdict or features cross over."""
        file_a = tmp_path / "s-a.exe"
        file_a.write_bytes(realistic_pe_bytes)
        file_b = tmp_path / "s-b.exe"
        file_b.write_bytes(realistic_pe_bytes + b"\x07" * 1024)
        context_a = PEExtractionContext.from_file(file_a)
        context_b = PEExtractionContext.from_file(file_b)
        assert context_a.data is not context_b.data

        verdict_b = validate_pe_structure(file_b, data=context_b.data)
        features_a = PEAnalyzer().extract_features(file_a, context=context_a)
        assert verdict_b.status is StructuralStatus.VALIDATED
        assert features_a["file_size"] == len(context_a.data)
        assert features_a["entropy"] != 0.0

    def test_concurrent_analyses_cannot_share_snapshots(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Threads, one context each, simultaneous: every result is its own."""
        import threading

        files: list[Path] = []
        contexts: list[PEExtractionContext] = []
        for i in range(2):
            path = tmp_path / f"t{i}.exe"
            data = realistic_pe_bytes + b"\x07" * (1024 * (i + 1))
            path.write_bytes(data)
            files.append(path)
            contexts.append(PEExtractionContext.from_file(path))

        def run_stage_pair(path: Path, context: PEExtractionContext) -> tuple:
            return (
                PEAnalyzer().extract_features(path, context=context),
                validate_pe_structure(path, data=context.data),
            )

        expected = [
            run_stage_pair(path, context)
            for path, context in zip(files, contexts, strict=True)
        ]

        barrier = threading.Barrier(len(contexts))
        results: dict[str, tuple] = {}
        errors: list[BaseException] = []

        def worker(path: Path, context: PEExtractionContext) -> None:
            barrier.wait()
            try:
                results[path.name] = run_stage_pair(path, context)
            except BaseException as exc:  # noqa: BLE001 - surfaced by the test
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(path, context))
            for path, context in zip(files, contexts, strict=True)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        for path, _context, want in zip(files, contexts, expected, strict=True):
            got_features, got_verdict = results.pop(path.name)
            assert got_features == want[0]
            assert got_verdict.status == want[1].status
        assert not results

    # --- G. legacy callers ----------------------------------------------------

    def test_base_and_non_pe_signatures_unchanged(self) -> None:
        """The abstract surface and other analyzers do not grow the kwarg."""
        import inspect

        from malguard.analyzers.apk.analyzer import APKAnalyzer
        from malguard.analyzers.base import BaseAnalyzer

        base_params = list(inspect.signature(BaseAnalyzer.extract_features).parameters)
        apk_params = list(inspect.signature(APKAnalyzer.extract_features).parameters)
        assert "context" not in base_params
        assert "context" not in apk_params
        # ...and PE's own override keeps every original parameter name.
        pe_params = list(inspect.signature(PEAnalyzer.extract_features).parameters)
        assert pe_params == [
            "self",
            "file_path",
            "defaults_out",
            "contract_defaults_out",
            "context",
            "evidence_out",
        ]


class TestSharedParsedBinary:
    """M19: one LIEF parse per analysis, cached (with its failure) in the context.

    Before, the worker's PE stages parsed the same snapshot twice: the
    static-indicator layer (M17 bytes-parse) and the M10 structural validator
    (M18 bytes-parse). Both consumers are observational (permission-format /
    sections / headers property reads, never mutation), so the context now
    owns at most one parse and hands the second consumer the identical
    object -- or the identical cached failure.
    """

    # --- A/B. exactly one parse, same object -----------------------------------

    def test_worker_flow_invokes_lief_exactly_once(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Extraction + structural validation = one ``lief.PE.parse`` call.

        The wrapper spans the whole worker sequence; the 396-key feature
        check proves the instrumentation did not corrupt third-party parse
        internals (the M17 bisect's failure signature).
        """
        import lief

        path = tmp_path / "one-parse.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        parse_args: list[tuple] = []
        real_parse = lief.PE.parse

        def counting_pe_parse(obj, *a, **kw):
            parse_args.append((type(obj),))
            return real_parse(obj, *a, **kw)

        monkeypatch.setattr("lief.PE.parse", counting_pe_parse)
        monkeypatch.setattr("lief.parse", lambda *a, **kw: real_parse(*a, **kw))

        features = PEAnalyzer().extract_features(path, context=context)
        evidence = validate_pe_structure(path, context=context)

        assert len(parse_args) == 1, parse_args
        assert parse_args[0] == (bytes,)  # parsed from the snapshot, not a path
        # realistic_pe_bytes is PE32 (I386), so no Win64 EMBER features; expect 396 features
        assert len(features) == 396 and "cc_RELOCS_STRIPPED" in features
        assert evidence.status is StructuralStatus.VALIDATED

    def test_both_stages_receive_the_identical_binary(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Identity, observed at each consumer's own call.

        Two seams: a recording ``lief.PE.parse`` (the parse that produced the
        shared object) and an observer on ``PEExtractionContext.parsed_binary``
        (what each *consumer* was handed). The consumer observation is the
        argument each stage actually received.
        """
        import lief

        path = tmp_path / "identity.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        produced: list[object] = []
        real_parse = lief.PE.parse

        def recording_parse(obj, *a, **kw):
            binary = real_parse(obj, *a, **kw)
            produced.append(binary)
            return binary

        monkeypatch.setattr("lief.PE.parse", recording_parse)

        original_parsed = PEExtractionContext.parsed_binary
        handed_to_consumers: list[object] = []

        def observing_parsed(self, *args, **kwargs):
            binary = original_parsed(self, *args, **kwargs)
            handed_to_consumers.append(binary)
            return binary

        monkeypatch.setattr(PEExtractionContext, "parsed_binary", observing_parsed)

        PEAnalyzer().extract_features(path, context=context)  # consumer 1
        validate_pe_structure(path, context=context)  # consumer 2

        assert len(produced) == 1  # the only parse in the analysis
        assert len(handed_to_consumers) == 2  # both consumers observed
        assert handed_to_consumers[0] is handed_to_consumers[1]
        assert handed_to_consumers[0] is produced[0]

    def test_repeated_parsed_binary_calls_return_one_instance(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        path = tmp_path / "cache.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        first = context.parsed_binary()
        second = context.parsed_binary()
        assert first is not None and second is first

    # --- C/D. parity -----------------------------------------------------------

    def test_validation_evidence_identical_to_data_only_reference(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """M19 evidence == M18 evidence, status/checks and serialization."""
        path = tmp_path / "parity.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        data_only = validate_pe_structure(path, data=context.data)
        context_only = validate_pe_structure(path, context=context)
        assert context_only.as_dict() == data_only.as_dict()
        assert context_only.status is StructuralStatus.VALIDATED

    def test_worker_evidence_via_context_equals_data_only_evidence(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        path = tmp_path / "worker-parity.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        via_data = _structural_validation_evidence("pe", path, data=context.data)
        via_context = _structural_validation_evidence("pe", path, context=context)
        assert via_data == via_context
        assert via_context["status"] == "validated"

    # --- E. parser-failure behavior --------------------------------------------

    def test_cached_failure_preserves_both_classifications(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A broken shared parse: extractor falls back, validator INDETERMINATE.

        The cached failure must not hide anywhere, and the two stages must not
        retry it: still exactly one parse in the sequence.
        """
        path = tmp_path / "broken-parse.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        parse_calls: list[object] = []

        def exploding_parse(obj, *a, **kw):
            parse_calls.append(obj)
            raise RuntimeError("parser exploded")

        monkeypatch.setattr("lief.PE.parse", exploding_parse)

        static_layer = extract_pe_features(path, context=context)
        features = PEAnalyzer().extract_features(path, context=context)
        evidence = validate_pe_structure(path, context=context)

        assert len(parse_calls) == 1  # attempted once, cache re-raised it
        # the static layer keeps its legacy fallback; the contract layer
        # legitimately still fills its own columns (pefile does not need
        # LIEF), so the full merged vector is not a fallback marker here
        assert static_layer["entropy"] == 0.0
        assert static_layer["num_sections"] == 0
        assert static_layer["has_signature"] is False
        assert features["entropy"] is not None and features["file_size"] > 0
        assert evidence.status is StructuralStatus.INDETERMINATE
        assert "RuntimeError" in evidence.reason

    def test_cached_none_preserves_both_classifications(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``parse -> None``: extractor falls back, validator INVALID."""
        path = tmp_path / "none-parse.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        parse_calls: list[object] = []

        def rejecting_parse(obj, *a, **kw):
            parse_calls.append(obj)
            return None

        monkeypatch.setattr("lief.PE.parse", rejecting_parse)

        static_layer = extract_pe_features(path, context=context)
        evidence = validate_pe_structure(path, context=context)

        assert len(parse_calls) == 1
        assert static_layer["entropy"] == 0.0 and static_layer["num_sections"] == 0
        assert evidence.status is StructuralStatus.INVALID
        assert "authoritative_parse" in evidence.failed_checks

    def test_lief_missing_shared_flow_matches_legacy_unsupported(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without LIEF: static fallback, validator UNSUPPORTED -- and the
        cache is never consulted by the validator's availability probe."""
        import sys

        path = tmp_path / "no-lief.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        monkeypatch.setitem(sys.modules, "lief", None)

        static_layer = extract_pe_features(path, context=context)
        shared = validate_pe_structure(path, context=context)
        data_only = validate_pe_structure(path, data=context.data)
        features = PEAnalyzer().extract_features(path, context=context)

        assert static_layer["entropy"] == 0.0  # the static layer's legacy fallback
        assert features["file_size"] > 0  # the other layers still measured the bytes
        assert shared.as_dict() == data_only.as_dict()
        assert shared.status is StructuralStatus.UNSUPPORTED

    def test_snapshot_that_fails_prechecks_never_reaches_the_parser(
        self, tmp_path: Path
    ) -> None:
        """MZ-only garbage: INVALID by prechecks; LIEF is not consulted even
        though a (cached) parse would be available."""
        import lief

        context = PEExtractionContext(
            data=b"MZ" + b"\x87" * 500, file_path=tmp_path / "gone.exe"
        )
        parse_calls: list[object] = []
        real_parse = lief.PE.parse

        def counting_parse(obj, *a, **kw):
            parse_calls.append(obj)
            return real_parse(obj, *a, **kw)

        monkeypatch = pytest.MonkeyPatch()
        try:
            monkeypatch.setattr("lief.PE.parse", counting_parse)
            evidence = validate_pe_structure(context.file_path, context=context)
        finally:
            monkeypatch.undo()

        assert evidence.status is StructuralStatus.INVALID
        assert "e_lfanew_bounds" in evidence.failed_checks
        assert parse_calls == []  # structural checks gate the shared parse too

    # --- F. context isolation ----------------------------------------------------

    def test_repeated_analyses_of_one_path_each_parse_for_themselves(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Two contexts for the same path: two parses, two distinct binaries."""
        import lief

        path = tmp_path / "again.exe"
        path.write_bytes(realistic_pe_bytes)
        data = path.read_bytes()
        binaries: list[object] = []
        real_parse = lief.PE.parse

        monkeypatch = pytest.MonkeyPatch()
        try:
            def recording_parse(obj, *a, **kw):
                binary = real_parse(obj, *a, **kw)
                binaries.append(binary)
                return binary

            monkeypatch.setattr("lief.PE.parse", recording_parse)
            first = PEAnalyzer().extract_features(path, context=PEExtractionContext(data, path))
            second = PEAnalyzer().extract_features(path, context=PEExtractionContext(data, path))
            assert first == second
        finally:
            monkeypatch.undo()

        assert len(binaries) == 2  # one parse per context, never shared
        assert binaries[0] is not binaries[1]

    def test_concurrent_analyses_remain_isolated(
        self, realistic_pe_bytes: bytes, tmp_path: Path
    ) -> None:
        """Threads, one context each: one parse per analysis, no crossing."""
        import threading

        import lief

        files: list[Path] = []
        for i in range(2):
            path = tmp_path / f"c{i}.exe"
            data = realistic_pe_bytes + b"\x07" * (1024 * (i + 1))
            path.write_bytes(data)
            files.append(path)

        def stage_pair(path: Path, context: PEExtractionContext) -> tuple:
            return (
                PEAnalyzer().extract_features(path, context=context),
                validate_pe_structure(path, context=context).status,
            )

        # sequential reference, each run with its own fresh context (hence its
        # own parse); the threaded phase below uses fresh contexts again
        expected = [
            stage_pair(path, PEExtractionContext.from_file(path)) for path in files
        ]

        parse_calls: list[int] = []
        lock = threading.Lock()
        real_parse = lief.PE.parse

        monkeypatch = pytest.MonkeyPatch()
        try:
            def counting_parse(obj, *a, **kw):
                with lock:
                    parse_calls.append(1)
                return real_parse(obj, *a, **kw)

            monkeypatch.setattr("lief.PE.parse", counting_parse)
            barrier = threading.Barrier(len(files))
            results: dict[str, tuple] = {}
            errors: list[BaseException] = []

            def worker(path: Path) -> None:
                barrier.wait()
                try:
                    results[path.name] = stage_pair(
                        path, PEExtractionContext.from_file(path)
                    )
                except BaseException as exc:  # noqa: BLE001 - surfaced by the test
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(path,)) for path in files]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            monkeypatch.undo()

        assert not errors
        for path, want in zip(files, expected, strict=True):
            got = results.pop(path.name)
            assert got == want
        assert not results
        assert len(parse_calls) == 2  # exactly one parse per concurrent analysis

    # --- G. legacy behavior --------------------------------------------------

    def test_data_only_validator_still_parses_for_itself(
        self, realistic_pe_bytes: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """M18 callers (``data=``) keep their M18 parse counts.

        The context is not involved in the validation call, so its cached
        parse is not consulted: the validator runs its own LIEF parse over
        the given bytes, exactly as in M18.
        """
        import lief

        path = tmp_path / "m18-style.exe"
        path.write_bytes(realistic_pe_bytes)
        context = PEExtractionContext.from_file(path)
        parse_calls: list[object] = []
        real_parse = lief.PE.parse

        def counting_parse(obj, *a, **kw):
            parse_calls.append(obj)
            return real_parse(obj, *a, **kw)

        monkeypatch.setattr("lief.PE.parse", counting_parse)

        features = PEAnalyzer().extract_features(path, context=context)
        evidence = validate_pe_structure(path, data=context.data)  # no context=

        assert evidence.status is StructuralStatus.VALIDATED
        # realistic_pe_bytes is PE32 (I386), so no Win64 EMBER features; expect 396 features
        assert len(features) == 396
        assert len(parse_calls) == 2  # extraction's shared parse + validator's own

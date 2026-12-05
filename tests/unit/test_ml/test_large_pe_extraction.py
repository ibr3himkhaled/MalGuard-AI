"""Bit-for-bit parity for the context-aware large-PE extraction path.

The Win64 EMBER route must produce exactly the vector the shipped models were
trained on.  These tests compare it against the raw ``thrember`` extractor,
group by group, on a real PE fixture and on string-dense / overlay-heavy
synthetic PEs (the shapes that made the 60 MB upload exceed the worker budget).
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

import malguard.analyzers.pe.context as context_module
from malguard.analyzers.pe.context import (
    _PRINTABLE_RUN_RE,
    PEExtractionContext,
    PrintableRuns,
    _byte_histogram,
    _printable_runs,
)
from malguard.ml.ember_pe_features import (
    EMBER_PE_FEATURE_NAMES,
    extract_ember_pe_features,
)


def _reference_vector(data: bytes) -> np.ndarray:
    from thrember.features import PEFeatureExtractor

    return PEFeatureExtractor().feature_vector(data)


def _synthetic_pe(overlay: bytes, *, header_tail: bytes = b"\x00" * 512) -> bytes:
    return b"MZ" + header_tail + overlay


def _context(data: bytes) -> PEExtractionContext:
    return PEExtractionContext(data=data, file_path=Path("parity_fixture.exe"))


@pytest.mark.parametrize(
    "label,data",
    [
        ("minimal", b"MZ" + b"\x00" * 512),
        (
            "string_dense",
            _synthetic_pe(b"http://example.com/password debug install system " * 400),
        ),
        (
            "overlay_heavy",
            _synthetic_pe(b"\x00" * 4096 + b"ABCDEFGHIJKLMNOPQRSTUVWXYZ " * 300),
        ),
        ("few_strings", _synthetic_pe(bytes(range(256)) * 32)),
    ],
)
def test_win64_vector_context_path_is_bit_identical(label: str, data: bytes) -> None:
    """The optimized context path must never change a model input column."""
    expected = _reference_vector(data)
    actual_dict = extract_ember_pe_features(data, context=_context(data))

    assert tuple(actual_dict) == EMBER_PE_FEATURE_NAMES
    actual = np.fromiter(actual_dict.values(), dtype=np.float32, count=len(actual_dict))
    np.testing.assert_array_equal(actual, expected, err_msg=f"parity failed: {label}")


def test_win64_vector_context_path_matches_reference_on_real_pe(
    realistic_pe_bytes: bytes,
) -> None:
    expected = _reference_vector(realistic_pe_bytes)
    actual_dict = extract_ember_pe_features(
        realistic_pe_bytes, context=_context(realistic_pe_bytes)
    )
    actual = np.fromiter(actual_dict.values(), dtype=np.float32, count=len(actual_dict))
    np.testing.assert_array_equal(actual, expected)


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 8, 16, 64])
def test_chunked_scan_matches_regex_at_every_boundary(
    monkeypatch: pytest.MonkeyPatch, chunk: int
) -> None:
    """Runs that straddle a window edge must never split or change length."""
    monkeypatch.setattr(context_module, "_PRINTABLE_RUN_CHUNK_BYTES", chunk)
    rng = np.random.default_rng(chunk)
    for _ in range(20):
        data = bytes(rng.integers(0x1E, 0x84, size=200, dtype=np.uint8))
        assert _printable_runs(data) == [
            m.group() for m in _PRINTABLE_RUN_RE.finditer(data)
        ]


@pytest.mark.parametrize("data", [b"MZ", b"MZ" + b"\x00" * 64, b"MZ" + b"\xff" * 300])
def test_malformed_pe_context_path_matches_standalone(data: bytes) -> None:
    """A malformed-but-MZ buffer must not change the failure-mode vector."""
    expected = extract_ember_pe_features(data)
    actual = extract_ember_pe_features(data, context=_context(data))
    assert actual == expected


def test_non_pe_buffer_is_rejected_with_a_context() -> None:
    data = b"not a PE at all"
    with pytest.raises(ValueError, match="not a PE buffer"):
        extract_ember_pe_features(data, context=_context(data))


@pytest.mark.parametrize(
    "data",
    [
        b"MZ" + b"\x00" * 1024,
        b"MZ" + bytes(range(256)) * 40,
        b"MZ" + (b"printable overlay text " * 200),
    ],
)
def test_byte_counts_chunked_matches_numpy_bincount(data: bytes) -> None:
    """The chunked histogram must match numpy's dtype and every bin exactly."""
    ctx = _context(data)
    expected = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    actual = ctx.byte_counts()
    assert actual.dtype == expected.dtype
    np.testing.assert_array_equal(actual, expected)


@pytest.mark.parametrize("offset", [0, 2, 511, 1023])
def test_overlay_counts_chunked_matches_numpy_bincount(offset: int) -> None:
    data = b"MZ" + bytes(range(256)) * 8
    ctx = _context(data)
    expected = np.bincount(
        np.frombuffer(data, dtype=np.uint8)[offset:], minlength=256
    )
    actual = ctx.overlay_counts(offset)
    assert actual.dtype == expected.dtype
    np.testing.assert_array_equal(actual, expected)


def test_context_path_keeps_thread_local_clean(realistic_pe_bytes: bytes) -> None:
    """A failed/aborted context extraction must not leak into later calls."""
    from malguard.ml.universal_features import _CURRENT_ANALYSIS

    extract_ember_pe_features(realistic_pe_bytes, context=_context(realistic_pe_bytes))
    assert getattr(_CURRENT_ANALYSIS, "context", None) is None


def test_printable_runs_are_lazy_not_one_bytes_object_per_run() -> None:
    """A million-run buffer must not materialise a million ``bytes`` objects."""
    data = b"MZ" + (b"http://example.com/password\x00" * 100_000)
    runs = _printable_runs(data)
    assert isinstance(runs, PrintableRuns)
    assert sys.getsizeof(runs) < 4096
    assert len(runs) >= 100_000
    assert list(runs) == [m.group() for m in _PRINTABLE_RUN_RE.finditer(data)]


def test_byte_histogram_never_counts_the_whole_buffer(monkeypatch) -> None:
    """``bincount`` must see bounded chunks, never a full-file intp copy."""
    sizes: list[int] = []
    real_bincount = np.bincount

    def spy(array, *args, **kwargs):
        sizes.append(int(np.size(array)))
        return real_bincount(array, *args, **kwargs)

    monkeypatch.setattr(context_module.np, "bincount", spy)
    data = b"MZ" + bytes(range(256)) * 20_000
    actual = _byte_histogram(np.frombuffer(data, dtype=np.uint8))
    expected = real_bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    np.testing.assert_array_equal(actual, expected)
    assert sizes and max(sizes) <= context_module._HISTOGRAM_CHUNK_BYTES


def test_printable_run_boundary_scan_is_chunked(monkeypatch) -> None:
    """No full-file edge array: every scan input is one bounded window."""
    sizes: list[int] = []
    real_flatnonzero = np.flatnonzero

    def spy(array):
        sizes.append(int(np.size(array)))
        return real_flatnonzero(array)

    monkeypatch.setattr(context_module.np, "flatnonzero", spy)
    data = b"MZ" + (b"abcdefghij\x00" * 400_000)
    assert len(_printable_runs(data)) == 400_000
    assert sizes and max(sizes) <= context_module._PRINTABLE_RUN_CHUNK_BYTES

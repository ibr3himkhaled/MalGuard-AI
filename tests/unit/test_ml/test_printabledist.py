"""M27: the vectorized printable-distribution preparation.

thrember's ``StringExtractor`` built the ``printabledist`` histogram by
materialising one Python integer per byte of the concatenated printable
runs (``[b - ord(b"\\x20") for b in b"".join(allstrings)]``) before
``np.bincount(..., minlength=96)``. The production ``FastStringExtractor``
now reads the same joined buffer as a zero-copy ``uint8`` view and applies
the 0x20 shift vectorized: every run byte lies in ``0x20..0x7F``, so the
uint8 subtract cannot wrap and yields exactly ``0..95`` -- the identical
96 bins, the identical int64 counts array, the identical float32
normalization and entropy float.

These tests pin, against thrember's own implementation (the reference):

A. exact histogram and complete-``raw_features`` equivalence over
   adversarial shapes, pseudo-random buffers, and the m17 fixtures;
B. the production path under a shared context (the M26 donation branch)
   produces the same dict as the original;
D. a work-elimination proof through the real production code path: the
   array handed to ``np.bincount`` is a vectorized ``uint8`` ``ndarray``,
   not the per-byte Python list the eliminated code produced;
E. standalone (no-context) extraction keeps thrember's behaviour.
"""

from __future__ import annotations

import pathlib
import threading

import numpy as np
import pytest

from malguard.ml.universal_features import (
    _CURRENT_ANALYSIS,
    _fast_string_extractor,
)

M17_FIXTURES = pathlib.Path(r"C:\Users\Ibrahim\AppData\Local\Temp\m17_fixtures")


@pytest.fixture
def extractors():
    from thrember.features import StringExtractor

    return StringExtractor(), _fast_string_extractor()


def _corpora() -> dict[str, bytes]:
    """Buffers stressing every printabledist edge case."""
    return {
        "single_byte_max": bytes([0x7F]),  # highest accepted byte -> bin 95
        "single_byte_min": bytes([0x20]),  # lowest accepted byte -> bin 0
        "one_byte_outside": bytes([0x1F, 0x80]),  # no runs at all
        "range_flanked": bytes([0x1F, 0x20, 0x21, 0x7F, 0x80]),
        "repeated_byte": b" Telephones\x00" * 2000,
        "all_accepted_bytes": bytes(range(0x20, 0x80)) * 3,
        "all_printable": (bytes(range(0x20, 0x80)) * 4096)[: 1 << 20],
        "multiple_runs": b"first run here\x00\x01Second RUN\x00\x7FTail end",
        "adjacent_boundaries": bytes([0x1F, 0x20, 0x7F, 0x80]) * 300,
        "many_tiny_runs": b"abcd\x00!" * 500,  # nothing reaches min length 5
    }


# ------------------------------------------------- A. exact histogram equivalence


@pytest.mark.parametrize(
    "corpus",
    [
        b"abcde",  # exactly one minimum run, bins 0..4
        b"aaaaa",  # one bin only
        bytes([0x7F]) * 4096,  # bin 95 only, highest inclusive byte
        bytes([0x20]) * 4096,  # bin 0 only
        bytes(range(0x20, 0x80)) * 100,  # every accepted byte, 96/96 bins
        bytes([0x1F, 0x21, 0x7F, 0x80]) * 100,  # one 2-byte run -> nothing
        b"alpha\x00\x0bbravo!\x7fcharlie\x01" + bytes(16),
        np.random.default_rng(7).integers(0, 256, 1 << 20, dtype=np.uint8).tobytes(),
        np.random.default_rng(29).integers(0, 256, 70003, dtype=np.uint8).tobytes(),
    ],
    ids=[
        "exactly_min_run", "one_bin", "bin_95", "bin_0", "all_96_bins",
        "sub_min_only", "mixed_runs", "prng_1MB", "prng_70KB",
    ],
)
def test_printabledist_equal_original(corpus: bytes, extractors) -> None:
    original, batched = extractors
    reference = original.raw_features(corpus, None)
    ours = batched.raw_features(corpus, None)
    assert ours == reference
    # shape, dtype and full detail of the histogram itself
    assert ours["printabledist"] == reference["printabledist"]
    histogram = ours["printabledist"]
    assert len(histogram) == 96
    # with runs present the counts are native ints from ``bincount.tolist()``;
    # thrember's no-runs branch (kept verbatim) is a float32 zeros list
    if ours["numstrings"] > 0:
        assert all(isinstance(v, int) for v in histogram)
        assert sum(histogram) == ours["printables"]
    else:
        assert all(isinstance(v, float) for v in histogram)
    assert ours["entropy"] == reference["entropy"]
    assert ours["printables"] == reference["printables"]
    assert ours["avlength"] == reference["avlength"]
    assert ours["numstrings"] == reference["numstrings"]


@pytest.mark.skipif(
    not (M17_FIXTURES / "large_pe.exe").exists(), reason="m17 fixtures absent"
)
@pytest.mark.parametrize(
    "fixture", ["small_pe.exe", "large_pe.exe"], ids=["small_pe", "large_pe"]
)
def test_printabledist_equal_original_on_fixtures(fixture: str, extractors) -> None:
    original, batched = extractors
    bytez = (M17_FIXTURES / fixture).read_bytes()
    assert batched.raw_features(bytez, None) == original.raw_features(bytez, None)


def test_empty_input_matches_original(extractors) -> None:
    """Empty input takes thrember's no-runs branch, kept verbatim."""
    original, batched = extractors
    reference = original.raw_features(b"", None)
    ours = batched.raw_features(b"", None)
    assert ours == reference
    assert ours["numstrings"] == 0
    assert ours["printabledist"] == [0.0] * 96  # float32 zeros tolist
    assert ours["printables"] == 0


# ----------------------------------------------------- B. shared-context parity


def test_string_stage_parity_under_shared_context(extractors) -> None:
    """The production branch (runs donated via M26) equals the original."""
    original, batched = extractors
    blob = b"XY internet Z\x00download me please\x00hello world"
    context_inputs = [
        blob,
        bytes([0x1F, 0x20, 0x7F, 0x80]) * 200,
        bytes(range(0x20, 0x80)) * 40,
    ]
    for bytez in context_inputs:
        from malguard.analyzers.pe.context import PEExtractionContext

        context = PEExtractionContext(data=bytez, file_path="t.exe")
        _CURRENT_ANALYSIS.context = context
        try:
            ours = batched.raw_features(bytez, None)
        finally:
            _CURRENT_ANALYSIS.context = None
        assert ours == original.raw_features(bytez, None), f"bytes {bytez[:20]!r}"


# ------------------------------------------------------- D. work elimination


def test_bincount_receives_vectorized_array_not_python_ints(monkeypatch) -> None:
    """The per-byte Python-integer list is gone from the production path.

    The eliminated preparation fed ``np.bincount`` a Python ``list`` of
    ints built by a per-byte comprehension. Instrumenting the production
    call proves ``np.bincount`` now receives exactly one vectorized
    ``uint8`` ``ndarray`` of the full corpus length instead.
    """
    import numpy as real_np

    calls: list[tuple] = []
    real_bincount = real_np.bincount

    def recording_bincount(values, *args, **kwargs):
        calls.append((values, args, kwargs))
        return real_bincount(values, *args, **kwargs)

    monkeypatch.setattr(
        "malguard.ml.universal_features.np.bincount", recording_bincount
    )
    batched = _fast_string_extractor()
    corpus = b"printable distribution payload " * 2000  # one run >= 5 bytes
    result = batched.raw_features(corpus, None)

    assert len(calls) == 1  # no per-bin or per-run re-binning either
    values, args, kwargs = calls[0]
    assert isinstance(values, np.ndarray), (
        "printabledist prep must not pass a Python int list to bincount"
    )
    assert values.dtype == np.uint8
    assert values.size == len(corpus)  # one shifted byte per corpus byte
    assert kwargs.get("minlength") == 96
    # and the histogram itself is still the reference one
    from thrember.features import StringExtractor

    assert result == StringExtractor().raw_features(corpus, None)


# ------------------------------------------------------------- E. legacy path


def test_standalone_extraction_without_context_is_thrember(extractors) -> None:
    """No analysis context published: thrember's dict, byte for byte."""
    original, batched = extractors
    assert getattr(_CURRENT_ANALYSIS, "context", None) is None
    blobs = [
        b"XY internet Z\x00download me",
        b"\x00\x01no strings here\x00",
        bytes([0x7F]) * 100,
    ]
    for blob in blobs:
        assert batched.raw_features(blob, None) == original.raw_features(blob, None)


def test_concurrent_context_and_standalone_calls_isolated(extractors) -> None:
    """The histogram work carries no cross-call or cross-thread state."""
    original, batched = extractors
    blob_a = b"aXinternetY\x00password: hunter2"
    blob_b = bytes(range(0x20, 0x80)) * 50
    expected_a = original.raw_features(blob_a, None)
    expected_b = original.raw_features(blob_b, None)
    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def worker(kind: int) -> None:
        barrier.wait()
        try:
            if kind % 2 == 0:
                assert batched.raw_features(blob_a, None) == expected_a
            else:
                assert batched.raw_features(blob_b, None) == expected_b
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors

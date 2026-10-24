"""M24: the static feature path consumes the shared byte counts.

Before M24 ``extract_pe_features`` derived the file entropy and 16-bucket
byte histogram from its own full-buffer Python ``Counter`` pass (47 ms on the
2 MB fixture) -- byte counts the M21 context had already computed once per
analysis with one ``np.bincount`` for thrember's byte-histogram and the PE
contract layer. The shared branch now feeds ``_entropy_and_histogram`` from
``PEExtractionContext.byte_counts()``; the entropy/histogram arithmetic is
unchanged (same ascending byte order, same float operations, same histogram
accumulation), so every emitted value is bit-identical, and the standalone
path keeps its historical ``Counter`` scan.

These tests pin the observable consequence: the shared path no longer runs
the single-use counting pass (the eliminated operation itself is
instrumented), the values it emits are exactly equal to the legacy
standalone path on the real fixtures (including the 396-key full-analysis
parity), failure and fallback behaviour is unchanged, and separate contexts
still count their own bytes (M21 isolation, exercised at this call site).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.features import (
    _entropy_and_histogram,
    extract_pe_features,
)

M17_REFERENCE = Path(
    r"C:\Users\Ibrahim\AppData\Local\Temp\opencode\m17_parity_baseline.json"
)
FIXTURES = Path(r"C:\Users\Ibrahim\AppData\Local\Temp\m17_fixtures")

OVERLAY = bytes(range(256)) * 4


@pytest.fixture
def pe_path(realistic_pe_bytes, tmp_path) -> Path:
    path = tmp_path / "m24_static_counts.exe"
    path.write_bytes(realistic_pe_bytes + OVERLAY)
    return path


@pytest.fixture
def legacy_pass_probe(monkeypatch) -> list[int]:
    """Instrument the eliminated operation: the standalone count pass.

    ``_entropy_and_histogram``'s no-counts branch is THE redundant full-file
    scan M24 removes from the shared path. The wrapper records the scanned
    length of every counting pass it still performs -- proving, not merely
    implying, whether the operation ran.
    """
    calls: list[int] = []
    real = _entropy_and_histogram

    def recording(data, counts=None):
        if counts is None:
            calls.append(len(data))
        return real(data, counts)

    monkeypatch.setattr(
        "malguard.analyzers.pe.features._entropy_and_histogram", recording
    )
    return calls


# ------------------------------------------------------ A. exact feature parity


def test_shared_static_equals_legacy_static(pe_path) -> None:
    context = PEExtractionContext.from_file(pe_path)
    shared = extract_pe_features(pe_path, context=context)
    legacy = extract_pe_features(pe_path)

    assert shared == legacy
    assert type(shared["entropy"]) is type(legacy["entropy"])
    for i in range(16):
        key = f"byte_histogram_{i}"
        assert shared[key] == legacy[key]
        assert type(shared[key]) is type(legacy[key])


def test_full_analysis_396_key_parity(m17_fixture) -> None:
    """All 396 keys and their exact values, unchanged reference."""
    baseline = json.loads(M17_REFERENCE.read_text())
    features = PEAnalyzer().extract_features(m17_fixture)
    expected = baseline[m17_fixture.stem]["features"]
    assert len(features) == 396
    assert features == expected


@pytest.fixture
def m17_fixture() -> Path:
    path = FIXTURES / "large_pe.exe"
    if not path.exists():
        pytest.skip("m17 benchmark fixture absent")
    return path


# ------------------------------------------------ B. optimization invariant


def test_shared_analysis_runs_no_standalone_counting_pass(
    pe_path, legacy_pass_probe
) -> None:
    """The redundant full-buffer scan is eliminated, not merely reduced."""
    _ = extract_pe_features(pe_path)  # standalone keeps its historical pass
    assert legacy_pass_probe == [pe_path.stat().st_size]

    legacy_pass_probe.clear()
    context = PEExtractionContext.from_file(pe_path)
    _ = extract_pe_features(pe_path, context=context)
    assert legacy_pass_probe == [], (
        "the shared branch must not run its own full-buffer counting pass"
    )


def test_byte_counts_equal_the_counter_counts(pe_path) -> None:
    """The counts the shared branch consumes are the exact Counter counts."""
    context = PEExtractionContext.from_file(pe_path)
    counts = context.byte_counts()
    counter_counts = Counter(context.data)
    for x in range(256):
        assert int(counts[x]) == counter_counts[x]


def test_count_source_does_not_change_the_arithmetic(pe_path) -> None:
    """Same 256-bin integer counts -> bit-identical entropy + histogram."""
    import math

    context = PEExtractionContext.from_file(pe_path)
    data = context.data
    e_counter, h_counter = _entropy_and_histogram(data)
    e_shared, h_shared = _entropy_and_histogram(data, context.byte_counts())
    assert e_counter == e_shared
    assert h_counter == h_shared
    # and the historical per-value arithmetic over the Counter counts
    counter = Counter(data)
    total = len(data)
    entropy = 0.0
    for x in range(256):
        p_x = counter[x] / total
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    assert e_counter == entropy
    # the shared source's loop is the same accumulation over equal counts
    assert round(e_counter, 4) == extract_pe_features(
        pe_path, context=context
    )["entropy"]


# ------------------------------------------ C. failure and boundary behaviour


@pytest.mark.parametrize(
    "name,data",
    [
        ("empty.exe", b""),
        ("bytes_only.exe", bytes(64)),
        ("garbage.exe", b"MZ" + b"\x00" * 8 + b"not a PE structure at all"),
    ],
)
def test_fallbacks_unchanged_for_unparseable_inputs(
    name, data, tmp_path, legacy_pass_probe
) -> None:
    path = tmp_path / name
    path.write_bytes(data)

    legacy_out = extract_pe_features(path)
    legacy_pass_probe.clear()

    context = PEExtractionContext(data=data, file_path=path)
    shared_out = extract_pe_features(path, context=context)

    assert shared_out == legacy_out


def test_missing_file_behaviour(legacy_pass_probe, tmp_path) -> None:
    out = extract_pe_features(tmp_path / "ghost.exe")
    assert out["file_size"] == 0 and out["entropy"] == 0.0
    assert legacy_pass_probe == []


# ---------------------------------------------------- E. context isolation


def test_separate_contexts_count_their_own_bytes(realistic_pe_bytes, tmp_path) -> None:
    first_path = tmp_path / "a.exe"
    second_path = tmp_path / "b.exe"
    first_path.write_bytes(realistic_pe_bytes + OVERLAY)
    second_path.write_bytes(realistic_pe_bytes)
    first = PEExtractionContext.from_file(first_path)
    second = PEExtractionContext.from_file(second_path)
    counts_a = first.byte_counts()
    counts_b = second.byte_counts()
    assert counts_a is not counts_b
    assert int(counts_a.sum()) == len(first.data)
    assert int(counts_b.sum()) == len(second.data)
    out_a = extract_pe_features(first_path, context=first)
    out_b = extract_pe_features(second_path, context=second)
    assert out_a["entropy"] != out_b["entropy"]
    assert out_a["file_size"] == len(first.data)

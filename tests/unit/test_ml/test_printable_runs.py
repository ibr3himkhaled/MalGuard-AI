"""M26: the vectorized printable-run extraction engine.

``_printable_runs`` replaces the whole-buffer regex scan (``finditer`` over
``[\\x20-\\x7f]{5,}``, ~19 ms on the 2 MB fixture) with vectorized run-
boundary detection: a zero-copy ``uint8`` view, a membership mask computed
as ``(flat - 0x20) < 0x60`` (a wrap-around subtract that maps exactly the
open interval's complement outside 0x00..0x5F), edges where the mask
changes, parity-split into starts/ends anchored on ``mask[0]``, and an
implicit end at ``n`` when the buffer ends inside a run.

Pinned reference semantics: bytes ``0x20..0x7F`` inclusive accepted, runs
of at least 5 grouped greedily left to right, fresh ``bytes`` elements in
scan order, no empty runs, runs may end at the final input byte, empty
input yields ``[]``. The compiled regex ``_PRINTABLE_RUN_RE`` remains in
production as the equivalence oracle these tests measure against; it is
byte-identical to thrember's ``_allstrings`` and the contract layer's
``_STRING_RE`` (both re-pinned here).

Sections: A exact output equivalence (adversarial shapes, fixtures, PRNG),
B boundary/adversarial cases, C shared-context behaviour (M21 contract:
donation, memoization, isolation, concurrency, standalone path), and the
production ``FastStringExtractor`` wiring (context: engine-sourced passes;
no context: thrember's ``findall`` verbatim).
"""

from __future__ import annotations

import threading
from pathlib import Path

import numpy as np
import pytest

from malguard.analyzers.pe.context import (
    _PRINTABLE_RUN_RE,
    PEExtractionContext,
)
from malguard.analyzers.pe.context import (
    _printable_runs as engine,
)
from malguard.ml.universal_features import _ensure_thrember_signify_compatibility

# The vendored thrember wheel intentionally remains byte-for-byte pinned; its
# legacy Signify import names are bridged by the application before test imports.
_ensure_thrember_signify_compatibility()

M17_FIXTURES = Path(r"C:\Users\Ibrahim\AppData\Local\Temp\m17_fixtures")


def reference(data: bytes) -> list[bytes]:
    """The original whole-buffer regex implementation (the pinned oracle)."""
    return [m.group() for m in _PRINTABLE_RUN_RE.finditer(data)]


# ------------------------------------------------- A. exact output equivalence


_SMALL_CASES = [
    ("empty", b""),
    ("one_byte_mz", b"MZ"),
    ("one_printable", b"A"),
    ("four_printable", b"abcd"),
    ("five_printable", b"abcde"),  # exactly minimum, run = whole input
    ("six_printable", b"abcdef"),  # one above minimum
    ("split_min_runs", b"abcde\x00fghij"),  # both sides exactly min
    ("all_nonprintable", b"\x00\x01\x02\xff" * 64),
    ("all_printable_1K", bytes(range(0x20, 0x80)) * 11),
    ("tail_run", b"MZ\x90\x00\x00hello world"),
    ("head_run", b"GET /index.html HTTP " + bytes(64)),
    ("run_ending_at_final_byte", b"\x00" * 500 + b"tail!"),
    ("final_byte_rejected", b"\x00tail!" + b"\xff"),
]


@pytest.mark.parametrize(
    "label,data",
    _SMALL_CASES,
    ids=[label for label, _ in _SMALL_CASES],
)
def test_engine_equal_regex(label: str, data: bytes) -> None:
    assert engine(data) == reference(data)


@pytest.mark.parametrize("seed,size", [(7, 1 << 20), (11, 70001), (23, 4096)])
def test_engine_equal_regex_on_prng_buffers(seed: int, size: int) -> None:
    data = np.random.default_rng(seed).integers(0, 256, size, dtype=np.uint8).tobytes()
    assert engine(data) == reference(data)


@pytest.mark.skipif(
    not (M17_FIXTURES / "large_pe.exe").exists(), reason="m17 fixtures absent"
)
@pytest.mark.parametrize(
    "fixture", ["small_pe.exe", "large_pe.exe"], ids=["small_pe", "large_pe"]
)
def test_engine_equal_regex_on_m17_fixtures(fixture: str) -> None:
    data = (M17_FIXTURES / fixture).read_bytes()
    assert engine(data) == reference(data)


def test_context_accessor_equal_regex_reference() -> None:
    data = b"alpha\x00\x0bbravo!\x7fcharlie\x01" + bytes(16)
    context = PEExtractionContext(data=data, file_path="t.exe")
    assert context.printable_runs() == reference(data)


def test_context_donated_runs_match_the_regex_oracle(
    realistic_pe_bytes: bytes,
) -> None:
    """Donated runs and the regex oracle agree on the production bytes."""
    context = PEExtractionContext(data=realistic_pe_bytes, file_path="t.exe")
    donated = reference(realistic_pe_bytes)
    context.share_printable_runs(donated)
    assert context.printable_runs() == reference(realistic_pe_bytes)
    assert context.printable_runs() == donated


# ------------------------------------------------------ B. boundary/adversarial


_RANGE_EDGES = [
    ("edge_pair_1f_20", bytes([0x1F, 0x20]) * 400),  # below-min rejected | accepted
    ("edge_pair_7f_80", bytes([0x7F, 0x80]) * 400),
    ("edge_pair_20_7f", bytes([0x20, 0x7F]) * 400),  # contiguous run, 800 bytes
    ("edges_surrounding_run", bytes([0x1E, 0x20, 0x21, 0x7F, 0x80])),
    ("alternating_no_runs", b"x\x00" * 100000),
    ("long_run_2MB", b"a" * (2 * 1024 * 1024)),
    ("many_below_min_runs", b"abcd\x00" * 500),  # 4-byte runs -> no output
    ("one_run_per_8_bytes", b"axis bad\x00" * 500),  # "axis bad" (8) -> 500 runs
    ("all_printable_digit_run", b"aaaaa9bbbbbb"),  # digits are printable too
]


@pytest.mark.parametrize(
    "label,data",
    _RANGE_EDGES,
    ids=[label for label, _ in _RANGE_EDGES],
)
def test_boundary_cases_equal_regex_and_minlen(label: str, data: bytes) -> None:
    result = engine(data)
    assert result == reference(data)
    assert all(len(run) >= 5 for run in result)  # no empty / sub-min runs
    assert all(
        0x20 <= element <= 0x7F for run in result for element in run
    )


def test_repeated_printable_sequences_stay_separate() -> None:
    data = b"abcde\x00\x00abcde\x00abcde"
    runs = engine(data)
    assert runs == [b"abcde", b"abcde", b"abcde"]
    assert len(runs) == 3


def test_runs_are_bytes_objects() -> None:
    """Elements are immutable ``bytes`` runs, equal to their regex matches."""
    buffer = b"leading junk \x00abcdefgh \x00tail"
    out = engine(buffer)
    assert out == [b"leading junk ", b"abcdefgh "]
    assert all(isinstance(run, bytes) for run in out)
    assert not any(isinstance(run, (bytearray, memoryview)) for run in out)


def test_empty_and_short_inputs_unchanged() -> None:
    assert engine(b"") == []
    assert engine(b"MZ") == []
    assert engine(b"\x00" * 1000) == []
    assert engine(b"abcd") == []


# --------------------------------------------------- C. shared-context behaviour


def test_memoized_context_computes_runs_at_most_once(monkeypatch) -> None:
    calls = {"n": 0}
    real = engine

    def counting(data):
        calls["n"] += 1
        return real(data)

    monkeypatch.setattr("malguard.analyzers.pe.context._printable_runs", counting)
    context = PEExtractionContext(
        data=b"alpha\x00beta\x00gamma!" * 40, file_path="t.exe"
    )
    first = context.printable_runs()
    assert calls["n"] == 1
    assert context.printable_runs() is first  # the cached list, not a recompute
    assert calls["n"] == 1  # repeated calls reuse, never re-extract


def test_first_donation_wins(monkeypatch) -> None:
    context = PEExtractionContext(data=b"waaay\x00laterr", file_path="t.exe")
    context.share_printable_runs([b"donated-run"])
    calls = {"n": 0}
    real = engine

    def counting(data):
        calls["n"] += 1
        return real(data)

    monkeypatch.setattr("malguard.analyzers.pe.context._printable_runs", counting)
    assert context.printable_runs() == [b"donated-run"]
    assert calls["n"] == 0  # the donated value satisfies the accessor


def test_separate_contexts_do_not_share_runs() -> None:
    a = PEExtractionContext(data=b"alpha beta gamma \x00", file_path="a.exe")
    b = PEExtractionContext(data=b"0123456789\x00", file_path="b.exe")
    runs_a, runs_b = a.printable_runs(), b.printable_runs()
    assert runs_a is not runs_b
    assert runs_a == [b"alpha beta gamma "]
    assert runs_b == [b"0123456789"]
    assert runs_a != runs_b


def test_concurrent_requests_share_one_computation() -> None:
    data = b"run_one\x00run_two\x00run_three!" * 200
    context = PEExtractionContext(data=data, file_path="t.exe")
    barrier = threading.Barrier(4)
    results: dict[int, list[bytes]] = {}
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        barrier.wait()
        try:
            local = context.printable_runs()
            with lock:
                results[index] = local
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    reference_out = reference(data)
    assert all(r == reference_out for r in results.values())
    # the same object is shared with every waiter -- one computation
    assert all(r is results[0] for r in results.values())


def test_standalone_string_stage_keeps_thrember_findall() -> None:
    """Without a context the substituted extractor is thrember verbatim."""
    from thrember.features import StringExtractor

    from malguard.ml.universal_features import _fast_string_extractor

    batched = _fast_string_extractor()
    original = StringExtractor()
    blobs = [
        b"XY internet Z\x00download me",
        b"\x00\x01no strings here\x00",
        b"",
    ]
    for blob in blobs:
        assert batched.raw_features(blob, None) == original.raw_features(blob, None)


def test_context_string_stage_matches_thrember_exactly() -> None:
    """With a context the M26-sourced pass is bit-equal to thrember's dict."""
    from thrember.features import StringExtractor

    from malguard.ml.universal_features import _CURRENT_ANALYSIS, _fast_string_extractor

    batched = _fast_string_extractor()
    original = StringExtractor()
    blob = b"XY internet Z\x00download me please\x00hello world"
    context = PEExtractionContext(data=blob, file_path="t.exe")
    _CURRENT_ANALYSIS.context = context
    try:
        ours = batched.raw_features(blob, None)
    finally:
        _CURRENT_ANALYSIS.context = None
    assert ours == original.raw_features(blob, None)
    # and the donation carries exactly the shared runs
    assert context.printable_runs() == reference(blob)


def test_production_wiring_donates_engine_runs(tmp_path) -> None:
    """The production path publishes runs the contract layer can consume."""
    from malguard.ml.universal_features import (
        _CURRENT_ANALYSIS,
        _fast_string_extractor,
    )

    batched = _fast_string_extractor()
    blob = b"alpha beta\x00gamma delta! Here\x00\x00"
    context = PEExtractionContext(data=blob, file_path="t.exe")
    _CURRENT_ANALYSIS.context = context
    try:
        batched.raw_features(blob, None)
        donated = context.printable_runs()
    finally:
        _CURRENT_ANALYSIS.context = None
    assert donated == reference(blob)

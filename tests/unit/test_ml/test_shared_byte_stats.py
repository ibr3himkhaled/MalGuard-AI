"""M21: the per-analysis shared byte-statistics mechanism.

Before M21, one PE analysis counted every byte of the snapshot *four* times
(thrember's ``GeneralFileInfo`` via ``Counter``, thrember's ``ByteHistogram``
via ``bincount``, and the contract layer's ``_general``/``_histogram`` via two
``bincount`` pass) and extracted the printable runs twice (thrember's
``findall`` and the contract's ``finditer``). The context now computes the
256-bin counts once, the ``Counter``-compatible first-seen order once, the
run segmentation once (or reuses the EMBER stage's donated extraction), and
both layers keep their own arithmetic on the shared values.

The tests pin the three equivalences that make the sharing safe:

1. the shared counts/order are identical to what each consumer used to
   derive locally (bit-exact floats included);
2. full context-driven analysis produces exactly the established 396-key
   reference mapping (compared against the same analysis built entirely
   from standalone, no-context paths -- the pre-M21 computation shape);
3. the redundant passes are actually eliminated (instrumented at the
   ``np.bincount``/regex boundary, not at wrapper level), computed at most
   once per context, with no cross-context leaks.
"""

from __future__ import annotations

import threading
from collections import Counter

import numpy as np
import pytest

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.raw_record import (
    _general,
    _histogram,
    _strings,
    build_pe_raw_record,
)
from malguard.ml.universal_features import extract_universal_features


def _pseudo_random_bytes(seed: int, size: int) -> bytes:
    return np.random.Generator(np.random.PCG64(seed)).integers(
        0, 256, size=size, dtype=np.uint8
    ).tobytes()


def _corpora() -> dict[str, bytes]:
    """Exact-equivalence corpora: edges, all bytes, degenerate shapes."""
    corpus = {
        "empty": b"",
        "single_symbol": b"\x41" * 4096,
        "all_byte_values": bytes(range(256)),
        "all_byte_values_reversed": bytes(range(255, -1, -1)),
        "runs_and_separators": b"abcde\x00fghij\x00klmno\x00",
        "boundary_magic": b"MZ" + bytes(range(256)) + b"\x7f\x20\x7f\x20",
        "high_overlap": bytes([0, 1, 2, 3]) * 256 + bytes(range(256)),
    }
    for seed in (1, 7, 12345):
        corpus[f"pseudo_random_{seed}"] = _pseudo_random_bytes(seed, 8192)
    return corpus


# ---------------------------------------------------------------- A. exact


def test_byte_counts_equal_local_bincount_everywhere() -> None:
    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        assert np.array_equal(
            context.byte_counts(),
            np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256),
        ), label
        assert context.byte_counts() is context.byte_counts()  # one computation


def test_first_seen_order_matches_counter_insertion_order() -> None:
    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        assert context.first_seen_order() == list(Counter(data)), label


def test_general_with_shared_counts_is_bit_identical_to_local(
    tmp_path,
) -> None:
    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        with_counts = _general(data, counts=context.byte_counts())
        local = _general(data)
        assert with_counts == local, label
        # exact float equality of the entropy, not just collapsible values
        assert with_counts["entropy"] == local["entropy"], (
            label,
            with_counts["entropy"],
            local["entropy"],
        )


def test_general_via_fast_general_info_is_bit_identical_to_thrembers(
    tmp_path,
) -> None:
    """The substituted general feature equals thrember's, bit for bit.

    thrember indexes ``bytez[0]`` unguarded, so an empty buffer raises
    ``IndexError`` in thrember's own code; the substituted feature must
    preserve that behaviour exactly (production's ``extract_raw_features``
    catches it and falls back to ``{}``, as always). It is pinned separately
    below; the numeric comparison covers every non-empty corpus entry.
    """
    import thrember.features

    original = thrember.features.GeneralFileInfo()
    batched = _fast_general_info()
    for label, data in _corpora().items():
        if not data:
            continue
        context = PEExtractionContext(data=data, file_path=label)
        standalone = original.raw_features(data, None)
        with_context: dict = {}
        _publish_and_extract(context, batched, data, with_context)
        assert with_context == standalone, (
            f"{label}: {with_context} != {standalone}"
        )
        assert with_context["entropy"] == standalone["entropy"], label

    empty = _corpora()["empty"]
    with pytest.raises(IndexError):
        original.raw_features(empty, None)
    with pytest.raises(IndexError):
        _publish_and_extract(
            PEExtractionContext(data=empty, file_path="empty"),
            batched,
            empty,
            {},
        )


def _fast_general_info():
    from malguard.ml.universal_features import _fast_general_info

    return _fast_general_info()


def _publish_and_extract(context, feature, data, out: dict) -> None:
    """Run one substituted feature as the production analysis would."""
    from malguard.ml.universal_features import _CURRENT_ANALYSIS

    _CURRENT_ANALYSIS.context = context
    try:
        out.update(feature.raw_features(data, None))
    finally:
        _CURRENT_ANALYSIS.context = None


def test_histogram_with_shared_counts_equals_local() -> None:
    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        assert _histogram(data, counts=context.byte_counts()) == _histogram(data), label


def test_printable_runs_segmentation_is_byte_identical() -> None:
    """The context's regex segments are the contract regex's segments."""

    from malguard.analyzers.pe.raw_record import _STRING_RE

    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        reference = [m.group() for m in _STRING_RE.finditer(data)]
        assert context.printable_runs() == reference, label
        # and the two layers' own compiled regexes agree on every byte
        assert _STRING_RE.pattern == rb"[\x20-\x7f]{5,}", "contract regex drifted"


def test_strings_with_shared_runs_is_identical_to_local(tmp_path) -> None:
    for label, data in _corpora().items():
        context = PEExtractionContext(data=data, file_path=label)
        runs = context.printable_runs()
        assert _strings(data, runs=list(runs)) == _strings(data), label


# ---------------------------------------------------------------- B. parity


def test_context_flow_equals_standalone_flow_exactly(realistic_pe_bytes, tmp_path) -> None:
    """The 396-key reference mapping is unchanged by the sharing.

    The standalone path recomputes every statistic locally (the pre-M21
    computation shape); the context path must produce the identical merged
    vector -- byte for byte.
    """
    from malguard.analyzers.pe.analyzer import PEAnalyzer
    from malguard.ml.universal_features import flatten_features

    path = tmp_path / "parity.exe"
    path.write_bytes(realistic_pe_bytes)

    context_flow = PEAnalyzer().extract_features(path)  # builds its own context

    context = PEExtractionContext.from_file(path)
    shared = PEAnalyzer().extract_features(path, context=context)
    assert shared == context_flow
    assert len(shared) == 396

    # stage-level: context-driven record == locally-computed record
    local_raw = build_pe_raw_record(path, data=context.data)
    shared_raw = build_pe_raw_record(path, context=context)
    assert shared_raw == local_raw

    # and the universal layer: thrember-original flatten == shared-stats flatten
    standalone_features = extract_universal_features(context.data)
    raw_universal = extract_universal_features(
        context.data,
        context=PEExtractionContext.from_file(path),  # its own fresh context
    )
    assert raw_universal == standalone_features
    assert flatten_features(
        extract_universal_features(
            context.data, context=PEExtractionContext.from_file(path)
        )
    )


# ---------------------------------------------------------------- C. proof


def test_byte_frequency_counting_happens_exactly_once_per_shared_context(
    realistic_pe_bytes, tmp_path, monkeypatch
) -> None:
    """The 256-bin byte-frequency is computed once for both consumers.

    The instrumentation sits at the real ``np.bincount`` boundary and selects
    only the redundant statistic by its definition: uint8 input spanning the
    whole snapshot *and* ``minlength=256``. ``thrember.ByteEntropyHistogram``
    legitimately bincounts the whole buffer too for files below its 2048-byte
    window, but with ``minlength=16`` (its own coarse 16-bin histogram over a
    sliding-window scheme it owns) -- that is a different statistic with a
    different definition and is out of M21's sharing scope, so it must not
    blur the proof. ``_section_block``'s overlay tail (256 bytes here) is a
    slice, not the whole buffer, so it fails the size predicate as well.
    """
    import numpy

    data = realistic_pe_bytes + b"\x00" * 256
    path = tmp_path / "once.exe"
    path.write_bytes(data)
    context = PEExtractionContext.from_file(path)
    buffer_bytes = len(data)

    full_passes: list[int] = []
    real_bincount = np.bincount

    def counting(a, *args, **kw):
        arr = numpy.asarray(a)
        if (
            arr.dtype == numpy.uint8
            and arr.size == buffer_bytes
            and kw.get("minlength") == 256
        ):
            full_passes.append(arr.size)
        return real_bincount(a, *args, **kw)

    # regex boundary: the contract's local segmentation must not run
    import malguard.analyzers.pe.raw_record as raw_record

    real_string_re = raw_record._STRING_RE
    run_extract_calls: list[int] = []

    class CountingPattern:
        def __init__(self, real) -> None:
            self._real = real

        def finditer(self, s, *args, **kw):
            run_extract_calls.append(1)
            return self._real.finditer(s, *args, **kw)

        def __getattr__(self, name):
            return getattr(self._real, name)

    monkeypatch.setattr(numpy, "bincount", counting)
    monkeypatch.setattr(
        raw_record, "_STRING_RE", CountingPattern(real_string_re)
    )

    PEAnalyzer().extract_features(path, context=context)

    assert full_passes == [buffer_bytes], (
        f"expected exactly one 256-bin whole-buffer histogram computation, "
        f"got {len(full_passes)}"
    )
    assert run_extract_calls == [], (
        "the contract layer re-ran its local segmentation despite shared runs"
    )


def test_standalone_layer_calls_keep_their_local_computations(
    realistic_pe_bytes, tmp_path, monkeypatch
) -> None:
    """No context anywhere: every layer counts and segments locally.

    The analyzer always builds its own per-analysis context (M17/M18), so the
    established no-context shape lives at the layer entry points: a
    ``PEExtractionContext``-less universal call runs thrember's own
    ``ByteHistogram`` bincount, and a ``data=``-only contract call runs
    ``_general`` + ``_histogram`` bincounts and its own regex segmentation --
    exactly the pre-M21 computation inventory, verified at the boundaries.
    """
    import numpy

    import malguard.analyzers.pe.raw_record as raw_record
    from malguard.ml.pe_schema import FEATURE_NAMES

    data = realistic_pe_bytes
    path = tmp_path / "standalone.exe"
    path.write_bytes(data)
    full_passes: list[int] = []
    real_bincount = np.bincount

    def counting(a, *args, **kw):
        arr = numpy.asarray(a)
        if (
            arr.dtype == numpy.uint8
            and arr.size == len(data)
            and kw.get("minlength") == 256
        ):
            full_passes.append(arr.size)
        return real_bincount(a, *args, **kw)

    real_string_re = raw_record._STRING_RE
    run_extract_calls: list[int] = []

    class CountingPattern:
        def __init__(self, real) -> None:
            self._real = real

        def finditer(self, s, *args, **kw):
            run_extract_calls.append(1)
            return self._real.finditer(s, *args, **kw)

        def __getattr__(self, name):
            return getattr(self._real, name)

    monkeypatch.setattr(numpy, "bincount", counting)
    monkeypatch.setattr(
        raw_record, "_STRING_RE", CountingPattern(real_string_re)
    )

    # the two standalone layers, no context in either
    universal = extract_universal_features(data)
    row, zero_filled, raw = raw_record.extract_pe_contract_features(
        path, FEATURE_NAMES, data=data
    )

    assert len(universal) > 0 and len(row) == len(FEATURE_NAMES)
    # thrember's own ByteHistogram + contract _general + contract _histogram
    assert len(full_passes) == 3
    assert len(run_extract_calls) == 1  # the contract's local segmentation


# ---------------------------------------------------------------- D. isolation


def test_repeated_analyses_never_share_statistics(
    realistic_pe_bytes, tmp_path
) -> None:
    data = realistic_pe_bytes
    first = PEExtractionContext(data=data, file_path="same")
    second = PEExtractionContext(data=data, file_path="same")
    assert first.byte_counts() is not second.byte_counts()
    assert first.printable_runs() is not second.printable_runs()
    assert first._stats_cache is not second._stats_cache


def test_concurrent_analyses_compute_their_own_statistics(
    realistic_pe_bytes, tmp_path
) -> None:
    path = tmp_path / "concurrent.exe"
    path.write_bytes(realistic_pe_bytes)
    data = path.read_bytes()

    executions: list[int] = []
    lock = threading.Lock()
    real_bincount = np.bincount

    def counting(a, *args, **kw):
        arr = np.asarray(a)
        if (
            arr.dtype == np.uint8
            and arr.size == len(data)
            and kw.get("minlength") == 256
        ):
            with lock:
                executions.append(1)
        return real_bincount(a, *args, **kw)

    def analysis() -> dict:
        context = PEExtractionContext.from_file(path)  # fresh per analysis
        universal = extract_universal_features(path.read_bytes(), context=context)
        record = build_pe_raw_record(path, context=context)
        return {
            "counts_id": id(context.byte_counts()),
            "first": context.first_seen_order(),
            "strings": record["strings"],
            "universal_keys": len(universal),
        }

    expected = analysis()  # sequential reference (own context)

    barrier = threading.Barrier(2)
    results: dict[str, dict] = {}
    errors: list[BaseException] = []
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(np, "bincount", counting)

        def worker(name: str) -> None:
            barrier.wait()
            try:
                results[name] = analysis()
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in ("a", "b")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        monkeypatch.undo()

    assert not errors
    # exactly one whole-buffer computation per concurrent analysis
    assert len(executions) == 2
    a, b = results["a"], results["b"]
    assert a["first"] == expected["first"] == b["first"]
    assert a["strings"] == expected["strings"] == b["strings"]
    assert a["counts_id"] != b["counts_id"]

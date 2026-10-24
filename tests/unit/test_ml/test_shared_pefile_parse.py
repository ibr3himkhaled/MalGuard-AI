"""M23: the per-analysis shared ``pefile.PE`` parse.

Before M23 one PE analysis constructed two ``pefile.PE`` parses over the same
immutable snapshot: the EMBER layer's ``PEFeatureExtractor.raw_features``
built ``pefile.PE(data=bytez)`` internally (~44 ms on the 2 MB fixture) and
the contract layer built ``pefile.PE(data=data, fast_load=False)``. Under the
installed pefile 2024.8.26 both configurations are identical (the module
default ``fast_load=False`` triggers the same ``full_load()``), and both
consumers only ever *read* the parsed object, so the context now builds the
one compatible parse at most once per analysis (``PEExtractionContext
.pefile_binary``, M19-pattern lock + cached outcome incl. cached failures)
and both consumers receive the same instance.

These tests sit at the real ``pefile.PE.__init__`` construction boundary
(not wrapper-call level) and pin what makes the sharing safe: exact object
identity between the consumers, unchanged thrember feature output whichever
parse built the pe, unchanged contract record parity, unchanged failure
classifications, and full per-analysis isolation.
"""

from __future__ import annotations

import threading

import pefile
import pytest

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.raw_record import (
    PEFeatureExtractionError,
    build_pe_raw_record,
)
from malguard.ml.universal_features import (
    extract_raw_features,
    extract_universal_features,
)

OVERLAY = bytes(range(256)) * 4


@pytest.fixture
def pe_with_overlay_path(realistic_pe_bytes, tmp_path):
    path = tmp_path / "pefile_shared.exe"
    path.write_bytes(realistic_pe_bytes + OVERLAY)
    return path


@pytest.fixture
def parse_probe(monkeypatch) -> list[int]:
    """Instrument the real ``pefile.PE.__init__`` construction boundary.

    The wrapper counts and records constructed instances one level around
    the actual constructor: no name rebound, no behaviour changed.
    """
    constructed: list[int] = []
    real_init = pefile.PE.__init__

    def counting_init(self, *args, **kw):
        constructed.append(id(self))
        return real_init(self, *args, **kw)

    monkeypatch.setattr("pefile.PE.__init__", counting_init)
    return constructed


def _publish_and_extract(context, data: bytes) -> dict:
    """Run the production universal path with the context published."""
    from malguard.ml.universal_features import _CURRENT_ANALYSIS

    _CURRENT_ANALYSIS.context = context
    try:
        return extract_raw_features(data)
    finally:
        _CURRENT_ANALYSIS.context = None


# ------------------------------------------------------ A. exactly one parse


def test_warm_extraction_builds_exactly_one_parse(
    pe_with_overlay_path, parse_probe
) -> None:
    PEAnalyzer().extract_features(pe_with_overlay_path)  # warm-up
    parse_probe.clear()

    features = PEAnalyzer().extract_features(pe_with_overlay_path)

    assert len(features) == 396
    assert len(parse_probe) == 1


def test_shared_analysis_builds_exactly_one_parse(
    pe_with_overlay_path, parse_probe
) -> None:
    context = PEExtractionContext.from_file(pe_with_overlay_path)
    shared = context.pefile_binary()
    features = PEAnalyzer().extract_features(
        pe_with_overlay_path, context=context
    )

    assert len(features) == 396
    assert parse_probe == [id(shared)], (
        "the EMBER and contract consumers must construct exactly one parse"
    )


# -------------------------------------------------- B. shared object identity


def test_both_consumers_receive_the_identical_instance(
    pe_with_overlay_path, parse_probe
) -> None:
    """Observe the actual pe object each consumer is handed."""
    from malguard.ml.universal_features import _get_extractor

    PEAnalyzer().extract_features(pe_with_overlay_path)  # warm-up
    parse_probe.clear()

    # observe the pe object thrember's features actually receive: wrap one
    # feature method on the process-global (substituted) extractor
    header_feature = next(
        (f for f in _get_extractor().features if f.name == "header"), None
    )
    assert header_feature is not None
    observed_pe: list[object] = []
    real_raw = header_feature.raw_features

    def recording_raw(bytez, pe=None, *args, **kw):
        observed_pe.append(pe)
        return real_raw(bytez, pe, *args, **kw)

    header_feature.raw_features = recording_raw  # type: ignore[method-assign]
    try:
        context = PEExtractionContext.from_file(pe_with_overlay_path)
        _ = PEAnalyzer().extract_features(
            pe_with_overlay_path, context=context
        )
        shared = context.pefile_binary()
        record = build_pe_raw_record(pe_with_overlay_path, context=context)
    finally:
        header_feature.raw_features = real_raw  # type: ignore[method-assign]

    assert parse_probe == [id(shared)]
    assert len(observed_pe) >= 1
    assert all(pe is shared for pe in observed_pe), (
        "the EMBER features must be handed the context's parse object"
    )
    # contract parity: the shared-parse record equals the legacy data= record
    legacy_record = build_pe_raw_record(
        pe_with_overlay_path, data=pe_with_overlay_path.read_bytes()
    )
    assert record == legacy_record


def test_context_pefile_binary_is_a_stable_identity(
    pe_with_overlay_path, parse_probe
) -> None:
    context = PEExtractionContext.from_file(pe_with_overlay_path)
    first = context.pefile_binary()
    second = context.pefile_binary()
    assert first is second
    assert type(first) is pefile.PE
    assert parse_probe == [id(first)]


# ---------------------------------------------- E. configuration compatibility


def test_shared_parse_carries_the_full_load_state(
    pe_with_overlay_path, parse_probe
) -> None:
    """The shared object holds the full-load state both consumers require."""
    data = pe_with_overlay_path.read_bytes()
    context = PEExtractionContext.from_file(pe_with_overlay_path)
    shared = context.pefile_binary()
    assert parse_probe == [id(shared)]

    # the structure the contract layer's directories read is loaded
    assert hasattr(shared, "OPTIONAL_HEADER")
    assert hasattr(shared, "sections")
    assert shared.OPTIONAL_HEADER.DATA_DIRECTORY is not None

    # and an equivalent fresh full-load parse reports the same PE type/warnings
    legacy = pefile.PE(data=data, fast_load=False)
    try:
        assert legacy.PE_TYPE == shared.PE_TYPE
        assert legacy.get_warnings() == shared.get_warnings()
    finally:
        legacy.close()

    # the entire thrember raw feature set from the shared parse equals the
    # set thrember itself produces with its own private parse
    import thrember

    standalone_extractor = thrember.PEFeatureExtractor()
    standalone_raw = standalone_extractor.raw_features(data)
    shared_raw = _publish_and_extract(context, data)
    assert shared_raw == standalone_raw


# -------------------------------------------------------- F. failure behavior


def test_failed_parse_preserves_both_classifications(
    tmp_path, parse_probe
) -> None:
    bad = b"MZ" + b"\x00" * 8 + b"this is not a PE structure at all"
    path = tmp_path / "bad.exe"
    path.write_bytes(bad)
    context = PEExtractionContext(data=bad, file_path="bad.exe")

    # thrember's legacy classification: failed parse -> pe=None, the raw
    # dict is still produced (pe=None branch of every feature). The shared
    # path must produce the identical raw dict.
    standalone_raw = extract_raw_features(bad)
    shared_raw = _publish_and_extract(context, bad)
    assert shared_raw == standalone_raw
    # two attempted constructions total: the legacy extract's own parse and
    # the context's single cached attempt (this test's bad bytes always fail)
    assert len(parse_probe) == 2

    # the contract keeps its own classification, fresh (data=) and shared
    with pytest.raises(PEFeatureExtractionError):
        build_pe_raw_record(path, data=bad)
    before_cached_call = len(parse_probe)
    with pytest.raises(PEFeatureExtractionError):
        build_pe_raw_record(path, context=context)  # cached failure re-raised
    assert len(parse_probe) == before_cached_call


def test_cached_failure_reraises_the_same_exception() -> None:
    bad = bytes(64)
    context = PEExtractionContext(data=bad, file_path="bad.exe")
    first = None
    try:
        context.pefile_binary()
    except Exception as exc:  # noqa: BLE001 - failure semantics under test
        first = exc
    assert isinstance(first, pefile.PEFormatError)

    second = None
    try:
        context.pefile_binary()
    except Exception as exc:  # noqa: BLE001
        second = exc
    assert first is second  # cached outcome: identical error object re-raised


# ------------------------------------------------------- G. context isolation


def test_separate_contexts_never_share_the_parse(
    realistic_pe_bytes, tmp_path, parse_probe
) -> None:
    data = realistic_pe_bytes + OVERLAY
    first = PEExtractionContext(data=data, file_path="same")
    second = PEExtractionContext(data=data, file_path="same")
    obj_a = first.pefile_binary()
    obj_b = second.pefile_binary()
    assert obj_a is not obj_b
    assert parse_probe == [id(obj_a), id(obj_b)]

    # and different snapshots cannot share parsed data
    other = PEExtractionContext(
        data=realistic_pe_bytes + b"\xff" * 16, file_path="different"
    )
    obj_c = other.pefile_binary()
    assert obj_c is not obj_a and obj_c is not obj_b


def test_concurrent_requests_share_one_parse(
    pe_with_overlay_path, parse_probe
) -> None:
    context = PEExtractionContext.from_file(pe_with_overlay_path)
    barrier = threading.Barrier(4)
    results: dict[int, object] = {}
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        barrier.wait()
        try:
            pe = context.pefile_binary()
            with lock:
                results[index] = pe
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    shared_object = results[0]
    assert all(pe is shared_object for pe in results.values())
    assert parse_probe == [id(shared_object)]


def test_concurrent_analyses_parse_individually(
    realistic_pe_bytes, tmp_path, parse_probe
) -> None:
    path_a = tmp_path / "a.exe"
    path_b = tmp_path / "b.exe"
    path_a.write_bytes(realistic_pe_bytes + OVERLAY)
    path_b.write_bytes(realistic_pe_bytes + b"\x00" * 16)
    contexts = [
        PEExtractionContext.from_file(path_a),
        PEExtractionContext.from_file(path_b),
    ]
    barrier = threading.Barrier(2)
    results: dict[int, object] = {}
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        barrier.wait()
        try:
            results[index] = contexts[index].pefile_binary()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    a, b = results[0], results[1]
    assert a is not b
    # the two threads may parse in either order; both parses, exactly once
    assert sorted(parse_probe) == sorted((id(a), id(b)))


# ----------------------------------------------------------- H. legacy callers


def test_legacy_universal_call_keeps_its_own_parse(
    realistic_pe_bytes, parse_probe
) -> None:
    """No context: thrember builds its own parse inside the extractor."""
    data = realistic_pe_bytes + OVERLAY
    features = extract_universal_features(data)
    assert len(features) > 0
    # the EMBER standalone call does not consult the shared-parse mechanism
    assert len(parse_probe) == 1


def test_legacy_contract_call_keeps_its_own_parse(
    pe_with_overlay_path, parse_probe
) -> None:
    record = build_pe_raw_record(
        pe_with_overlay_path,
        data=pe_with_overlay_path.read_bytes(),
    )
    assert record["section"]["overlay"] is not None
    assert len(parse_probe) == 1  # the contract's own fast_load=False parse


def test_no_thread_local_leak_after_universal_call(pe_with_overlay_path) -> None:
    from malguard.ml.universal_features import _CURRENT_ANALYSIS

    extract_universal_features(pe_with_overlay_path.read_bytes())
    assert getattr(_CURRENT_ANALYSIS, "context", None) is None

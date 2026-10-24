"""M25: the chunked first-seen ordering engine.

Before M25 ``first_seen_order`` derived CPython-``Counter`` value order by
running ``np.unique(..., return_index=True)`` over the *whole* buffer
followed by a stable argsort -- a full-buffer sort (~18 ms on the 2 MB
fixture) only to learn each value's first position. The M25 engine
(``_first_seen_order`` / ``_first_seen_chunk``) walks fixed 32 KiB chunks:
one ``np.bincount`` presence pass per chunk, an ``np.unique`` scan only for
chunks holding genuinely new values, absolute first positions recorded
across chunk boundaries, early termination once every byte value's first
occurrence is established, and byte-for-byte exhaustion otherwise. Buffers
at most one chunk long take the historical full-buffer ``np.unique`` pass
verbatim, so tiny inputs keep their exact behaviour and cost.

These tests compare every result against the original full-buffer algorithm
piece by piece: reference equivalence on adversarial and real fixture
inputs, chunk-boundary placement, instrumented chunk-level early
termination (later chunks provably not scanned) and full exhaustion, and
the context memo/isolation contract.
"""

from __future__ import annotations

import threading
from pathlib import Path

import numpy as np
import pytest

from malguard.analyzers.pe.context import (
    _FIRST_SEEN_CHUNK_BYTES,
    PEExtractionContext,
    _first_seen_chunk,
    _first_seen_order,
)

M17_FIXTURES = Path(r"C:\Users\Ibrahim\AppData\Local\Temp\m17_fixtures")


@pytest.fixture
def chunk_probe(monkeypatch) -> list[int]:
    """Instrument the real per-chunk scan boundary.

    Every chunk the engine processes must pass through
    :func:`_first_seen_chunk`; the wrapper records the processed chunk
    length, so skipped chunks are provably absent (not merely unmeasured).
    """
    processed: list[int] = []
    real = _first_seen_chunk

    def counting(chunk, unseen):
        processed.append(int(chunk.size))
        return real(chunk, unseen)

    monkeypatch.setattr(
        "malguard.analyzers.pe.context._first_seen_chunk", counting
    )
    return processed


def legacy_first_seen_order(data: bytes | np.ndarray) -> list[int]:
    """The original full-buffer implementation (the pinned reference)."""
    flat = np.frombuffer(data, dtype=np.uint8)
    unique_values, first_indices = np.unique(flat, return_index=True)
    order = np.argsort(first_indices, kind="stable")
    return [int(v) for v in unique_values[order]]


# ------------------------------------------------ A. exact reference equivalence


@pytest.mark.parametrize(
    "label,data",
    [
        ("empty", b""),
        ("one_two_bytes", b"A7"),
        ("one_symbol_repeated", b"\x07" * 4096),
        ("two_values", bytes([3]) * 100 + bytes([200]) * 100),
        ("small_subset", bytes(range(32)) * 500),
        ("all_256_ascending", bytes(range(256))),
        ("all_256_descending_repeats", bytes(range(256))[::-1] * 64),
        ("all_256_then_skew", bytes(range(256)) + b"\xff" * 100000),
    ],
    ids=[
        "empty", "two_bytes", "one_symbol", "two_values", "small_subset",
        "all_256_ascending", "all_256_descending_repeats", "all_256_then_skew",
    ],
)
def test_reference_equivalence(label, data) -> None:
    assert _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=256
    ) == legacy_first_seen_order(data)
    # and through the default (32 KiB) chunk width
    assert _first_seen_order(
        np.frombuffer(data, dtype=np.uint8)
    ) == legacy_first_seen_order(data)


@pytest.mark.parametrize("seed,size,nchunk", [(11, 4096, 64), (17, 131072, 1024), (29, 70000, 333)])
def test_reference_equivalence_pseudorandom(seed, size, nchunk) -> None:
    data = np.random.default_rng(seed).integers(1, 256, size, dtype=np.uint8).tobytes()
    engine = _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=nchunk
    )
    assert engine == legacy_first_seen_order(data)


@pytest.mark.skipif(
    not (M17_FIXTURES / "large_pe.exe").exists(), reason="m17 fixtures absent"
)
@pytest.mark.parametrize("fixture", ["small_pe.exe", "large_pe.exe"])
def test_reference_equivalence_on_m17_fixtures(fixture) -> None:
    data = (M17_FIXTURES / fixture).read_bytes()
    flat = np.frombuffer(data, dtype=np.uint8)
    assert _first_seen_order(flat) == legacy_first_seen_order(data)


def test_production_accessor_matches_legacy_order() -> None:
    data = bytes(range(256)) + bytes(1000)
    context = PEExtractionContext(data=data, file_path="t.exe")
    assert context.first_seen_order() == legacy_first_seen_order(data)


# ---------------------------------------------------------------- B. boundaries


def test_value_first_seen_at_chunk_tail() -> None:
    # every chunk is uniform except the very last row: the value '9' first
    # occurs at the END of the second chunk
    data = bytes([5]) * 32 + bytes([9] + [5] * 32)[:32]
    assert _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=32
    ) == [5, 9]


def test_value_repeats_across_chunks() -> None:
    pattern = bytes([4, 8, 15]) * 100
    assert _first_seen_order(
        np.frombuffer(pattern, dtype=np.uint8), chunk_size=16
    ) == [4, 8, 15]


def test_new_values_in_several_chunks() -> None:
    # three new values per chunk, value 'z' repeating between them
    data = b""
    for new_values in (b"abc", b"def", b"ghi"):
        data += new_values + b"z" * 29
    assert _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=32
    ) == legacy_first_seen_order(data)


def test_complete_alphabet_only_near_the_end() -> None:
    filler = bytes([7]) * (32 * 9)  # 9 chunks of one value
    data = filler + bytes(range(256))
    assert _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=32
    ) == legacy_first_seen_order(data)


# -------------------------------------------------------- C. early termination


def test_early_termination_skips_remaining_chunks(chunk_probe) -> None:
    data = bytes(range(256)) + bytes(64) * 6  # all values in the first 4
    narrow = 64
    chunks_total = -(-len(data) // narrow)  # 10 chunks of 64 bytes
    result = _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=narrow
    )
    assert result == legacy_first_seen_order(data)
    assert chunks_total == 10
    assert chunk_probe == [64] * 4, (
        "chunks after the one that completes the alphabet must not be scanned"
    )


def test_early_termination_through_the_production_accessor(chunk_probe) -> None:
    data = bytes(range(256)) + bytes(200000)
    context = PEExtractionContext(data=data, file_path="t.exe")
    _ = context.first_seen_order()
    # 32 KiB default: one chunk establishes every byte value; the ~6
    # remaining chunks are never scanned
    assert chunk_probe == [_FIRST_SEEN_CHUNK_BYTES]


# ---------------------------------------------------- D. correct exhaustion


def test_exhaustion_scans_every_chunk_when_fewer_than_256_values(
    chunk_probe,
) -> None:
    data = bytes([1, 2]) * (32 * 20)
    narrow = 64
    result = _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=narrow
    )
    assert result == legacy_first_seen_order(data)
    assert chunk_probe == [64] * 20  # nothing may be skipped


def test_exhaustion_records_positions_at_multiple_boundaries(chunk_probe) -> None:
    data = b"w" * 32 + b"x" * 32 + b"y" * 32 + bytes([0]) + b"z" * 95
    result = _first_seen_order(
        np.frombuffer(data, dtype=np.uint8), chunk_size=32
    )
    assert result == legacy_first_seen_order(data)
    assert sorted(result) == [0, 119, 120, 121, 122]  # the NULL byte + wxyz
    assert len(chunk_probe) == 6  # 192 bytes / 32 = 6 chunks, all scanned


# ---------------------------------------------------- E. cache and isolation


def test_repeated_requests_reuse_the_memoized_order(chunk_probe) -> None:
    data = bytes(range(256)) * 300  # > 32 KiB, engine path
    context = PEExtractionContext(data=data, file_path="t.exe")
    first = context.first_seen_order()
    assert len(chunk_probe) >= 1  # the engine paid its chunk scans once
    chunk_probe.clear()
    second = context.first_seen_order()
    third = context.first_seen_order()
    assert second == first
    assert third == first
    assert chunk_probe == []  # no chunk is re-scanned by later requests


def test_separate_contexts_compute_independent_orders() -> None:
    data_a = bytes(range(256)) * 200
    data_b = bytes(range(255, -1, -1)) * 200
    a = PEExtractionContext(data=data_a, file_path="a.exe")
    b = PEExtractionContext(data=data_b, file_path="b.exe")
    order_a = a.first_seen_order()
    order_b = b.first_seen_order()
    assert order_a == legacy_first_seen_order(data_a)
    assert order_b == legacy_first_seen_order(data_b)
    assert order_a != order_b
    assert order_a == list(range(256))
    assert order_b == list(range(255, -1, -1))


def test_concurrent_requests_share_one_memoized_result(chunk_probe) -> None:
    data = bytes(range(256)) * 300
    context = PEExtractionContext(data=data, file_path="t.exe")
    barrier = threading.Barrier(4)
    results: dict[int, list[int]] = {}
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        barrier.wait()
        try:
            results[index] = context.first_seen_order()
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    first_result = results[0]
    assert all(r == first_result for r in results.values())
    assert results[0] == legacy_first_seen_order(data)

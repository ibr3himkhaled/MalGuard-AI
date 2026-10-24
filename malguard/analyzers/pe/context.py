"""Shared, per-analysis PE extraction context.

M17: the PE feature pipeline used to read the same input file once per
extraction layer (LIEF's path-parse opened it, the byte-statistics layer read
it, the EMBER2024 layer read it, and the contract layer read it *and* opened
it again for Authenticode). One :class:`PEExtractionContext` reads the file
exactly once and hands those bytes to every layer that wants them.

The object is deliberately minimal and non-magical:

- a ``bytes`` snapshot of the input at analysis start; every reader sees the
  same immutable data, so an analysis can never observe a file changing
  between layers (previously the four reads could disagree);
- created per :meth:`~malguard.analyzers.pe.analyzer.PEAnalyzer.extract_features`
  call and dropped when the call returns -- no process-global cache, nothing
  shared between concurrent analyses, no lifetime beyond the analysis;
- optional everywhere: every extraction layer keeps its original public
  signature accepting just a path, and falls back to reading the file itself
  when no context is handed in. That keeps the legacy behaviour byte-for-byte
  for every other caller (tests, scripts, other analyzers' output paths).

Parser sharing beyond raw bytes: thrember and pefile remain third-party
libraries with their own parse entry points (thrember's is internal, pefile's
is strict class identity), so they keep their own single parse over the same
snapshot. LIEF, however, is the one parser *two independent stages* use --
the static-indicator extractor and the M10 structural validator -- and M19
removes the duplicate: the context performs at most **one** ``lief.PE.parse``
of the snapshot and caches the outcome (the parsed binary, ``None``, or the
parse exception, re-raised on later calls), so the second LIEF consumer gets
the identical object or the identical failure instead of re-parsing. The binary
is observational for both consumers: the validator reads ``format`` and
``sections``, the extractor reads sections/imports/exports/headers properties
-- neither mutates it.

M21 goes one step further for raw byte statistics: the EMBER2024 layer and the
PE contract layer both counted every byte of the snapshot themselves (four
full-buffer passes per analysis before M21). :meth:`byte_counts` computes the
256-bin frequency counts exactly once, :meth:`first_seen_order` the value
order a CPython ``Counter`` would produce (only the EMBER general-info float
needs it), and :meth:`printable_runs` the printable-run segmentation the two
layers' identical ``\\x20-\\x7f{5,}`` regexes both redrew. Consumers keep
their own arithmetic over the shared counts; the context is purely a
per-analysis memo. Standalone (no-context) callers never touch any of it.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import numpy as np

if TYPE_CHECKING:
    import lief
    import pefile

#: Byte class both extraction layers segment on: printable ASCII ``0x20-0x7F``,
#: runs of at least 5. thrember's ``StringExtractor`` and the PE contract's
#: ``_STRING_RE`` compile this range with the same bounds; the tests pin the
#: per-byte equivalence so the two can never silently drift apart.
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7f]{5,}")


def _printable_runs(data: bytes | np.ndarray) -> list[bytes]:
    """Printable ``\\x20-\\x7f`` runs of :data:`data`, min length 5 (M26).

    The reference semantics this engine pins (the compiled
    :data:`_PRINTABLE_RUN_RE` remains the test-side oracle):

    - accepted bytes are exactly ``0x20 <= byte <= 0x7F`` (both bounds
      inclusive; all other values terminate a run);
    - a run is a maximal sequence of >= 5 accepted bytes, so runs shorter
      than 5 (including 0-length) never appear and adjacent accepted bytes
      group greedily left to right;
    - runs are returned as fresh ``bytes`` copies in left-to-right order
      (no views into ``data``), runs may end at the final input byte, and
      empty input yields ``[]``.

    The old implementation ran the regex ``finditer`` over the whole
    buffer (~19 ms on the 2 MB fixture). This engine derives the run
    boundaries vectorized instead: the zero-copy ``uint8`` view feeds a
    membership mask computed as ``(flat - 0x20) < 0x60`` -- a single wrap-
    around subtract + compare with *no* gather table that yields exactly
    the same predicate bit pattern (0x20..0x7F maps to 0x00..0x5F; every
    other byte value wraps or carries to >= 0x60) -- then finds run edges
    as the positions where the mask changes, splitting them by parity
    (anchored on ``mask[0]``) into starts and ends. A run touching the
    final byte has no trailing edge, so ``mask[-1]`` contributes an implicit
    end at ``n``. Runs below the minimum length are filtered afterwards.

    Temporary memory: one ``n``-byte scratch array (the subtract) plus two
    ``n``-byte masks, ~4x the input size transiently on 2 MB; no full-file
    copy is made and the output is inherently sized by the run count.
    """
    flat = np.frombuffer(data, dtype=np.uint8)
    n = flat.size
    if n == 0:
        return []
    mask = (flat - 0x20) < 0x60
    # ``edges[i]`` is where ``mask[i]`` differs from ``mask[i+1]``: either a
    # run start (nonprint -> print, run begins at i+1) or a run end
    # (print -> nonprint, run ends at i+1). Which kind the first edge is is
    # fixed by ``mask[0]``; thereafter they strictly alternate.
    edges = np.flatnonzero(mask[:-1] != mask[1:])
    if mask[0]:
        starts = np.concatenate(
            (np.zeros(1, dtype=edges.dtype), edges[1::2] + 1)
        )
        ends = edges[0::2] + 1
    else:
        starts = edges[0::2] + 1
        ends = edges[1::2] + 1
    if mask[-1]:
        # The buffer ends inside a run: no final print -> nonprint edge
        # exists, so that run's end is the buffer length itself.
        ends = np.append(ends, n)
    keep = (ends - starts) >= 5
    return [
        data[s:e] for s, e in zip(starts[keep].tolist(), ends[keep].tolist())
    ]


#: M25: chunk size of the first-seen ordering engine. Chosen by focused
#: measurement on the 2 MB fixture and adversarial shapes: 32 KiB had the
#: lowest exhaustion cost (buffer with few distinct values) of the measured
#: 8/16/32/64 KiB candidates (~2.5 ms vs the ~18 ms full-buffer
#: ``np.unique``, which sorts the whole buffer) while keeping the
#: all-256-values-early cost at ~0.27 ms (termination in the first chunk).
_FIRST_SEEN_CHUNK_BYTES = 32 * 1024


def _first_seen_chunk(
    chunk: np.ndarray, unseen: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """First positions of one chunk's *unseen* values (M25 scan boundary).

    One ``np.bincount`` answers presence (a linear pass, no sort); the
    ``np.unique`` scan -- which sorts the chunk -- runs only when the chunk
    contains at least one value not recorded before. Returns the newly
    discovered values and, aligned with them, the index of each value's
    first occurrence *within the chunk* (their absolute positions are the
    caller's chunk offset plus these, computed at the call site).
    """
    present = np.bincount(chunk, minlength=256) > 0
    firsts = present & unseen
    if not firsts.any():
        return np.empty(0, dtype=np.int64), np.empty(0, dtype=np.int64)
    values, idxs = np.unique(chunk, return_index=True)
    new_values = np.flatnonzero(firsts)
    return new_values, idxs[np.searchsorted(values, new_values)]


def _first_seen_order(flat: np.ndarray, chunk_size: int = 0) -> list[int]:
    """Byte-values of ``flat`` in first-appearance order (M25 engine).

    The reference semantics (unchanged): every distinct value of the buffer
    exactly once, ordered by the position at which it *first* appears --
    the order CPython's ``Counter`` iterates ``values()`` over the same
    buffer, which the consumers' entropy float assigns bits to. The old
    implementation ran ``np.unique(..., return_index=True)`` over the whole
    buffer -- a full-buffer sort (~18 ms on 2 MB).

    This engine instead walks fixed chunks (:data:`_FIRST_SEEN_CHUNK_BYTES`;
    the internal ``chunk_size`` parameter exists for tests to exercise
    boundaries and termination deterministically): for each chunk,
    :func:`_first_seen_chunk` records the absolute first position of every
    value not seen in earlier chunks, and walks stop once **all** 256
    possible values have been established (a buffer may terminate early in
    chunk one). Buffers with fewer distinct values exhaust every chunk --
    absence of a value can only be proven by visiting the remaining bytes.
    Buffers at most one chunk long take the historical full-buffer
    ``np.unique`` pass verbatim (identical code, no chunk machinery), which
    also keeps tiny inputs' behaviour and cost exactly as before.
    """
    if flat.size == 0:
        return []
    if not chunk_size:
        chunk_size = _FIRST_SEEN_CHUNK_BYTES
    if flat.size <= chunk_size:
        unique_values, first_indices = np.unique(flat, return_index=True)
        order = np.argsort(first_indices, kind="stable")
        return [int(v) for v in unique_values[order]]

    seen = np.zeros(256, dtype=bool)
    first_pos = np.zeros(256, dtype=np.int64)
    for start in range(0, flat.size, chunk_size):
        chunk = flat[start : start + chunk_size]
        new_values, positions = _first_seen_chunk(chunk, ~seen)
        if new_values.size:
            first_pos[new_values] = start + positions
            seen[new_values] = True
            if seen.all():
                break
    present = np.flatnonzero(seen)
    order = np.argsort(first_pos[present], kind="stable")
    return [int(v) for v in present[order]]


@dataclass(frozen=True)
class PEExtractionContext:
    """The once-read bytes of one PE input, shared by all extraction layers.

    ``data`` is owned by this context for the lifetime of one analysis. It is
    never mutated, never cached anywhere else, and dropped with the object.

    ``parsed_binary`` adds the M19 lazily-cached LIEF parse of those bytes;
    ``byte_counts`` / ``first_seen_order`` / ``printable_runs`` add the M21
    lazily-cached byte-level statistics, ``overlay_counts`` /
    ``overlay_first_seen_order`` the M22 overlay-tail statistics keyed by the
    caller's own verified overlay offset, and ``pefile_binary`` the M23
    one-per-analysis ``pefile.PE`` parse shared by the EMBER feature path and
    the contract/raw-record path (identical configuration, verified in M23:
    pefile's module default ``fast_load=False`` is exactly what the contract
    layer used to pass explicitly). All the private state lives
    outside the dataclass fields (the object stays frozen, hashes, and
    reprs on ``data``/``file_path`` only) and dies with the object, so two
    analyses of the same path can never share parser or statistics state.
    """

    data: bytes
    #: The path the bytes were read from, kept only for error messages; the
    #: file is never re-read through it while a context exists.
    file_path: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "_parse_lock", threading.Lock())
        object.__setattr__(self, "_binary", None)
        object.__setattr__(self, "_parse_error", None)
        object.__setattr__(self, "_parsed", False)
        object.__setattr__(self, "_stats_lock", threading.Lock())
        object.__setattr__(self, "_stats_cache", dict[str, object]())
        object.__setattr__(self, "_pefile_lock", threading.Lock())
        object.__setattr__(self, "_pefile", None)
        object.__setattr__(self, "_pefile_error", None)
        object.__setattr__(self, "_pefile_parsed", False)

    @classmethod
    def from_file(cls, file_path: Path) -> "PEExtractionContext":
        """Read ``file_path`` once, raising ``OSError`` if that is impossible.

        The caller decides what an ``OSError`` means (the analyzer falls back
        to the legacy per-layer reads, whose error classifications are
        unchanged); this class performs no validation of the bytes and no
        truncation or limiting of its own.
        """
        return cls(data=file_path.read_bytes(), file_path=file_path)

    def parsed_binary(self) -> "lief.Binary | None":
        """The single LIEF PE parse of ``data`` per context (M19).

        The first caller pays the parse; every later caller receives the
        identical parsed object. Failures are cached too, under the same
        rule: a ``None`` result stays ``None`` and a parser exception is
        re-raised, so a second consumer cannot silently retry the parse and
        accidentally restore the duplicate work (or observe a different
        verdict than the first). Import errors are cached like any other
        failure -- availability is checked by the consumers' own probes
        before they reach for the cache, so a missing LIEF never touches this
        method at all.

        The returned object is a read-only resource by contract: the only
        sanctioned consumers (the static-indicator extractor and the M10
        structural validator) only *read* properties from it. Anything that
        would mutate the binary must not share a context.
        """
        with self._parse_lock:  # type: ignore[attr-defined]
            if self._parsed:  # type: ignore[attr-defined]
                if self._parse_error is not None:  # type: ignore[attr-defined]
                    raise self._parse_error  # type: ignore[attr-defined]
                return self._binary  # type: ignore[attr-defined]
            try:
                import lief

                binary = lief.PE.parse(self.data)
                object.__setattr__(self, "_binary", binary)
            except Exception as exc:  # noqa: BLE001 - cached & re-raised verbatim
                object.__setattr__(self, "_parse_error", exc)
            finally:
                object.__setattr__(self, "_parsed", True)
            if self._parse_error is not None:  # type: ignore[attr-defined]
                raise self._parse_error  # type: ignore[attr-defined]
            return self._binary  # type: ignore[attr-defined]

    # ------------------------------------------------------------------ M21

    def _stats_once(self, key: str, compute) -> object:
        """Compute-and-cache one byte-statistic at most once per context.

        Lock-protected like ``parsed_binary``: whichever consumer (or thread)
        reaches for the statistic first pays the full-buffer pass; later
        consumers receive the identical cached object. The cache dict is
        typed as ``object`` values and lives and dies with the context.
        """
        with self._stats_lock:  # type: ignore[attr-defined]
            cache = self._stats_cache  # type: ignore[attr-defined]
            if key in cache:
                return cache[key]
            value = compute()
            cache[key] = value
            return value

    def byte_counts(self) -> np.ndarray:
        """The 256-bin byte-frequency histogram of ``data``, computed once.

        One ``np.bincount`` pass over the whole snapshot; the identical int64
        array that ``thrember.ByteHistogram`` and the PE contract layer's
        ``_histogram``/``_general`` previously re-derived per consumer. The
        array is treated as immutable by every consumer -- none of them
        writes into it -- so handing the same object around cannot drift.
        """
        def _count() -> np.ndarray:
            return np.bincount(
                np.frombuffer(self.data, dtype=np.uint8), minlength=256
            )

        return self._stats_once("byte_counts", _count)  # type: ignore[return-value]

    def first_seen_order(self) -> list[int]:
        """Byte values ordered by their first appearance in ``data``.

        Reproduces the iteration order CPython's ``Counter`` showed already
        thrember's general-info entropy while iterating ``Counter.values()``:
        values appear in the order each value was *first seen* scanning from
        the start. ``np.unique(flat, return_index=True)`` yields each unique
        value with the index of its first occurrence; sorting those indices
        recovers the appearance order exactly.

        M25: the appearance order is derived by the chunked first-seen
        engine (:func:`_first_seen_order`) instead of a full-buffer
        ``np.unique`` sort -- same order for every input (the engine's own
        single-chunk path *is* the old implementation, and the chunked
        records are sorted by absolute first position exactly as the old
        sort did), computed from bounded 32 KiB steps with early
        termination once every byte value's first occurrence is known.
        """
        def _order() -> list[int]:
            return _first_seen_order(
                np.frombuffer(self.data, dtype=np.uint8)
            )

        return self._stats_once("first_seen_order", _order)  # type: ignore[return-value]

    def share_printable_runs(self, runs: list[bytes]) -> None:
        """Donate already-extracted printable runs (first donation wins).

        The EMBER layer's string stage extracts the same printable runs as
        the contract layer needs; when both run inside one analysis the
        first extraction can hand its list over and the other consumer skips
        its own pass. Donations arriving after anyone cached a result are
        ignored -- the cached value cannot be invalidated, only never used,
        and the semantics guarantee (identical regex over identical bytes)
        makes any single value correct for all consumers.
        """
        with self._stats_lock:  # type: ignore[attr-defined]
            if "printable_runs" not in self._stats_cache:  # type: ignore[attr-defined]
                self._stats_cache["printable_runs"] = list(runs)  # type: ignore[attr-defined]

    def printable_runs(self) -> list[bytes]:
        """The printable ``\\x20-\\x7f`` runs of ``data``, min length 5.

        Lazily computed from the snapshot with the same byte class and
        minimum length both extraction layers already use, or reused from a
        donated :meth:`share_printable_runs` extraction. Consumers convert
        and summarize per their own conventions (each list element is a
        contiguous byte run; no offsets or ordering guarantees beyond left-
        to-right scan order).

        M26: the fallback scan is the vectorized run-boundary engine
        (:func:`_printable_runs`) -- same runs, same order, fresh ``bytes``
        per element -- instead of the whole-buffer regex ``finditer``.
        """
        def _extract() -> list[bytes]:
            return _printable_runs(self.data)

        return self._stats_once("printable_runs", _extract)  # type: ignore[return-value]

    # ------------------------------------------------------- M22: overlay

    def overlay_counts(self, start: int) -> np.ndarray:
        """The 256-bin byte-frequency histogram of ``data[start:]`` (M22).

        thrember's ``SectionInfo`` and the PE contract layer's
        ``_section_block`` compute their overlay tail boundary with
        pefile's ``get_overlay_data_start_offset`` over *their own* parse of
        the same snapshot; both layers proved to derive the identical offset
        (the algorithm is deterministic in the section table, optional-header
        size and data directories, and `fast_load` does not change it). Each
        layer keeps deriving the offset itself -- the boundary logic stays
        where it always was -- and hands only the offset here. The memo is
        keyed by that offset, so should the two parses ever produce different
        offsets for the same bytes, each simply computes and uses its own
        statistics: sharing happens only at exactly the same offset, never
        by assumption.

        The counts come from one ``np.bincount`` over a zero-copy view of
        the snapshot (the whole file is never copied). Callers must pass a
        valid in-range start (both production callers already guard:
        ``offset is not None and offset < len(data)``); a misuse of that
        contract raises instead of silently producing a zero histogram for a
        nonexistent range.
        """
        def _count() -> np.ndarray:
            view = np.frombuffer(self.data, dtype=np.uint8)[start:]
            return np.bincount(view, minlength=256)

        self._check_overlay_start(start)
        return self._stats_once(f"overlay_counts:{start}", _count)  # type: ignore[return-value]

    def overlay_first_seen_order(self, start: int) -> list[int]:
        """Values of ``data[start:]`` in first-seen order (M22).

        Reproduces the iteration order CPython's ``Counter`` produced over
        ``bytearray(overlay)`` while thrember's ``SectionInfo`` walks
        ``Counter.values()`` to build its overlay entropy float -- same
        first-seen-order reproduction as :meth:`first_seen_order`, scoped to
        the overlay tail. Only the EMBER overlay float needs it. M25: both
        scoped and whole-buffer orders derive from the same chunked engine
        (:func:`_first_seen_order`).
        """
        def _order() -> list[int]:
            return _first_seen_order(
                np.frombuffer(self.data, dtype=np.uint8)[start:]
            )

        self._check_overlay_start(start)
        return self._stats_once(f"overlay_first_seen:{start}", _order)  # type: ignore[return-value]

    def _check_overlay_start(self, start: int) -> None:
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise TypeError(f"overlay start must be a non-negative int: {start!r}")
        if start >= len(self.data):
            raise ValueError(
                f"overlay start {start} is out of range for "
                f"{len(self.data)} bytes; callers guard "
                f"offset < len(data) before asking for overlay statistics"
            )

    # ------------------------------------------------- M23: shared pefile

    def pefile_binary(self) -> "pefile.PE":
        """The pefile parse of the snapshot, built once (M23).

        Before M23 the EMBER layer's extractor and the PE contract layer each
        constructed their own ``pefile.PE`` over the same immutable snapshot
        (identical configuration: pefile's module default ``fast_load=False``,
        which performs the same ``full_load()`` the contract layer's explicit
        constructor argument triggered). :meth:`pefile_binary` builds the
        single compatible parse at most once per context, thread-guarded like
        the M19 LIEF accessor, and caches *both* outcomes:

        - success: every consumer receives the identical instance. The object
          is read-only by all consumers (both use it observationally; the
          only state-changing call ever made on it was the contract's
          ``close()``, which for a ``data=bytes`` parse is a no-op beyond
          ``gc.collect()`` -- ownership shifts to this context, whose death
          releases the object, mirroring the M19 LIEF binary);
        - failure: the same exception object is re-raised to every later
          caller, so each consumer keeps its *own* established classification
          (thrember treats a failed parse as ``pe=None``; the contract layers
          its ``PEFeatureExtractionError`` fallbacks) without any second
          construction attempt.
        """
        def _build() -> "pefile.PE":
            import pefile

            return pefile.PE(data=self.data, fast_load=False)

        with self._pefile_lock:  # type: ignore[attr-defined]
            if self._pefile_parsed:  # type: ignore[attr-defined]
                if self._pefile_error is not None:  # type: ignore[attr-defined]
                    raise self._pefile_error  # type: ignore[attr-defined]
                return self._pefile  # type: ignore[attr-defined]
            try:
                value = _build()
                object.__setattr__(self, "_pefile", value)
                return value
            except BaseException as error:
                object.__setattr__(self, "_pefile_error", error)
                raise
            finally:
                object.__setattr__(self, "_pefile_parsed", True)

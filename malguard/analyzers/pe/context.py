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
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import lief


@dataclass(frozen=True)
class PEExtractionContext:
    """The once-read bytes of one PE input, shared by all extraction layers.

    ``data`` is owned by this context for the lifetime of one analysis. It is
    never mutated, never cached anywhere else, and dropped with the object.

    ``parsed_binary`` adds the M19 lazily-cached LIEF parse of those bytes;
    the private state it needs lives outside the dataclass fields (the object
    stays frozen, hashes, and reprs on ``data``/``file_path`` only) and dies
    with the object, so two analyses of the same path can never share parser
    state.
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

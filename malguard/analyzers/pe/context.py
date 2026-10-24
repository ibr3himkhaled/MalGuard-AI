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

Parser sharing beyond raw bytes is documented in the analyzer docstring:
LIEF, thrember and pefile are third-party libraries with their own parse
entry points (LIEF's from use-site, thrember's internal, pefile's strict
class identity); only the *bytes* can be shared safely across them, so each
still performs its own single parse -- but always over the same snapshot,
and always from memory where the library API accepts it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PEExtractionContext:
    """The once-read bytes of one PE input, shared by all extraction layers.

    ``data`` is owned by this context for the lifetime of one analysis. It is
    never mutated, never cached anywhere else, and dropped with the object.
    """

    data: bytes
    #: The path the bytes were read from, kept only for error messages; the
    #: file is never re-read through it while a context exists.
    file_path: Path

    @classmethod
    def from_file(cls, file_path: Path) -> "PEExtractionContext":
        """Read ``file_path`` once, raising ``OSError`` if that is impossible.

        The caller decides what an ``OSError`` means (the analyzer falls back
        to the legacy per-layer reads, whose error classifications are
        unchanged); this class performs no validation of the bytes and no
        truncation or limiting of its own.
        """
        return cls(data=file_path.read_bytes(), file_path=file_path)

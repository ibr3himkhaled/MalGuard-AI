"""EMBER2024 PE (Feature Version 3) extraction for MalGuard Win64 runtime.

The official EMBER2024 corpus publishes ``Win64`` rows as pre-extracted raw
feature groups.  The same groups are reproduced from a PE buffer by
``thrember.features.PEFeatureExtractor``; that extractor is the single source
of truth for both training and inference so a Win64 vector is built by exactly
one implementation.

Contract: 2,568 ordered features across the twelve EMBER2024 PE groups
(``general``, ``histogram``, ``byteentropy``, ``strings``, ``header``,
``section``, ``imports``, ``exports``, ``datadirectories``, ``richheader``,
``authenticode``, ``pefilewarnings``).

This module deliberately does **not** reuse the ELF feature contract: the ELF
extractor covers a 619-dimension subset of a different file format and must
never be used to score PE uploads.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from malguard.analyzers.pe.context import PEExtractionContext

#: Extractor identity recorded in the schema contract.
EXTRACTOR_NAME = "thrember.features.PEFeatureExtractor"
EXTRACTOR_VERSION = "0.1.0"

#: First two bytes of every PE/DOS executable.
PE_MAGIC = b"MZ"

#: The EMBER2024 PE Feature Version 3 groups and their widths, in vector order.
#: Declared statically so importing the schema contract does not require the
#: optional ``thrember`` runtime dependency; :func:`_extractor` verifies the
#: installed extractor still matches these widths before any vector is built.
FEATURE_GROUP_DIMS: tuple[tuple[str, int], ...] = (
    ("general", 7),
    ("histogram", 256),
    ("byteentropy", 256),
    ("strings", 177),
    ("header", 74),
    ("section", 224),
    ("imports", 1282),
    ("exports", 129),
    ("datadirectories", 34),
    ("richheader", 33),
    ("authenticode", 8),
    ("pefilewarnings", 88),
)

_EXTRACTOR: Any | None = None
#: The application-owned extractor (M20-M28 substitutions) used inside a shared
#: analysis. It emits the identical 2,568-dim vector but streams string runs
#: instead of materialising the whole file several times over.
_SHARED_EXTRACTOR: Any | None = None


def _shared_extractor() -> Any:
    """The context-aware extractor, with the same schema check as :func:`_extractor`."""
    global _SHARED_EXTRACTOR
    if _SHARED_EXTRACTOR is None:
        from malguard.ml.universal_features import _get_extractor

        extractor = _get_extractor()
        actual = tuple((feature.name, feature.dim) for feature in extractor.features)
        if actual != FEATURE_GROUP_DIMS:
            raise AssertionError(
                f"shared thrember extractor contract changed: {actual!r}"
            )
        _SHARED_EXTRACTOR = extractor
    return _SHARED_EXTRACTOR


def _extractor() -> Any:
    """Lazily construct the process-wide EMBER extractor.

    Construction reads thrember's ``pefile_warnings.txt`` vocabulary, so it is
    deferred until the first Win64 analysis rather than at import time.  The
    installed extractor is checked against :data:`FEATURE_GROUP_DIMS` so a
    dependency upgrade cannot silently change the vector contract.
    """
    global _EXTRACTOR
    if _EXTRACTOR is None:
        try:
            from malguard.ml.universal_features import (
                _ensure_thrember_signify_compatibility,
            )

            _ensure_thrember_signify_compatibility()
            from thrember.features import PEFeatureExtractor
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError(
                "the Win64 EMBER PE extractor requires the 'thrember' package"
            ) from exc

        extractor = PEFeatureExtractor()
        actual = tuple((feature.name, feature.dim) for feature in extractor.features)
        if actual != FEATURE_GROUP_DIMS:
            raise AssertionError(
                f"installed thrember extractor contract changed: {actual!r}"
            )
        _EXTRACTOR = extractor
    return _EXTRACTOR


def _feature_names() -> list[str]:
    """Ordered names for every EMBER2024 PE feature, group by group."""
    names: list[str] = []
    for group, dim in FEATURE_GROUP_DIMS:
        names.extend(f"ember_pe_{group}_{index}" for index in range(dim))
    return names


#: The complete, ordered EMBER2024 PE Feature Version 3 vector (2,568 dims).
EMBER_PE_FEATURE_NAMES: tuple[str, ...] = tuple(_feature_names())


def detect_pe(data: bytes | bytearray | memoryview) -> bool:
    """True when ``data`` starts with the DOS ``MZ`` signature."""
    view = memoryview(data)
    return len(view) >= 2 and bytes(view[:2]) == PE_MAGIC


def extract_ember_pe_features(
    data: bytes | bytearray | memoryview,
    *,
    context: "PEExtractionContext | None" = None,
) -> dict[str, float]:
    """Extract the ordered EMBER2024 PE v3 vector from raw bytes.

    Raises ``ValueError`` for a buffer without an ``MZ`` signature so a
    non-PE upload can never be assigned a Win64 probability.  Deterministic:
    the same bytes produce the same vector on any platform.

    With ``context`` the shared, parity-tested extractor substitutes streamed
    byte statistics for the whole-buffer passes.  The emitted vector is
    bit-identical to the standalone thrember extractor; only peak memory and
    runtime differ.  Without a context every call behaves exactly as before.
    """
    raw = bytes(data)
    if not detect_pe(raw):
        raise ValueError("not a PE buffer (missing MZ signature)")

    if context is None:
        vector = _extractor().feature_vector(raw)
    else:
        # The substitutions consult a thread-local published only for the
        # duration of one synchronous call (same pattern as
        # ``extract_universal_features``). Restore the previous value so a
        # nested or failed call cannot leak state into later analyses.
        from malguard.ml.universal_features import _CURRENT_ANALYSIS

        previous = getattr(_CURRENT_ANALYSIS, "context", None)
        _CURRENT_ANALYSIS.context = context
        try:
            # Let the shared pefile/byte statistics recognise the snapshot.
            snapshot = context.data if context.data is raw else raw
            vector = _shared_extractor().feature_vector(snapshot)
        finally:
            _CURRENT_ANALYSIS.context = previous
    if vector.shape != (len(EMBER_PE_FEATURE_NAMES),):
        raise AssertionError(
            f"EMBER PE extractor returned {vector.shape}; expected "
            f"({len(EMBER_PE_FEATURE_NAMES)},)"
        )
    return {
        name: float(value)
        for name, value in zip(EMBER_PE_FEATURE_NAMES, vector, strict=True)
    }


def raw_record_to_vector(record: dict[str, Any]) -> Any:
    """Convert one pre-extracted EMBER2024 JSON row into its feature vector.

    Training reads the published raw groups rather than re-parsing bytes; the
    ordering is produced by the same extractor that serves inference.
    """
    extractor = _extractor()
    return extractor.process_raw_features(record)


__all__ = [
    "EMBER_PE_FEATURE_NAMES",
    "EXTRACTOR_NAME",
    "EXTRACTOR_VERSION",
    "PE_MAGIC",
    "detect_pe",
    "extract_ember_pe_features",
    "raw_record_to_vector",
]

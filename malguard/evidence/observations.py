"""Bounded extraction observations: analyzer values outside the model contract.

The model input vector is persisted as schema identity, names and counts, never
as a value list. Everything else a format analyzer measures -- an APK archive
inventory, declared manifest permissions, PE signature metadata -- exists only
in the dict the analyzer returns during the run. Without this projection those
observations are dropped after the analysis and the Evidence Explorer has
nothing to show beyond aggregate counts.

This module projects exactly those **declared non-contract** names (the
extraction envelope's ``extra_names``) into the analysis evidence envelope at
analysis time. It never runs an analyzer, never re-reads the file, and never
invents a value: a name that is not present stays absent.

Bounds are explicit because the payload is persisted per analysis: names,
list/dict entries, string length and nesting depth are capped, and non-finite
floats become text so the stored JSON stays valid for every consumer. The caps
match what the source analyzers already publish (the APK archive inventory
itself keeps at most 512 entries).
"""

from __future__ import annotations

import math
from typing import Any, Iterable

#: Version of this projection's shape, echoed on the envelope section.
OBSERVATIONS_VERSION = "1"

#: Declared extensions projected per analysis. APK declares 22, PE 20, PDF 15;
#: the cap bounds a hostile analyzer that declares a huge non-contract set.
MAX_PROJECTED_NAMES = 64
#: Entries kept from any one list or mapping value.
MAX_ITEMS = 256
#: Characters kept from one string value (member names, permission names, reasons).
MAX_STRING = 300
#: Nesting kept below the top-level value. Deeper structure is named, not guessed.
MAX_DEPTH = 3


def _plain(value: Any, depth: int = 0) -> Any:
    """A JSON-safe copy of one observed value, bounded at every level."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        # JSON has no NaN/Infinity literal; a browser parser rejects it. The
        # text form keeps the fact visible instead of silently zeroing it.
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, str):
        return value if len(value) <= MAX_STRING else value[:MAX_STRING] + "…"
    if depth >= MAX_DEPTH:
        return "<nested value omitted>"
    if isinstance(value, (list, tuple)):
        return [_plain(item, depth + 1) for item in list(value)[:MAX_ITEMS]]
    if isinstance(value, dict):
        return {
            str(key): _plain(item, depth + 1)
            for key, item in list(value.items())[:MAX_ITEMS]
        }
    # An unexpected object type is named, never coerced into a plausible value.
    return f"<{type(value).__name__}>"


def build_extraction_observations(
    features: Any, names: Iterable[str] | None
) -> dict[str, Any] | None:
    """Project declared non-contract analyzer values, or ``None`` when none.

    ``names`` is the extraction envelope's ``extra_names``: the keys the
    extractor itself declared as outside the routed model's contract. A name
    the analyzer did not actually produce is skipped, so a stale declaration
    cannot fabricate an observation; it is still listed in ``omitted_names``
    with the names cut by the projection cap, so the explorer can say what was
    declared and not stored.
    """
    if not isinstance(features, dict) or not names:
        return None
    declared = sorted({str(name) for name in names})
    selected = [name for name in declared if name in features][:MAX_PROJECTED_NAMES]
    if not selected:
        return None
    values = {name: _plain(features[name]) for name in selected}
    omitted = sorted(name for name in declared if name not in values)
    return {
        "observations_version": OBSERVATIONS_VERSION,
        "source": "extraction_observations",
        "values": values,
        "omitted_names": omitted,
    }

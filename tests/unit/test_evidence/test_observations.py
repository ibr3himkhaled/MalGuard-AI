"""Extraction observations: declared analyzer values, bounded and honest.

Pinned behaviour:

* only names the extractor itself declared outside the model contract are
  projected, and only when the analyzer actually produced them;
* the payload is plain JSON (no NaN/Infinity), always bounded, and every
  observation left out of the bound is named rather than silently missing;
* absence stays absence: no analyzer output means ``None``, never an empty
  success-shaped section.
"""

from __future__ import annotations

import json
import math

from malguard.evidence.observations import (
    MAX_ITEMS,
    MAX_PROJECTED_NAMES,
    MAX_STRING,
    build_extraction_observations,
)


def test_no_declared_names_means_no_section() -> None:
    assert build_extraction_observations({"num_activities": 1}, None) is None
    assert build_extraction_observations({"num_activities": 1}, ()) is None
    assert build_extraction_observations(None, ("num_activities",)) is None
    assert build_extraction_observations("not a dict", ("a",)) is None


def test_a_declared_name_the_analyzer_did_not_produce_is_not_fabricated() -> None:
    assert build_extraction_observations({}, ("permission_details",)) is None
    section = build_extraction_observations(
        {"num_activities": 1}, ("num_activities", "permission_details")
    )
    assert section is not None
    assert section["values"] == {"num_activities": 1}
    assert section["omitted_names"] == ["permission_details"]


def test_values_are_plain_json_even_with_non_finite_floats() -> None:
    section = build_extraction_observations(
        {"entropy": math.nan, "ratio": math.inf, "ok": 1.5},
        ("entropy", "ratio", "ok"),
    )
    assert section is not None
    assert section["values"]["entropy"] == "nan"
    assert section["values"]["ratio"] == "inf"
    assert section["values"]["ok"] == 1.5
    text = json.dumps(section)
    assert "NaN" not in text and "Infinity" not in text


def test_large_values_are_bounded_and_the_bound_is_stated() -> None:
    section = build_extraction_observations(
        {
            "entries": [{"name": f"e{i}"} for i in range(MAX_ITEMS + 10)],
            "reason": "x" * (MAX_STRING + 100),
            "deep": {"a": {"b": {"c": {"d": 1}}}},
        },
        ("entries", "reason", "deep"),
    )
    assert section is not None
    assert len(section["values"]["entries"]) == MAX_ITEMS
    assert section["values"]["reason"].endswith("…")
    assert len(section["values"]["reason"]) == MAX_STRING + 1
    # Past the depth bound the value is named, not flattened into a plausible
    # scalar.
    assert section["values"]["deep"]["a"]["b"]["c"] == "<nested value omitted>"


def test_the_projection_cap_is_stated_not_silent() -> None:
    features = {f"name_{index}": index for index in range(MAX_PROJECTED_NAMES + 6)}
    section = build_extraction_observations(features, tuple(features))
    assert section is not None
    assert len(section["values"]) == MAX_PROJECTED_NAMES
    assert len(section["omitted_names"]) == 6
    # Nothing was invented: every recorded name came from the input.
    assert set(section["values"]) <= set(features)

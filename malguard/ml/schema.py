from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import cast

from malguard.common.types import FeatureVector

#: A model may only be trusted when *every* feature it was trained on is
#: actually supplied by the analyzer. Anything less means the vector the model
#: scores is not the vector it was trained on, and the resulting probability is
#: an artefact of padding rather than a measurement.
#:
#: When a schema declares an explicit ``required_keys`` set the same rule
#: applies to those keys only -- the remaining keys are documented optional
#: features that the training pipeline itself filled with ``0.0``.
REQUIRED_COVERAGE: float = 1.0


class FeatureSchemaMismatch(ValueError):
    """The extracted features are not a compatible input for the target model."""


def feature_schema_id(feature_names: list[str]) -> str:
    """Stable short identifier for a feature *set* (order independent).

    Retained for continuity with records written before milestone M3. It
    deliberately ignores ordering, so it cannot detect a reordered feature
    list -- use :func:`contract_schema_id` for that.
    """
    joined = "\n".join(sorted(feature_names)).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()[:16]


def contract_schema_id(
    *,
    schema_version: str,
    feature_names: list[str] | tuple[str, ...],
    dtype: str,
    extractor: str,
    extractor_version: str,
    missing_value_policy: str,
    preprocessing: str,
) -> str:
    """Order-sensitive identifier for a complete feature-schema contract.

    Covers the feature names *in their vector order* plus every property that
    changes what a feature value means. Reordering, renaming, changing the
    dtype, the extractor, the preprocessing or the missing-value policy all
    produce a different id.
    """
    payload = json.dumps(
        {
            "schema_version": schema_version,
            "feature_names": list(feature_names),
            "dtype": dtype,
            "extractor": extractor,
            "extractor_version": extractor_version,
            "missing_value_policy": missing_value_policy,
            "preprocessing": preprocessing,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class FeatureSchema:
    """A versioned, ordered feature-schema contract."""

    schema_version: str
    label: str
    feature_names: tuple[str, ...]
    required_keys: frozenset[str]
    optional_keys: frozenset[str]
    dtype: str
    extractor: str
    extractor_version: str
    preprocessing: str
    missing_value_policy: str
    compatible_models: tuple[str, ...] = ()

    @property
    def schema_id(self) -> str:
        return contract_schema_id(
            schema_version=self.schema_version,
            feature_names=self.feature_names,
            dtype=self.dtype,
            extractor=self.extractor,
            extractor_version=self.extractor_version,
            missing_value_policy=self.missing_value_policy,
            preprocessing=self.preprocessing,
        )

    @property
    def names_id(self) -> str:
        """Order-insensitive id, as written by ``feature_schema_id``."""
        return feature_schema_id(list(self.feature_names))

    def describes(self, feature_names: list[str] | tuple[str, ...]) -> bool:
        """True when ``feature_names`` matches this contract exactly, in order."""
        return tuple(feature_names) == self.feature_names


def _is_coercible(value: object) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return True
    try:
        # Type-only narrowing: the isinstance guards above already handled the
        # numeric cases, and what remains is whatever else float() accepts. The
        # cast satisfies mypy without changing which values are tried.
        # ``OverflowError`` is caught on purpose: a numeric object whose float()
        # conversion overflows (e.g. an int beyond float64's range reached
        # through a non-``int`` type such as ``fractions.Fraction``) cannot be a
        # model input either, and the gate must refuse it, not crash on it.
        float(cast("str | bytes | bytearray", value))
    except (TypeError, ValueError, OverflowError):
        return False
    return True


def _is_finite(value: object) -> bool:
    """Whether ``value`` is a coercible, finite float64 measurement.

    ``float('nan')`` and ``float('inf')`` are coercible but are not
    measurements. A vector containing one must not be padded, rounded or
    scored: a model handed a non-finite column produces a probability that is
    an artefact of the input, not a classification, so the gate refuses before
    the model is reached.

    The same refusal applies to a value too *large* for float64: ``int`` is
    part of the feature-value union, and ``float(10**400)`` raises
    ``OverflowError`` rather than returning ``inf`` the way a *string* like
    ``"1e999"`` does. Without catching it, a schema check would crash with a
    raw ``OverflowError`` on the one numeric kind it cannot represent, instead
    of returning the refusal report its contract promises. Such a value is
    reported in the ``nonfinite`` bucket -- from the model's point of view it
    is exactly as unusable as an infinity.
    """
    if isinstance(value, bool):
        return True
    try:
        return math.isfinite(float(cast("str | bytes | bytearray", value)))
    except (TypeError, ValueError, OverflowError):
        return False


@dataclass(frozen=True)
class SchemaCompatibility:
    compatible: bool
    schema_id: str
    model_label: str
    expected_count: int
    provided_count: int
    matched_count: int
    missing: tuple[str, ...]
    uncoercible: tuple[str, ...]
    required_count: int = 0
    zero_filled: tuple[str, ...] = ()
    nonfinite: tuple[str, ...] = ()

    @property
    def coverage(self) -> float:
        if self.expected_count == 0:
            return 0.0
        return self.matched_count / self.expected_count

    def describe(self) -> str:
        if self.compatible:
            parts = [
                f"{self.model_label} accepts {self.expected_count} features "
                f"(schema {self.schema_id})",
                f"analyzer supplied {self.provided_count}",
                f"{self.matched_count} matched ({self.coverage:.1%} present)",
            ]
            if self.zero_filled:
                parts.append(
                    f"{len(self.zero_filled)} documented optional key(s) zero-filled"
                )
            return "feature schema accepted: " + "; ".join(parts)

        parts = [
            f"{self.model_label} expects {self.expected_count} features "
            f"(schema {self.schema_id})",
            f"analyzer supplied {self.provided_count}",
            f"{self.matched_count} matched ({self.coverage:.1%} coverage)",
        ]
        if self.missing:
            shown = ", ".join(self.missing[:5])
            more = "" if len(self.missing) <= 5 else f" (+{len(self.missing) - 5} more)"
            parts.append(f"missing: {shown}{more}")
        if self.uncoercible:
            shown = ", ".join(self.uncoercible[:5])
            parts.append(f"non-numeric: {shown}")
        if self.nonfinite:
            shown = ", ".join(self.nonfinite[:5])
            parts.append(f"non-finite: {shown}")
        return "feature schema mismatch: " + "; ".join(parts)


def check_feature_schema(
    features: FeatureVector,
    expected_names: list[str],
    model_label: str = "model",
    required_names: frozenset[str] | set[str] | None = None,
) -> SchemaCompatibility:
    """Validate that ``features`` is a valid, numeric input for a model.

    ``required_names`` narrows the check to an explicit subset of
    ``expected_names``. Those keys must be present; the remaining expected
    keys are optional and are recorded in ``zero_filled`` rather than treated
    as a mismatch -- mirroring ``flat.get(k, 0.0)`` in ``train_universal.py``.
    When it is ``None`` every expected name is required, which is the strict
    behaviour milestone M2 introduced.
    """
    provided = set(features)
    expected = list(expected_names)
    if required_names is None:
        required = set(expected)
    else:
        required = set(required_names) & set(expected)

    missing_required = tuple(
        name for name in expected if name in required and name not in provided
    )
    missing_optional = tuple(
        name for name in expected if name not in required and name not in provided
    )
    matched = [name for name in expected if name in provided]
    uncoercible = tuple(name for name in matched if not _is_coercible(features[name]))
    nonfinite = tuple(
        name
        for name in matched
        if _is_coercible(features[name]) and not _is_finite(features[name])
    )

    coverage = (len(matched) / len(expected)) if expected else 0.0
    coverage_floor = REQUIRED_COVERAGE if required_names is None else 0.0
    compatible = (
        bool(expected)
        and not missing_required
        and not uncoercible
        and not nonfinite
        and coverage >= coverage_floor
    )
    return SchemaCompatibility(
        compatible=compatible,
        schema_id=feature_schema_id(expected),
        model_label=model_label,
        expected_count=len(expected),
        provided_count=len(provided),
        matched_count=len(matched),
        missing=missing_required,
        uncoercible=uncoercible,
        required_count=len(required),
        zero_filled=missing_optional,
        nonfinite=nonfinite,
    )

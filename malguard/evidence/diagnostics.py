"""Feature-quality and coverage diagnostics (M11 WS-E).

A bounded, read-only observer over an already-extracted feature dict. It
answers "what does this extraction look like" without touching the vector:

* missing expected (required) contract keys,
* unexpected names the contract does not declare,
* non-finite numeric values (NaN / ±inf),
* values that are neither numeric nor boolean (type mismatches),
* extremely large finite magnitudes (heuristic),
* zero-valued coverage across observed contract keys (heuristic),
* contract-version echo and extraction-error passthrough.

Hard rules baked into the design:

1. **Read-only.** The dict passed in is never mutated, reordered, repaired,
   normalized or replaced; the code never writes to it, and the model input
   downstream is the exact object the analyzer returned.
2. **No values.** The report stores feature *names* (bounded per issue) and
   counts -- never the numeric vector, raw file data, or vectors echoed back.
3. **Diagnostics, not enforcement.** A warning here cannot refuse, gate,
   re-route or alter a verdict. The M10 refusal gate stays a dry-run.
4. **Heuristics are labelled.** The all-zero and extreme-value checks are
   software heuristics with no validated relationship to detection quality;
   they are flagged as such everywhere they appear.
5. **Robust against hostile values.** NaN, ±inf, 1e300, non-numeric types,
   weird objects: each check catches its own failures and records them as
   warnings rather than raising out of the layer.

Synthetic diagnostics are software-contract evidence only; they are not
proof of real-world detection performance.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from malguard.common.versions import version_supported

#: Version of this diagnostics contract.
DIAGNOSTICS_VERSION = "1"

#: Maximum feature names listed per issue; larger populations are summarized
#: by their counts. Contract feature names are public identifiers, but a
#: response payload should stay inspectable rather than exhaustive.
MAX_LISTED_NAMES = 20

#: Heuristic bound for "extremely large": |value| beyond this is reported
#: independently of the non-finite check. Deliberately printed and labelled
#: as a heuristic, not a validated rule.
EXTREME_MAGNITUDE = 1e12

#: Machine-keyed warnings. Diagnostic, never enforcement.
WARNING_KEYS = (
    "missing_required_features",
    "unexpected_feature_names",
    "non_finite_values",
    "type_mismatches",
    "extreme_values_heuristic",
    "zero_valued_coverage_heuristic",
    "extraction_error",
)


def _finite(value: Any) -> bool:
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError, OverflowError):
        return False


def _bounded(names: list[str]) -> list[str]:
    """Sorted, truncated, deduplicated name list."""
    return sorted(set(names))[:MAX_LISTED_NAMES]


@dataclass(frozen=True)
class FeatureDiagnosticsReport:
    """Aggregate feature-quality findings. Names and counts only."""

    source: str = "feature_diagnostics"
    diagnostics_version: str = DIAGNOSTICS_VERSION
    observed_count: int = 0
    contract_id: str | None = None
    contract_version: str | None = None
    expected_contracts: int | None = None
    missing_required_count: int = 0
    missing_required: tuple[str, ...] = ()
    unexpected_count: int = 0
    unexpected_names: tuple[str, ...] = ()
    non_finite_count: int = 0
    non_finite_names: tuple[str, ...] = ()
    type_mismatch_count: int = 0
    type_mismatch_names: tuple[str, ...] = ()
    extreme_count: int = 0
    extreme_names: tuple[str, ...] = ()
    zero_valued_count: int = 0
    #: Share of *observed* contract keys whose value is exactly zero. A
    #: heuristic: universal-contract extractors legitimately produce many
    #: structural zeros for ordinary files, so a high share is not an error.
    zero_valued_share: float | None = None
    warnings: tuple[str, ...] = ()
    extraction_error: str | None = None
    #: ``True`` only when this report itself could not be fully produced and
    #: a caller fell back to an explicit failure report.
    diagnostics_failed: bool = False
    diagnostics_failure: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "diagnostics_version": self.diagnostics_version,
            "source": self.source,
            "observed_count": self.observed_count,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "expected_count": self.expected_contracts,
            "missing_required_count": self.missing_required_count,
            "missing_required_names": list(self.missing_required),
            "unexpected_count": self.unexpected_count,
            "unexpected_names": list(self.unexpected_names),
            "non_finite_count": self.non_finite_count,
            "non_finite_names": list(self.non_finite_names),
            "type_mismatch_count": self.type_mismatch_count,
            "type_mismatch_names": list(self.type_mismatch_names),
            "extreme_value_count": self.extreme_count,
            "extreme_value_names": list(self.extreme_names),
            "zero_valued_count": self.zero_valued_count,
            "zero_valued_share": self.zero_valued_share,
            "warnings": list(self.warnings),
            "extraction_error": self.extraction_error,
            "diagnostics_failed": self.diagnostics_failed,
            "diagnostics_failure": self.diagnostics_failure,
        }

    @classmethod
    def from_dict(cls, data: Any) -> FeatureDiagnosticsReport | None:
        """Rebuild from :meth:`as_dict` output; ``None`` when absent/malformed.

        A report that declares a *different* diagnostics version is refused
        (M14 WS-F): its field semantics are not this contract's. A report
        that declares no version is a legacy record and is read as before.
        """
        if not isinstance(data, dict):
            return None
        if not version_supported(data, "diagnostics_version", DIAGNOSTICS_VERSION):
            return None
        try:
            return cls(
                source=str(data.get("source", "feature_diagnostics")),
                diagnostics_version=str(
                    data.get("diagnostics_version", DIAGNOSTICS_VERSION)
                ),
                observed_count=int(data.get("observed_count", 0)),
                contract_id=data.get("contract_id"),
                contract_version=data.get("contract_version"),
                expected_contracts=data.get("expected_count"),
                missing_required_count=int(data.get("missing_required_count", 0)),
                missing_required=tuple(data.get("missing_required_names", ())),
                unexpected_count=int(data.get("unexpected_count", 0)),
                unexpected_names=tuple(data.get("unexpected_names", ())),
                non_finite_count=int(data.get("non_finite_count", 0)),
                non_finite_names=tuple(data.get("non_finite_names", ())),
                type_mismatch_count=int(data.get("type_mismatch_count", 0)),
                type_mismatch_names=tuple(data.get("type_mismatch_names", ())),
                extreme_count=int(data.get("extreme_value_count", 0)),
                extreme_names=tuple(data.get("extreme_value_names", ())),
                zero_valued_count=int(data.get("zero_valued_count", 0)),
                zero_valued_share=data.get("zero_valued_share"),
                warnings=tuple(data.get("warnings", ())),
                extraction_error=data.get("extraction_error"),
                diagnostics_failed=bool(data.get("diagnostics_failed", False)),
                diagnostics_failure=data.get("diagnostics_failure"),
            )
        except (KeyError, TypeError, ValueError):
            return None


def _contract_keys(contract: Any) -> tuple[list[str], list[str], str | None, str | None]:
    """``(required, optional, contract_id, contract_version)`` for a schema."""
    required = list(contract.required_keys) if hasattr(contract, "required_keys") else []
    optional = (
        list(contract.optional_keys) if hasattr(contract, "optional_keys") else []
    )
    contract_id = getattr(contract, "schema_id", None)
    contract_version = getattr(contract, "schema_version", None)
    return required, optional, contract_id, contract_version


def diagnose_features(
    features: Any,
    *,
    contract: Any | None = None,
    extraction: Any | None = None,
) -> FeatureDiagnosticsReport:
    """Build the diagnostics report for one extracted feature dict.

    ``contract`` is a schema-like object (``required_keys``/``optional_keys``,
    ``schema_id``, ``schema_version``) or ``None`` for analyzers outside the
    universal contract. ``extraction`` is an already-serialized extraction
    envelope dict (M10), used only to carry through its recorded extraction
    error and to draw the structural-missing-validation warning.

    ``features`` (when a dict) is observed read-only: every access is a plain
    lookup, no key is written, deleted or reordered.
    """
    warning_flags: set[str] = set()
    observed = features if isinstance(features, dict) else {}
    required: list[str] = []
    optional: list[str] = []
    contract_id = None
    contract_version = None
    if contract is not None:
        required, optional, contract_id, contract_version = _contract_keys(contract)

    missing_required: list[str] = []
    unexpected: list[str] = []
    contract_ids = set(required) | set(optional)
    for name in required:
        if name not in observed:
            missing_required.append(name)
    if contract is not None:
        for name in observed:
            if name not in contract_ids:
                unexpected.append(str(name))

    non_finite: list[str] = []
    type_mismatch: list[str] = []
    extreme: list[str] = []
    zero_valued: list[str] = []
    numeric_observed = 0
    zero_observed = 0

    for name, value in observed.items():
        key = str(name)
        is_bool = isinstance(value, bool)
        # Booleans are legal, coercible FeatureVector values (the schema gate
        # treats them the same way); dicts, lists and arbitrary objects are not.
        is_number = is_bool
        if not is_number and isinstance(value, (int, float)):
            is_number = True
        elif not is_number and isinstance(value, str):
            # Strings are a legal FeatureVector value type (static layer
            # identifiers); for contract keys they are a type mismatch only
            # when the value cannot be read as a number -- mirroring
            # ``_is_coercible`` in the schema gate.
            try:
                float(value)
                is_number = True
            except (TypeError, ValueError):
                is_number = False

        if is_number:
            numeric_observed += 1
            try:
                numeric = float(value)
            except (TypeError, ValueError, OverflowError):
                type_mismatch.append(key)
                continue
            if not math.isfinite(numeric):
                non_finite.append(key)
                continue
            if abs(numeric) > EXTREME_MAGNITUDE:
                extreme.append(key)
            if numeric == 0.0:
                zero_observed += 1
                if key in contract_ids:
                    zero_valued.append(key)
        else:
            type_mismatch.append(key)

    zero_valued_contract_observed = len(zero_valued)
    zero_share: float | None = None
    if contract is not None:
        observed_contract_keys = sum(1 for name in observed if name in contract_ids)
        if observed_contract_keys > 0:
            zero_share = round(zero_valued_contract_observed / observed_contract_keys, 4)

    if missing_required:
        warning_flags.add("missing_required_features")
    if unexpected:
        warning_flags.add("unexpected_feature_names")
    if non_finite:
        warning_flags.add("non_finite_values")
    if type_mismatch:
        warning_flags.add("type_mismatches")
    if extreme:
        warning_flags.add("extreme_values_heuristic")
    if (
        contract is not None
        and observed_contract_keys > 0
        and zero_share is not None
        and zero_share >= 0.999
    ):
        # Only a *wholly* zero vector is flagged. The universal contract's
        # 231 keys legitimately resolve to mostly structural zeros for
        # ordinary files, so shares like 0.9957 (all-zero + one observed
        # value) are not diagnostic of anything. Labelled heuristic.
        warning_flags.add("zero_valued_coverage_heuristic")

    extraction_error = None
    if isinstance(extraction, dict):
        raw_error = extraction.get("extraction_error")
        if raw_error:
            extraction_error = str(raw_error)
            warning_flags.add("extraction_error")

    return FeatureDiagnosticsReport(
        observed_count=len(observed),
        contract_id=str(contract_id) if contract_id else None,
        contract_version=str(contract_version) if contract_version else None,
        expected_contracts=len(contract_ids) or None,
        missing_required_count=len(missing_required),
        missing_required=tuple(_bounded(missing_required)),
        unexpected_count=len(unexpected),
        unexpected_names=tuple(_bounded(unexpected)),
        non_finite_count=len(non_finite),
        non_finite_names=tuple(_bounded(non_finite)),
        type_mismatch_count=len(type_mismatch),
        type_mismatch_names=tuple(_bounded(type_mismatch)),
        extreme_count=len(extreme),
        extreme_names=tuple(_bounded(extreme)),
        zero_valued_count=zero_valued_contract_observed,
        zero_valued_share=zero_share,
        warnings=tuple(sorted(warning_flags)),
        extraction_error=extraction_error,
    )


def failed_diagnostics(cause: BaseException) -> FeatureDiagnosticsReport:
    """An explicit failure report: diagnostics that could not be produced.

    Missing diagnostics must never be collapsed into a clean-but-empty
    report; this is the honest terminal marker for a diagnostics-stage crash,
    and the analysis itself is unaffected either way.
    """
    failure_text = str(cause)[:300] or type(cause).__name__
    return FeatureDiagnosticsReport(
        diagnostics_version=DIAGNOSTICS_VERSION,
        warnings=("diagnostics_stage_failed",),
        diagnostics_failed=True,
        diagnostics_failure=failure_text,
    )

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
from dataclasses import dataclass, field
from typing import Any

from malguard.common.versions import version_supported

#: Version of this diagnostics contract.
DIAGNOSTICS_VERSION = "1"

#: Maximum feature names listed per issue; larger populations are summarized
#: by their counts. Contract feature names are public identifiers, but a
#: response payload should stay inspectable rather than exhaustive.
MAX_LISTED_NAMES = 20

#: Maximum policy-filled names carried with their reason and value. This is a
#: separate, larger bound because the Explorer has to explain the *whole*
#: non-measured input set, not a sample of it; the count itself is unbounded.
MAX_POLICY_DETAIL = 256

#: Fill reasons. ``extractor_fallback`` means the format extractor emitted a
#: documented default because the input does not carry that source data;
#: ``contract_optional_default`` means the routed model's contract declares the
#: key optional and filled its documented inference default. Neither is a
#: measurement, and both were still model inputs.
FILL_EXTRACTOR_FALLBACK = "extractor_fallback"
FILL_CONTRACT_OPTIONAL = "contract_optional_default"

#: Heuristic bound for "extremely large": |value| beyond this is reported
#: independently of the non-finite check. Deliberately printed and labelled
#: as a heuristic, not a validated rule.
EXTREME_MAGNITUDE = 1e12

#: Machine-keyed warnings. Diagnostic, never enforcement.
WARNING_KEYS = (
    "missing_required_features",
    "unexpected_feature_names",
    "policy_filled_features",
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
    """Aggregate feature-quality findings. Names and counts only, plus the
    per-name fill reason and value for the policy-filled set."""

    source: str = "feature_diagnostics"
    diagnostics_version: str = DIAGNOSTICS_VERSION
    observed_count: int = 0
    #: Contract keys whose value was actually extracted. Excludes policy-filled
    #: defaults and unexpected names: those are present in the vector but are
    #: not measurements. ``None`` when no contract was supplied.
    measured_count: int | None = None
    contract_id: str | None = None
    contract_version: str | None = None
    expected_contracts: int | None = None
    missing_required_count: int = 0
    missing_required: tuple[str, ...] = ()
    unexpected_count: int = 0
    unexpected_names: tuple[str, ...] = ()
    #: Names a format-specific analyzer adds *outside* the contract on purpose
    #: (for example APK static metadata alongside the universal vector). They
    #: are declared by the extractor, so they are extensions rather than an
    #: unexpected contract violation. They are never part of the model input.
    extended_count: int = 0
    extended_names: tuple[str, ...] = ()
    #: True when ``extended_names`` is a sample of ``extended_count`` names.
    extended_names_truncated: bool = False
    #: Present names whose numeric value came from a policy default rather than
    #: a measurement (extraction provenance ``default_value_names`` and
    #: ``contract_default_value_names``). They look like observations in the
    #: vector; this is the only place that distinguishes them.
    policy_filled_count: int = 0
    policy_filled: tuple[str, ...] = ()
    #: Per-name detail for the policy-filled set, so a reader can see the exact
    #: value the model received and why it is not a measurement. Not truncated
    #: by ``MAX_LISTED_NAMES`` (only by ``MAX_POLICY_DETAIL``): the point is to
    #: explain the whole non-measured input set, not a sample.
    policy_filled_detail: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: ``complete`` / ``partial`` / ``failed`` / ``unknown``, copied from the
    #: extraction envelope. ``unknown`` means no envelope was supplied.
    model_input_status: str = "unknown"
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
            "measured_count": self.measured_count,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "expected_count": self.expected_contracts,
            "missing_required_count": self.missing_required_count,
            "missing_required_names": list(self.missing_required),
            "unexpected_count": self.unexpected_count,
            "unexpected_names": list(self.unexpected_names),
            "extended_count": self.extended_count,
            "extended_names": list(self.extended_names),
            "extended_names_truncated": self.extended_names_truncated,
            "policy_filled_count": self.policy_filled_count,
            "policy_filled_names": list(self.policy_filled),
            "policy_filled_detail": {
                name: dict(item) for name, item in self.policy_filled_detail.items()
            },
            "model_input_status": self.model_input_status,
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
                measured_count=(
                    int(data["measured_count"])
                    if data.get("measured_count") is not None
                    else None
                ),
                contract_id=data.get("contract_id"),
                contract_version=data.get("contract_version"),
                expected_contracts=data.get("expected_count"),
                missing_required_count=int(data.get("missing_required_count", 0)),
                missing_required=tuple(data.get("missing_required_names", ())),
                unexpected_count=int(data.get("unexpected_count", 0)),
                unexpected_names=tuple(data.get("unexpected_names", ())),
                extended_count=int(data.get("extended_count", 0)),
                extended_names=tuple(data.get("extended_names", ())),
                extended_names_truncated=bool(
                    data.get("extended_names_truncated", False)
                ),
                policy_filled_count=int(data.get("policy_filled_count", 0)),
                policy_filled=tuple(data.get("policy_filled_names", ())),
                policy_filled_detail={
                    str(name): dict(item)
                    for name, item in (
                        data.get("policy_filled_detail") or {}
                    ).items()
                    if isinstance(item, dict)
                },
                model_input_status=str(data.get("model_input_status", "unknown")),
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
    extended_names: Any | None = None,
) -> FeatureDiagnosticsReport:
    """Build the diagnostics report for one extracted feature dict.

    ``contract`` is a schema-like object (``required_keys``/``optional_keys``,
    ``schema_id``, ``schema_version``) or ``None`` for analyzers outside the
    universal contract. ``extraction`` is an already-serialized extraction
    envelope dict (M10), used only to carry through its recorded extraction
    error and to draw the structural-missing-validation warning.

    ``extended_names`` declares format-specific keys the extractor adds beside
    the contract. Declared extensions are counted apart from ``unexpected``:
    an APK's static metadata is intentional, while an undeclared key is a real
    contract surprise. Neither kind is part of the contract model input.

    ``features`` (when a dict) is observed read-only: every access is a plain
    lookup, no key is written, deleted or reordered.
    """
    warning_flags: set[str] = set()
    observed = features if isinstance(features, dict) else {}
    extensions = {str(name) for name in (extended_names or ())}
    required: list[str] = []
    optional: list[str] = []
    contract_id = None
    contract_version = None
    if contract is not None:
        required, optional, contract_id, contract_version = _contract_keys(contract)

    missing_required: list[str] = []
    unexpected: list[str] = []
    extended: list[str] = []
    contract_ids = set(required) | set(optional)
    for name in required:
        if name not in observed:
            missing_required.append(name)
    if contract is not None:
        for name in observed:
            if name in contract_ids:
                continue
            if str(name) in extensions:
                extended.append(str(name))
            else:
                unexpected.append(str(name))

    non_finite: list[str] = []
    type_mismatch: list[str] = []
    extreme: list[str] = []
    zero_valued: list[str] = []
    numeric_observed = 0
    zero_observed = 0

    for name, value in observed.items():
        key = str(name)
        if key in extensions and key not in contract_ids:
            # Declared format metadata (APK archive details, permission records)
            # is not a feature value and is never fed to a model. Judging its
            # type as a feature would manufacture a mismatch.
            continue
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
    policy_filled: list[str] = []
    fills: dict[str, str] = {}
    model_input_status = "unknown"
    if isinstance(extraction, dict):
        raw_status = extraction.get("status")
        if raw_status:
            model_input_status = str(raw_status)
        raw_error = extraction.get("extraction_error")
        if raw_error:
            extraction_error = str(raw_error)
            warning_flags.add("extraction_error")
        # Both collectors are guaranteed by the envelope to name only observed
        # features; intersect with the vector so a stale/corrupt record cannot
        # claim a fill for a value that is not present. A fill is also only a
        # *model-input* fill when the name belongs to the contract the routed
        # model reads: the PE analyzer records 68 optional ``bent_*`` defaults
        # for the 373-column Win32 contract, while a Win64 model reads the
        # 2,568 EMBER columns. Subtracting those out-of-contract names used to
        # report 2,500 measured inputs for a fully observed 2,568-column vector.
        #
        # The two collectors are read in order so the reason travels with the
        # name: a contract optional-key fill is the routed model's own
        # documented default and wins over an extractor fallback for the same
        # key, because the contract is the authority on what the model read.
        for key, reason in (
            ("default_value_names", FILL_EXTRACTOR_FALLBACK),
            ("contract_default_value_names", FILL_CONTRACT_OPTIONAL),
        ):
            raw_names = extraction.get(key)
            if isinstance(raw_names, (list, tuple)):
                for name in raw_names:
                    name = str(name)
                    if name not in observed:
                        continue
                    if contract is not None and name not in contract_ids:
                        continue
                    fills[name] = reason
        policy_filled.extend(fills)
    # A key can appear in both provenance lists; count it once.
    policy_filled = list(dict.fromkeys(policy_filled))
    if policy_filled:
        warning_flags.add("policy_filled_features")

    policy_filled_detail: dict[str, dict[str, Any]] = {}
    for name in sorted(fills)[:MAX_POLICY_DETAIL]:
        try:
            fill_value: float | None = float(observed[name])
        except (TypeError, ValueError, OverflowError):
            fill_value = None
        policy_filled_detail[name] = {"reason": fills[name], "value": fill_value}

    # Present but policy-filled is not measured, and an unexpected name is not
    # part of this contract. Report only the keys that were really extracted.
    measured_count = None
    if contract is not None:
        measured_count = max(0, observed_contract_keys - len(policy_filled))

    return FeatureDiagnosticsReport(
        observed_count=len(observed),
        measured_count=measured_count,
        contract_id=str(contract_id) if contract_id else None,
        contract_version=str(contract_version) if contract_version else None,
        expected_contracts=len(contract_ids) or None,
        missing_required_count=len(missing_required),
        missing_required=tuple(_bounded(missing_required)),
        unexpected_count=len(unexpected),
        unexpected_names=tuple(_bounded(unexpected)),
        extended_count=len(extended),
        extended_names=tuple(_bounded(extended)),
        # ``extended_names`` is a bounded sample; the count is exact. Without
        # this flag a reader sees "24 extended" beside 20 names and cannot tell
        # whether four are missing or the count is wrong.
        extended_names_truncated=len(extended) > MAX_LISTED_NAMES,
        policy_filled_count=len(policy_filled),
        policy_filled=tuple(_bounded(policy_filled)),
        policy_filled_detail=policy_filled_detail,
        model_input_status=model_input_status,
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

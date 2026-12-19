"""Feature-extraction provenance envelope (M10 WS-E).

The model keeps receiving exactly the same contract-compatible numeric
vector it always has -- this module never adds, renames, reorders or
default-changes a feature. It exists because the numeric dict alone loses
the information needed to tell three things apart:

* values the analyzer actually **observed** from the bytes,
* values that exist only because a *policy* fills them (the documented
  zero-fill of the 176 optional universal keys -- and, historically, the
  fabrication channel behind the M9.2 characterization: a garbage file can
  yield a full contract-shaped dict of mostly zeros),
* values that are simply **unavailable** because parsing never reached them.

The record carries feature *names* and counts only -- never values, never
file contents, never the numeric vector itself -- so provenance cannot
flatten into the model input and cannot leak sensitive bytes into logs.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable

from malguard.common.versions import version_supported

#: Envelope contract version. The feature contract it describes is *not*
#: defined here and must not change with it.
ENVELOPE_VERSION = "1"

#: Hard cap on the number of feature names one record may list. The
#: largest contract in the project is the 373-name PE contract, so this is
#: an order of magnitude above anything a real analyzer produces: its
#: purpose is to bound the *work* a hostile or corrupt payload can cause
#: during deserialization (sorting and deduplicating a list is not free),
#: not to truncate real records. A record above the cap is refused, not
#: silently shortened -- an unproducible record is invalid evidence, and
#: invalid evidence must not be read as trustworthy evidence (M14 WS-K).
MAX_LISTED_NAMES = 4096


class ExtractionStatus(str, Enum):
    """How much of the extraction actually happened.

    ``COMPLETE``  -- the analyzer returned a non-empty feature set and every
    required contract key it declares was observed.
    ``PARTIAL``   -- the analyzer returned something, but at least one
    contract key is missing or a *required* key is only policy-filled, or the
    extraction recorded an error; the numeric vector looks contract-shaped
    without being fully measured. Optional keys that are present but
    policy-filled do not forbid ``COMPLETE``: every column exists, and the
    envelope names which values are policy artifacts.
    ``FAILED``    -- nothing was observed at all (extraction raised or
    produced no features); an error note is recorded.
    """

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


@dataclass(frozen=True)
class ExtractionRecord:
    """Provenance for one feature-extraction run. Names only, never values."""

    analyzer: str
    status: ExtractionStatus
    observed_names: tuple[str, ...] = ()
    #: Required contract keys the produced features do NOT carry: whatever
    #: the flattener does with them is policy, not measurement.
    defaulted_names: tuple[str, ...] = ()
    #: Named contract keys absent beyond the required ones: documented
    #: zero-fill territory.
    unavailable_names: tuple[str, ...] = ()
    #: Names the analyzer produced that the contract does not declare
    #: (static feature layers, risk inputs). Provenance only.
    extra_names: tuple[str, ...] = ()
    #: Produced (observed) names whose value came from a *policy default
    #: inside the extraction itself* (M13 WS-C): e.g. the universal flattener
    #: filled ``entropy`` from policy because the raw record carried no
    #: ``general.entropy`` key. The name is present in the feature dict and
    #: numerically indistinguishable from a genuine zero -- provenance is the
    #: only thing that tells those apart. Empty when the analyzer did not
    #: record provenance (unknown origin stays unknown, never fabricated).
    default_value_names: tuple[str, ...] = ()
    #: Names the PE contract could not derive and zero-filled per its
    #: documented contract (``vectorize_pe_record``), recorded when the
    #: contract layer ran. Like ``default_value_names`` these are present in
    #: the feature dict but are policy artifacts, not measurements.
    contract_default_value_names: tuple[str, ...] = ()
    #: Produced names whose value is a policy artifact *because the format
    #: cannot express the feature at all* (a PowerShell-only boolean in a .bat,
    #: a nesting depth no archive scan produces). Not applicable is not a
    #: missing measurement: it never bounds completeness, and it is reported on
    #: its own line so a reader can tell "we could not measure this" from "this
    #: does not exist here".
    not_applicable_names: tuple[str, ...] = ()
    extraction_error: str | None = None
    #: Compact pointer at the structural evidence used for this run, e.g.
    #: ``"pdf:invalid"`` -- never the validation result body itself.
    validation_ref: str | None = None
    contract_id: str | None = None
    contract_version: str | None = None

    def __post_init__(self) -> None:
        if not self.analyzer or not self.analyzer.strip():
            raise ValueError("analyzer identity must be recorded")

        for attr in (
            "observed_names",
            "defaulted_names",
            "unavailable_names",
            "extra_names",
            "default_value_names",
            "contract_default_value_names",
            "not_applicable_names",
        ):
            names = getattr(self, attr)
            if names != tuple(sorted(set(names))):
                raise ValueError(f"{attr} must be sorted and deduplicated")
            for name in names:
                if not isinstance(name, str) or not name:
                    raise ValueError(f"{attr} entries must be non-empty strings")

        # A default-fill claim for a name that is not in the produced feature
        # dict would be provenance for a value that does not exist: the
        # collectors run inside the extraction, so their entries must always
        # be a subset of what was observed.
        for attr in (
            "default_value_names",
            "contract_default_value_names",
            "not_applicable_names",
        ):
            filled = getattr(self, attr)
            unknown = [name for name in filled if name not in set(self.observed_names)]
            if unknown:
                raise ValueError(
                    f"{attr} entries must be among the observed feature names"
                )

        if set(self.observed_names) & (
            set(self.defaulted_names) | set(self.unavailable_names)
        ):
            raise ValueError(
                "a name cannot be both observed and defaulted/unavailable"
            )

        if self.status is ExtractionStatus.COMPLETE:
            if self.defaulted_names or self.unavailable_names:
                raise ValueError(
                    "a defaulted or unavailable contract key forbids COMPLETE "
                    "status"
                )
            if self.extraction_error:
                raise ValueError("COMPLETE with a recorded error is contradictory")
            if not self.observed_names:
                raise ValueError("COMPLETE requires observed names")
        elif self.status is ExtractionStatus.PARTIAL:
            if not self.observed_names:
                raise ValueError("PARTIAL requires at least one observed name")
            if not (
                self.defaulted_names
                or self.unavailable_names
                or self.extraction_error
                or self.default_value_names
                or self.contract_default_value_names
                or self.not_applicable_names
            ):
                raise ValueError(
                    "PARTIAL requires at least one defaulted/unavailable name "
                    "or a recorded extraction error"
                )
        elif self.status is ExtractionStatus.FAILED:
            if self.observed_names:
                raise ValueError("FAILED means nothing was observed")
            if not self.extraction_error:
                raise ValueError("FAILED requires an extraction error note")

    # -- honest helpers -----------------------------------------------------

    @property
    def numerically_unbacked_names(self) -> tuple[str, ...]:
        """Names whose values are policy artifacts, not measurements."""
        return (
            self.defaulted_names
            + self.unavailable_names
            + self.default_value_names
            + self.contract_default_value_names
        )

    def as_dict(self) -> dict[str, Any]:
        """Persistable/serializable provenance: names and counts, no values."""
        return {
            "envelope_version": ENVELOPE_VERSION,
            "analyzer": self.analyzer,
            "status": self.status.value,
            "observed_names": list(self.observed_names),
            "observed_count": len(self.observed_names),
            "defaulted_names": list(self.defaulted_names),
            "unavailable_names": list(self.unavailable_names),
            "extra_names": list(self.extra_names),
            "default_value_names": list(self.default_value_names),
            "default_value_count": len(self.default_value_names),
            "contract_default_value_names": list(
                self.contract_default_value_names
            ),
            "contract_default_value_count": len(
                self.contract_default_value_names
            ),
            "not_applicable_names": list(self.not_applicable_names),
            "not_applicable_count": len(self.not_applicable_names),
            "extraction_error": self.extraction_error,
            "validation_ref": self.validation_ref,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ExtractionRecord | None:
        """Rebuild a record from :meth:`as_dict` output. ``None`` when absent
        or corrupt: lost provenance is never fabricated into success.

        A record that declares a *different* envelope version is refused
        (M14 WS-F): its fields cannot be read with this contract's
        semantics. A record that declares no version at all is a legacy
        record and is read as before.
        """
        if not isinstance(data, dict):
            return None
        if not version_supported(data, "envelope_version", ENVELOPE_VERSION):
            return None
        # Bound the deserialization work before the lists are sorted and
        # deduplicated: an unproducible list is invalid evidence, and an
        # invalid record is refused rather than shortened (M14 WS-K).
        for list_key in (
            "observed_names",
            "defaulted_names",
            "unavailable_names",
            "extra_names",
            "default_value_names",
            "contract_default_value_names",
            "not_applicable_names",
        ):
            names = data.get(list_key)
            if isinstance(names, (list, tuple)) and len(names) > MAX_LISTED_NAMES:
                return None
        try:
            return cls(
                analyzer=str(data["analyzer"]),
                status=ExtractionStatus(str(data["status"])),
                observed_names=tuple(data.get("observed_names", ())),
                defaulted_names=tuple(data.get("defaulted_names", ())),
                unavailable_names=tuple(data.get("unavailable_names", ())),
                extra_names=tuple(data.get("extra_names", ())),
                default_value_names=tuple(
                    data.get("default_value_names", ())
                ),
                contract_default_value_names=tuple(
                    data.get("contract_default_value_names", ())
                ),
                not_applicable_names=tuple(data.get("not_applicable_names", ())),
                extraction_error=data.get("extraction_error"),
                validation_ref=data.get("validation_ref"),
                contract_id=data.get("contract_id"),
                contract_version=data.get("contract_version"),
            )
        except (KeyError, TypeError, ValueError):
            return None


def build_extraction_record(
    analyzer: str,
    features: Any,
    *,
    contract: Any | None = None,
    validation: Any | None = None,
    error: str | None = None,
    default_value_names: Iterable[str] = (),
    contract_default_value_names: Iterable[str] = (),
    not_applicable_names: Iterable[str] = (),
) -> ExtractionRecord:
    """Build the record for one extraction run.

    ``features`` is the numeric dict the analyzer returned; its values are
    inspected only to decide presence. ``contract`` is a FeatureSchema-like
    object (``required_keys`` / ``optional_keys`` / ``schema_id`` /
    ``schema_version``); ``validation`` is a
    :class:`~malguard.validation.result.StructuralValidationResult`.

    ``default_value_names`` / ``contract_default_value_names`` (M13 WS-C):
    names the extraction *did* produce but whose values came from policy
    defaults rather than measurement -- the universal flattener's default
    fills and the PE contract's documented zero-fill respectively. A
    default-filled *required* contract key forbids ``COMPLETE`` status:
    "every required key observed" would overstate what was measured.
    """
    produced = features if isinstance(features, dict) else {}
    observed = tuple(sorted(str(key) for key in produced))
    defaulted: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()
    extra: tuple[str, ...] = ()
    contract_id = None
    contract_version = None
    default_filled = tuple(sorted({str(name) for name in default_value_names}))
    contract_filled = tuple(
        sorted({str(name) for name in contract_default_value_names})
    )
    # Not applicable is its own category: the format cannot express the
    # feature, so nothing was missed. A fill recorded here is removed from the
    # defaulted set before it can bound completeness.
    not_applicable = tuple(sorted({str(name) for name in not_applicable_names}))
    if not_applicable:
        not_applicable_set = set(not_applicable)
        default_filled = tuple(n for n in default_filled if n not in not_applicable_set)
        contract_filled = tuple(n for n in contract_filled if n not in not_applicable_set)
    if contract is not None:
        contract_keyed = [*contract.required_keys, *contract.optional_keys]
        defaulted = tuple(sorted(key for key in contract.required_keys if key not in produced))
        unavailable = tuple(sorted(key for key in contract.optional_keys if key not in produced))
        extra = tuple(sorted(key for key in produced if key not in contract_keyed))
        schema_id = getattr(contract, "schema_id", None)
        schema_version = getattr(contract, "schema_version", None)
        contract_id = str(schema_id) if schema_id else None
        contract_version = str(schema_version) if schema_version else None
        # A required key whose value is a documented policy fill rather than
        # a measurement bounds the record at PARTIAL (M13 WS-C): declaring
        # such a key "observed" would overstate what was measured.
        forbids_complete = bool(
            (set(default_filled) | set(contract_filled))
            & {str(key) for key in contract.required_keys}
        )
    else:
        # No contract: any recorded default fill concerns names outside a
        # declared feature space, and is still not a measurement.
        forbids_complete = bool(default_filled or contract_filled)

    if not observed:
        status = ExtractionStatus.FAILED
    elif defaulted or unavailable or error or forbids_complete:
        status = ExtractionStatus.PARTIAL
    else:
        status = ExtractionStatus.COMPLETE

    validation_ref = None
    if validation is not None:
        validation_ref = f"{validation.file_type}:{validation.status.value}"
    return ExtractionRecord(
        analyzer=analyzer,
        status=status,
        observed_names=observed,
        defaulted_names=defaulted,
        unavailable_names=unavailable,
        extra_names=extra,
        default_value_names=default_filled,
        contract_default_value_names=contract_filled,
        not_applicable_names=not_applicable,
        extraction_error=error,
        validation_ref=validation_ref,
        contract_id=contract_id,
        contract_version=contract_version,
    )

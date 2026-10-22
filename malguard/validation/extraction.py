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
from typing import Any

#: Envelope contract version. The feature contract it describes is *not*
#: defined here and must not change with it.
ENVELOPE_VERSION = "1"


class ExtractionStatus(str, Enum):
    """How much of the extraction actually happened.

    ``COMPLETE``  -- the analyzer returned a non-empty feature set and every
    required contract key it declares was observed.
    ``PARTIAL``   -- the analyzer returned something, but at least one
    contract key is only policy-filled or the extraction recorded an error;
    the numeric vector looks contract-shaped without being fully measured.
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
        ):
            names = getattr(self, attr)
            if names != tuple(sorted(set(names))):
                raise ValueError(f"{attr} must be sorted and deduplicated")
            for name in names:
                if not isinstance(name, str) or not name:
                    raise ValueError(f"{attr} entries must be non-empty strings")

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
        return self.defaulted_names + self.unavailable_names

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
            "extraction_error": self.extraction_error,
            "validation_ref": self.validation_ref,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ExtractionRecord | None:
        """Rebuild a record from :meth:`as_dict` output. ``None`` when absent
        or corrupt: lost provenance is never fabricated into success."""
        if not isinstance(data, dict):
            return None
        try:
            return cls(
                analyzer=str(data["analyzer"]),
                status=ExtractionStatus(str(data["status"])),
                observed_names=tuple(data.get("observed_names", ())),
                defaulted_names=tuple(data.get("defaulted_names", ())),
                unavailable_names=tuple(data.get("unavailable_names", ())),
                extra_names=tuple(data.get("extra_names", ())),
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
) -> ExtractionRecord:
    """Build the record for one extraction run.

    ``features`` is the numeric dict the analyzer returned; its values are
    inspected only to decide presence. ``contract`` is a FeatureSchema-like
    object (``required_keys`` / ``optional_keys`` / ``schema_id`` /
    ``schema_version``); ``validation`` is a
    :class:`~malguard.validation.result.StructuralValidationResult`.
    """
    produced = features if isinstance(features, dict) else {}
    observed = tuple(sorted(str(key) for key in produced))
    defaulted: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()
    extra: tuple[str, ...] = ()
    contract_id = None
    contract_version = None
    if contract is not None:
        contract_keyed = [*contract.required_keys, *contract.optional_keys]
        defaulted = tuple(sorted(key for key in contract.required_keys if key not in produced))
        unavailable = tuple(sorted(key for key in contract.optional_keys if key not in produced))
        extra = tuple(sorted(key for key in produced if key not in contract_keyed))
        schema_id = getattr(contract, "schema_id", None)
        schema_version = getattr(contract, "schema_version", None)
        contract_id = str(schema_id) if schema_id else None
        contract_version = str(schema_version) if schema_version else None

    if not observed:
        status = ExtractionStatus.FAILED
    elif defaulted or unavailable or error:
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
        extraction_error=error,
        validation_ref=validation_ref,
        contract_id=contract_id,
        contract_version=contract_version,
    )

"""One threshold reader for every serving path.

A model's decision threshold belongs to the model artifact's sidecar. It is
never adjusted at serving time and never replaced by a library default for a
model that declared one. The rules live here so the PE path, the dedicated
document paths and the registry all read the same value the same way:

* a declared threshold is read from ``threshold`` (top level) or, for older
  artifacts, ``provenance.threshold``;
* it must be a finite number strictly between 0 and 1;
* booleans are not numbers, and are rejected rather than coerced;
* **no declaration** is a legacy artifact and is reported explicitly as
  ``estimator_default`` -- observable, never silent.

A malformed declared threshold raises :class:`ThresholdConfigurationError`.
The caller must withhold scoring rather than fall back to 0.5.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping

__all__ = [
    "ThresholdConfigurationError",
    "ThresholdDeclaration",
    "calibration_status",
    "is_calibrated",
    "resolve_threshold",
]

ESTIMATOR_DEFAULT_SOURCE = "estimator_default"

#: Prefix of a calibration status that records a real calibration procedure.
CALIBRATED_PREFIX = "calibrated"


class ThresholdConfigurationError(ValueError):
    """A sidecar declares a threshold that cannot be used safely."""


@dataclass(frozen=True)
class ThresholdDeclaration:
    #: The validated threshold, or ``None`` when the sidecar declares none.
    value: float | None
    #: Where it came from: ``sidecar.threshold``, ``provenance.threshold`` or
    #: ``estimator_default``.
    source: str
    #: The artifact's own prose about how it was chosen, when recorded.
    reason: str = ""

    @property
    def is_explicit(self) -> bool:
        return self.value is not None


def _number(value: object, source: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ThresholdConfigurationError(
            f"{source} is not a number: {type(value).__name__}"
        )
    number = float(value)
    if not math.isfinite(number):
        raise ThresholdConfigurationError(f"{source} is not finite: {value!r}")
    if not 0.0 < number < 1.0:
        raise ThresholdConfigurationError(
            f"{source} must be strictly between 0 and 1: {number!r}"
        )
    return number


def resolve_threshold(
    sidecar: Mapping[str, Any],
    *,
    provenance: Mapping[str, Any] | None = None,
) -> ThresholdDeclaration:
    """Read and validate the declared threshold, or report its absence.

    ``sidecar`` is the full sidecar metadata. ``provenance`` may be supplied by
    holders of an already-extracted provenance block; otherwise it is read from
    ``sidecar['provenance']``.
    """
    prov = provenance
    if prov is None:
        raw_prov = sidecar.get("provenance")
        prov = raw_prov if isinstance(raw_prov, Mapping) else {}

    reason = str(sidecar.get("threshold_source") or prov.get("threshold_source") or "")

    if "threshold" in sidecar and sidecar.get("threshold") is not None:
        return ThresholdDeclaration(
            value=_number(sidecar.get("threshold"), "sidecar.threshold"),
            source="sidecar.threshold",
            reason=reason,
        )
    if "threshold" in prov and prov.get("threshold") is not None:
        return ThresholdDeclaration(
            value=_number(prov.get("threshold"), "provenance.threshold"),
            source="provenance.threshold",
            reason=reason,
        )
    return ThresholdDeclaration(
        value=None,
        source=ESTIMATOR_DEFAULT_SOURCE,
        reason=reason,
    )


def calibration_status(provenance: Mapping[str, Any] | None) -> str:
    """Whether the artifact records a calibration procedure.

    No shipped sidecar currently records one, so the honest answer is
    ``not_recorded``. A probability is still a probability of the model's
    positive class; it is not a calibrated real-world malware likelihood.
    """
    prov = provenance or {}
    calibration = prov.get("calibration")
    if isinstance(calibration, Mapping):
        method = calibration.get("method")
        if method:
            return f"calibrated:{method}"
    return "not_recorded"


def is_calibrated(status: str | None) -> bool:
    """Whether a calibration status names a recorded calibration procedure.

    :func:`calibration_status` returns ``"calibrated:<method>"`` when a
    procedure is recorded, and ``"not_recorded"`` otherwise. Consumers must
    test the prefix, not equality with the bare ``"calibrated"``: the method
    suffix is part of the value, so an equality test silently presents every
    calibrated model as uncalibrated. This is the single reader of that
    convention for the API, the PDF report and the dashboard.
    """
    return bool(status) and str(status).startswith(CALIBRATED_PREFIX)

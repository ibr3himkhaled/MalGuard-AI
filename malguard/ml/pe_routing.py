"""EXPERIMENTAL subtype-aware PE routing. Not wired into production.

What this decides
-----------------
For a PE upload, whether the ML layer may answer at all, and with which model.
Four outcomes, and the distinction between the last three is the whole point:

``PREDICT``
    A model whose capability record is validated for the detected subtype.
``UNSUPPORTED_SUBTYPE``
    The subtype is a real PE subtype that no active model was validated on --
    Win32 today. The static analyzer's findings stand unchanged; ML abstains.
``INCONCLUSIVE_SUBTYPE``
    The subtype could not be determined (malformed PE, unrecognised machine code,
    missing signal). Abstain, and say *why*, rather than guessing.
``NO_PE_CAPABILITY``
    PE was detected but no model in the registry carries a PE capability record.
    Abstain. This is the historical production models' situation.

Why it is a separate path
-------------------------
:class:`malguard.ml.engine.MLEngine` is the production entry point and its
behaviour is unchanged by this module. Production routing resolves on
``target_analyzer`` alone, which is a *contract* lookup and cannot express "this
model has no evidence for this subtype". Changing that is an activation decision
and is out of scope for a capability audit: the brief for this work explicitly
withholds activation authority.

So this router is a pure function over (detection, capability records) that
returns a decision and its reasons. It performs no I/O, mutates no registry and
touches no model. Making it a separate module means the production path can be
compared against it -- which is how the recommendation in
``docs/ml/PE_SAFE_ROUTING.md`` is justified -- without the comparison itself
being a behaviour change.

ML capability and static-analysis capability are separate
--------------------------------------------------------
:func:`route_pe` returns a decision about the **ML layer only**. It never reports
a verdict about the file, never suppresses a finding, and never converts an ML
abstention into a clean bill of health. A caller that ignores this decision still
gets every static finding the analyzer produced; the worst outcome of an ML
abstention is a missing ML score, not a missed detection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.pe_subtypes import (
    PESubtype,
    SubtypeDetection,
    detect_pe_subtype,
)

__all__ = [
    "RoutingOutcome",
    "RoutingDecision",
    "route_pe",
    "capabilities_from_sidecars",
]


class RoutingOutcome(str, Enum):
    """What the ML layer may do with this file."""

    PREDICT = "predict"
    UNSUPPORTED_SUBTYPE = "unsupported_subtype"
    INCONCLUSIVE_SUBTYPE = "inconclusive_subtype"
    NO_PE_CAPABILITY = "no_pe_capability"


@dataclass(frozen=True)
class RoutingDecision:
    """A routing outcome with the reasoning that produced it.

    ``reasons`` is a list rather than a single message because the interesting
    refusals have more than one cause: a Win32 upload is refused because the
    subtype is unsupported *and* because the model that would otherwise have
    answered declares only .NET and Win64. An operator reading one string gets
    half the story.
    """

    outcome: RoutingOutcome
    subtype: PESubtype
    model_label: str | None = None
    reasons: tuple[str, ...] = ()
    detection: SubtypeDetection | None = None
    considered: tuple[str, ...] = ()

    @property
    def may_predict(self) -> bool:
        return self.outcome is RoutingOutcome.PREDICT

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "subtype": self.subtype.value,
            "model": self.model_label,
            "reasons": list(self.reasons),
            "detection": self.detection.describe() if self.detection else None,
            "considered_models": list(self.considered),
            "ml_scope_note": (
                "this decision governs the ML layer only. Static-analysis findings "
                "are unaffected and must still be reported."
            ),
        }


def capabilities_from_sidecars(
    sidecars: Iterable[Mapping[str, Any]],
) -> list[tuple[str, ModelCapability]]:
    """Pair each model label with the capability record its own sidecar supports.

    The label is ``name vX.Y`` because two versions of one family are different
    models with different evidence, and a refusal message that names only the
    family cannot say which artifact was skipped.
    """
    out: list[tuple[str, ModelCapability]] = []
    for sidecar in sidecars:
        capability = ModelCapability.from_sidecar(sidecar)
        label = f"{sidecar.get('name')} v{sidecar.get('version')}"
        out.append((label, capability))
    return out


def _eligible(
    label: str, capability: ModelCapability, detection: SubtypeDetection
) -> tuple[bool, str]:
    if not capability.is_pe_scoped:
        return False, (
            f"{label} is contract-bound to '{capability.supported_format}', so it "
            "carries no PE subtype capability"
        )
    if capability.supported_subtypes_state is not EvidenceState.VALIDATED:
        return False, (
            f"{label} records no validated PE subtypes "
            f"(state={capability.supported_subtypes_state.value}); an undeclared "
            "capability is an unmeasured one, not a permissive one"
        )
    if detection.subtype is PESubtype.UNKNOWN:
        return False, (
            f"{label} does not claim the unclassified subtype; scoring a file whose "
            "PE subtype could not be determined would attribute a measurement to a "
            "population nothing was measured on"
        )
    if not capability.can_score(detection.subtype):
        return False, (
            f"{label} is validated for "
            f"{sorted(s.value for s in capability.supported_subtypes)}, not "
            f"'{detection.subtype.value}'"
        )
    return True, ""


def route_pe(
    features: Mapping[str, Any],
    models: Sequence[tuple[str, ModelCapability]],
) -> RoutingDecision:
    """Decide whether the ML layer may score a PE, and with which model.

    Selection order is declaration order, not a preference ranking. With more than
    one eligible model, picking the "best" would mean ranking on a metric whose
    protocol differs per model -- the incumbent's operating point is an untuned
    0.5 while the candidate's was chosen on validation -- so the first eligible
    entry wins and the ambiguity is reported rather than resolved silently.
    """
    detection = detect_pe_subtype(features)
    considered = tuple(label for label, _ in models)
    reasons: list[str] = []

    if detection.subtype is PESubtype.UNKNOWN:
        return RoutingDecision(
            outcome=RoutingOutcome.INCONCLUSIVE_SUBTYPE,
            subtype=detection.subtype,
            reasons=(
                "the PE subtype could not be determined from the extracted features, "
                f"so no model can be shown to cover this file: {detection.reason}",
                "returning an ML score here would present an unmeasured "
                "extrapolation as a validated prediction",
            ),
            detection=detection,
            considered=considered,
        )

    eligible: list[str] = []
    for label, capability in models:
        ok, reason = _eligible(label, capability, detection)
        if ok:
            eligible.append(label)
        elif reason:
            reasons.append(reason)

    if eligible:
        if len(eligible) > 1:
            reasons.append(
                f"{len(eligible)} models are eligible ({', '.join(eligible)}); the "
                "first in declaration order was chosen. Resolving this needs a "
                "cross-model protocol, which does not exist yet."
            )
        return RoutingDecision(
            outcome=RoutingOutcome.PREDICT,
            subtype=detection.subtype,
            model_label=eligible[0],
            reasons=tuple(reasons),
            detection=detection,
            considered=considered,
        )

    pe_scoped = [label for label, cap in models if cap.is_pe_scoped]
    no_capability_at_all = not pe_scoped
    reasons.insert(
        0,
        (
            "no model in the registry carries a PE capability record at all, so "
            "there is nothing that could be shown to cover this file"
            if no_capability_at_all
            else f"no model in the registry declares a validated capability for "
                 f"'{detection.subtype.value}'"
        ),
    )
    if not no_capability_at_all:
        # The two refusals differ in kind and a caller must be able to tell them
        # apart without re-deriving the subtype. A Win32 file is a recognised
        # subtype that simply lacks a model -- training Win32 would fix it. A
        # malformed file is not a gap in the taxonomy; it is an unreadable input.
        reasons.append(
            "this is a recognised PE subtype rather than an inconclusive "
            "detection: the gap is missing model coverage, which acquiring "
            "training data for this subtype could close"
        )
    return RoutingDecision(
        outcome=(
            RoutingOutcome.NO_PE_CAPABILITY
            if no_capability_at_all
            else RoutingOutcome.UNSUPPORTED_SUBTYPE
        ),
        subtype=detection.subtype,
        reasons=tuple(reasons),
        detection=detection,
        considered=considered,
    )

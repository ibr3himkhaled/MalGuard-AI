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

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from malguard.ml.capability import ModelCapability
from malguard.ml.compatibility import FileFormat
from malguard.ml.pe_subtypes import (
    PESubtype,
    SubtypeDetection,
)
from malguard.ml.routing import RoutingOutcome as CentralOutcome

__all__ = [
    "RoutingOutcome",
    "RoutingDecision",
    "RoutingOutcome",
    "route_pe",
    "capabilities_from_sidecars",
]


class RoutingOutcome(str, Enum):
    """What the ML layer may do with a PE file.

    PE-scoped vocabulary. The format-and-subtype router in
    :mod:`malguard.ml.routing` has one extra outcome (``UNSUPPORTED_FORMAT``), which
    cannot arise here because a PE request has already established its format. The
    remaining three refusals are kept separate from one another because they call for
    different responses: a coverage gap needs training data for that subtype, an
    inconclusive detection needs a working extractor, and the absence of any PE
    capability needs a PE model at all.
    """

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

    This is the PE-scoped view of the decision. :mod:`malguard.ml.routing` owns the
    single format-and-subtype router that serves every file type; this dataclass is
    what the PE entry point has always returned, kept because callers, tests and the
    dashboard all read ``outcome``/``subtype``/``model_label`` off it. It is a
    projection, not a second decision: :func:`malguard.ml.routing.route` produces the
    authoritative outcome and this type carries it.
    """

    outcome: RoutingOutcome
    subtype: PESubtype
    model_label: str | None = None
    reasons: tuple[str, ...] = ()
    detection: SubtypeDetection | None = None
    considered: tuple[str, ...] = ()
    eligible_models: tuple[str, ...] = ()

    @property
    def may_predict(self) -> bool:
        return self.outcome is RoutingOutcome.PREDICT

    @property
    def eligible(self) -> tuple[str, ...]:
        """Every model that was eligible, in ranked order. Empty for a refusal.

        Same shape as :attr:`considered` so a caller can compare the two without
        special-casing an empty refusal. Carried from the central router rather than
        reconstructed from :attr:`model_label`, because "one model was eligible" and
        "several were, and a documented rule chose among them" call for different
        follow-up actions and a reader must be able to tell them apart.
        """
        return self.eligible_models

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "subtype": self.subtype.value,
            "model": self.model_label,
            "reasons": list(self.reasons),
            "detection": self.detection.describe() if self.detection else None,
            "considered_models": list(self.considered),
            "eligible_models": list(self.eligible),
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


def route_pe(
    features: Mapping[str, Any],
    models: Sequence[tuple[str, ModelCapability]],
    *,
    detection: SubtypeDetection | None = None,
) -> RoutingDecision:
    """Decide whether the ML layer may score a PE, and with which model.

    A projection of :func:`malguard.ml.routing.route`, which is the one router for
    every format. This function keeps the PE-only entry point and its four-outcome
    vocabulary -- the distinctions between "no model has a PE capability", "this
    subtype is uncovered", "the subtype is undeterminable" and "score it" are the
    whole point of the PE path and are not collapsed here.

    Selection is no longer declaration order. :func:`malguard.ml.routing.select`
    ranks eligible models by a documented rule (capability, then evaluated evidence,
    then production-before-experimental, then highest version, then name), so two
    eligible models resolve the same way regardless of the order the registry was
    read in.
    """
    from malguard.ml.routing import ModelCandidate, route

    candidates = [
        ModelCandidate(
            label=label,
            capability=capability,
            registry_kind=_PE_REGISTRY_KIND,
            is_active=bool(getattr(capability, "is_active", False)),
        )
        for label, capability in models
    ]
    decision = route(
        FileFormat.PE.value, candidates, features=features, detection=detection
    )

    return RoutingDecision(
        outcome=_PE_OUTCOMES[decision.outcome],
        subtype=decision.subtype or PESubtype.UNKNOWN,
        model_label=decision.model_label,
        reasons=decision.reasons,
        detection=decision.detection,
        considered=decision.considered,
        eligible_models=decision.eligible,
    )


#: Labels carrying a PE capability are experimental models unless a caller says
#: otherwise. Used only for the production-before-experimental tie-break, which is
#: applied *after* eligibility, so this default cannot promote an ineligible model.
_PE_REGISTRY_KIND = "experimental"

#: How the central router's vocabulary maps onto the PE-specific one. The PE entry
#: point keeps ``NO_PE_CAPABILITY`` rather than the router's general
#: ``NO_CAPABILITY`` because every candidate reaching here is PE-scoped, so the
#: narrower name is the accurate one and existing callers match on it.
#:
#: Populated after the class body rather than declared inline, because both names
#: are ``str``-valued enums whose members are only bound once each class exists.
_PE_OUTCOMES: dict["CentralOutcome", "RoutingOutcome"] = {}


def _init_pe_outcomes() -> None:
    _PE_OUTCOMES.update({
        CentralOutcome.PREDICT: RoutingOutcome.PREDICT,
        CentralOutcome.UNSUPPORTED_SUBTYPE: RoutingOutcome.UNSUPPORTED_SUBTYPE,
        CentralOutcome.INCONCLUSIVE_SUBTYPE: RoutingOutcome.INCONCLUSIVE_SUBTYPE,
        CentralOutcome.NO_CAPABILITY: RoutingOutcome.NO_PE_CAPABILITY,
        # Unreachable for a PE request: the format is known by the time this
        # projection runs. Listed so a future router outcome cannot be silently
        # dropped -- an unmapped member raises instead of falling through to a
        # refusal that looks like a coverage gap.
        CentralOutcome.UNSUPPORTED_FORMAT: RoutingOutcome.NO_PE_CAPABILITY,
    })


_init_pe_outcomes()

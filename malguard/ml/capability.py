"""Explicit, evidence-backed capability metadata for ML models.

The distinction this module exists to enforce
---------------------------------------------
``target_analyzer`` says which **feature contract** a model was fitted against.
``universal`` means "the 231-feature contract shared by every format". It does
**not** mean "measured on every format", and it says nothing at all about PE
subtypes.

Those two facts got conflated in the shipped sidecars. All three production
models record ``target_analyzer: "universal"``, which reads as a capability claim
and is not one. Their own ``split_description`` says what actually happened:

    "pooled 6-format test split, 1,212,000 rows; per-format reproduction covers
     pdf and apk only"

So PE was *present* in a pooled number and never *reproduced* per format. The
pooled figure cannot be attributed to PE, because a pooled AUC over six formats
is dominated by whichever formats are easiest to separate. Treating "universal"
as "supports everything" is therefore not a small overstatement; it is a claim no
evidence in the repository supports, and the measured consequence is in
``docs/ml/PE_CHALLENGE_ANALYSIS.md``: the active model misses 88.9% of Win64
challenge samples.

Why a declared-but-empty capability is not a permissive default
---------------------------------------------------------------
A model with no subtype declaration is an **unmeasured** model. The safe default
is the one that refuses, so :meth:`ModelCapability.can_score` returns ``False``
for everything when ``supported_subtypes`` is empty -- matching the rule
:func:`malguard.ml.pe_subtypes.parse_supported_subtypes` already applies by
turning ``None`` into the empty tuple.

Honesty about historical models
-------------------------------
:meth:`ModelCapability.from_sidecar` reads what a sidecar records and marks
everything it does not record as :data:`EvidenceState.UNKNOWN`. It never infers a
capability from the contract, from the model's family, or from its existence.
Inventing a plausible value for a 2024-era artifact is how a historical model
acquires a claim nobody measured, and the resulting file would look identical to
one built from real evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping

from malguard.ml.pe_subtypes import PESubtype, SubtypeDetection, parse_supported_subtypes

__all__ = [
    "EvidenceState",
    "EvaluationProvenance",
    "ModelCapability",
    "UNKNOWN_PROVENANCE",
]


class EvidenceState(str, Enum):
    """How much a recorded capability is worth.

    Three states rather than a boolean, because "we checked and it failed" and "we
    never checked" lead to different decisions and must not share a value.
    """

    #: Measured on this, under a recorded protocol, and the result supports it.
    VALIDATED = "validated"
    #: Checked, and the evidence does not support the claim.
    UNVALIDATED = "unvalidated"
    #: Not recorded. Absence of evidence, not evidence of absence.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class EvaluationProvenance:
    """Where a capability claim's evidence came from.

    ``evidence_class`` is carried through from the sidecar's own
    ``worst_evidence_class`` rather than recomputed, because the grade reflects a
    judgement made when the artifact was built and this module has no basis to
    revise it.
    """

    evidence_class: str | None = None
    split_description: str | None = None
    test_row_count: int | None = None
    random_seed: int | None = None
    trained_at: str | None = None
    notes: tuple[str, ...] = ()

    @classmethod
    def from_sidecar(cls, provenance: Mapping[str, Any] | None) -> "EvaluationProvenance":
        prov = dict(provenance or {})
        notes: list[str] = []
        for key in ("random_seed", "trained_at", "test_row_count"):
            if prov.get(key) is None:
                notes.append(f"sidecar records no {key}")
        return cls(
            evidence_class=prov.get("worst_evidence_class"),
            split_description=prov.get("split_description"),
            test_row_count=prov.get("test_row_count"),
            random_seed=prov.get("random_seed"),
            trained_at=prov.get("trained_at"),
            notes=tuple(notes),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_class": self.evidence_class,
            "split_description": self.split_description,
            "test_row_count": self.test_row_count,
            "random_seed": self.random_seed,
            "trained_at": self.trained_at,
            "notes": list(self.notes),
        }


#: Provenance for a model whose artifact records nothing about its own evaluation.
UNKNOWN_PROVENANCE = EvaluationProvenance(
    notes=("no evaluation provenance is recorded for this model",)
)


@dataclass(frozen=True)
class ModelCapability:
    """What a model may be asked, and how well that question was answered.

    ``supported_format`` is the *contract* label (``pe``, ``universal``, ...) and
    is deliberately kept apart from the evidence states. A model can be
    contract-bound to PE and still have no validated PE subtype, which is exactly
    the historical situation this module makes legible.
    """

    supported_format: str
    supported_subtypes: tuple[PESubtype, ...] = ()
    supported_subtypes_state: EvidenceState = EvidenceState.UNKNOWN
    training_datasets: tuple[str, ...] = ()
    training_datasets_state: EvidenceState = EvidenceState.UNKNOWN
    evaluation_subtypes: tuple[PESubtype, ...] = ()
    evaluation_subtypes_state: EvidenceState = EvidenceState.UNKNOWN
    evaluation_provenance: EvaluationProvenance = field(default=UNKNOWN_PROVENANCE)

    # -- questions routing asks --------------------------------------------
    @property
    def is_pe_scoped(self) -> bool:
        """Whether this capability statement is about PE subtypes at all."""
        return self.supported_format.lower() == "pe"

    def can_score(self, subtype: PESubtype) -> bool:
        """Whether a prediction for ``subtype`` is backed by evidence.

        Three conditions, all required. The evidence state is checked as well as
        membership because a subtype can be *listed* and still not be *validated* --
        a listing is an intention, and this method exists to answer whether there
        is a measurement.
        """
        if self.supported_subtypes_state is not EvidenceState.VALIDATED:
            return False
        return subtype in self.supported_subtypes

    def unsupported_reason(self, detection: SubtypeDetection) -> str:
        """Why ``detection``'s subtype cannot be scored, in one sentence."""
        sub = detection.subtype
        if not self.is_pe_scoped:
            return (
                f"model is contract-bound to '{self.supported_format}', not to PE, "
                "so it makes no PE subtype claim at all"
            )
        if self.supported_subtypes_state is EvidenceState.UNKNOWN:
            return (
                "the artifact records no PE subtype capability; undeclared means "
                "unmeasured, not 'everything'"
            )
        if self.supported_subtypes_state is EvidenceState.UNVALIDATED:
            return (
                f"PE subtype capability is recorded as unvalidated "
                f"(declared {self._names(self.supported_subtypes)})"
            )
        if sub in self.supported_subtypes:
            return ""  # reachable only via a caller that skipped can_score
        declared = self._names(self.supported_subtypes)
        return (
            f"validated for {declared}, but this file is '{sub.value}' "
            f"({detection.reason})"
        )

    @staticmethod
    def _names(values: Iterable[PESubtype]) -> tuple[str, ...]:
        return tuple(sorted({v.value for v in values}))

    # -- construction ------------------------------------------------------
    @classmethod
    def for_pe_model(
        cls,
        *,
        supported_subtypes: Iterable[Any],
        training_datasets: Iterable[str],
        evaluation_subtypes: Iterable[Any],
        evaluation_provenance: EvaluationProvenance,
        supported_format: str = "pe",
    ) -> "ModelCapability":
        """Build a capability record for a PE model trained in this repository.

        Requires the caller to state which subtypes were *evaluated* separately
        from which it claims to *support*, so the two can be compared. A model
        claiming a subtype it did not evaluate is not rejected here -- that is a
        reporting decision -- but :meth:`unevaluated_claims` will name it.
        """
        evaluated = parse_supported_subtypes(list(evaluation_subtypes))
        return cls(
            supported_format=supported_format,
            supported_subtypes=parse_supported_subtypes(list(supported_subtypes)),
            supported_subtypes_state=EvidenceState.VALIDATED,
            training_datasets=tuple(training_datasets),
            training_datasets_state=EvidenceState.VALIDATED,
            evaluation_subtypes=evaluated,
            evaluation_subtypes_state=(
                EvidenceState.VALIDATED if evaluated else EvidenceState.UNVALIDATED
            ),
            evaluation_provenance=evaluation_provenance,
        )

    @classmethod
    def from_sidecar(
        cls, sidecar: Mapping[str, Any], *, provenance_key: str = "provenance"
    ) -> "ModelCapability":
        """Read a capability record out of a shipped sidecar, without inventing.

        Everything absent becomes :data:`EvidenceState.UNKNOWN`. In particular a
        sidecar with ``target_analyzer: "universal"`` and no subtype keys yields
        ``supported_subtypes=()`` with state ``UNKNOWN`` -- which
        :meth:`can_score` reads as "scores nothing", the correct reading of an
        artifact that never measured PE subtypes.
        """
        prov = dict(sidecar.get(provenance_key) or {})
        declared = sidecar.get("supported_pe_subtypes", prov.get("supported_pe_subtypes"))
        subtypes = parse_supported_subtypes(declared)
        # Also read which subtypes the artifact says it was *evaluated* on.
        # Without this the field could only ever be populated by
        # ``for_pe_model``, so every sidecar read back through here reported all
        # of its supported subtypes as unevaluated -- a reader defect that looks
        # exactly like a model claiming more than it measured. Absent means
        # absent: sidecars that record nothing still get ``((), UNKNOWN)``, which
        # is what the shipped artifacts return.
        evaluated = parse_supported_subtypes(
            sidecar.get("evaluation_subtypes", prov.get("evaluation_subtypes"))
        )
        return cls(
            supported_format=str(sidecar.get("target_analyzer") or ""),
            supported_subtypes=subtypes,
            supported_subtypes_state=(
                EvidenceState.VALIDATED if subtypes else EvidenceState.UNKNOWN
            ),
            training_datasets=tuple(prov.get("training_datasets") or ()),
            training_datasets_state=(
                EvidenceState.UNKNOWN
                if not prov.get("training_datasets")
                else EvidenceState.VALIDATED
            ),
            evaluation_subtypes=evaluated,
            evaluation_subtypes_state=(
                EvidenceState.VALIDATED if evaluated else EvidenceState.UNKNOWN
            ),
            evaluation_provenance=EvaluationProvenance.from_sidecar(prov),
        )

    # -- self-checks -------------------------------------------------------
    def unevaluated_claims(self) -> tuple[str, ...]:
        """Subtypes claimed as supported but absent from the evaluated set."""
        return tuple(
            sorted(
                s.value
                for s in self.supported_subtypes
                if s not in self.evaluation_subtypes
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "supported_format": self.supported_format,
            "supported_subtypes": list(self._names(self.supported_subtypes)),
            "supported_subtypes_state": self.supported_subtypes_state.value,
            "training_datasets": list(self.training_datasets),
            "training_datasets_state": self.training_datasets_state.value,
            "evaluation_subtypes": list(self._names(self.evaluation_subtypes)),
            "evaluation_subtypes_state": self.evaluation_subtypes_state.value,
            "evaluation_provenance": self.evaluation_provenance.to_dict(),
            "unevaluated_claims": list(self.unevaluated_claims()),
            "contract_is_not_a_capability_claim": True,
        }

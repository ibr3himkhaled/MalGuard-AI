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
    "CapabilityAxis",
    "EvidenceState",
    "EvaluationProvenance",
    "ModelCapability",
    "AXIS_TRAINED",
    "AXIS_EVALUATED",
    "AXIS_SUPPORTED",
    "UNKNOWN_PROVENANCE",
    "UNKNOWN_AXIS",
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


#: The three axes of the capability contract. Named as constants because the whole
#: point is that they are *not* interchangeable, and a caller reaching for
#: ``capability.supported`` is making a different claim from one reaching for
#: ``capability.evaluated_on``.
AXIS_TRAINED = "trained_on"
AXIS_EVALUATED = "evaluated_on"
AXIS_SUPPORTED = "supported_for_inference"


@dataclass(frozen=True)
class CapabilityAxis:
    """One axis of a model's capability: what it saw, what was measured, what it may answer.

    Each axis carries a *format* set and, for PE, a *subtype* set, plus the
    evidence state of each. Formats and subtypes are separate fields rather than one
    ``("pe", "win32")`` list because a claim at one level does not imply a claim at
    the other: "measured on APK" says nothing about which PE subtypes were measured,
    and the historical sidecars in this repository demonstrate exactly that gap.

    ``state`` is per-axis and never inferred from membership. A subtype can sit in
    ``subtypes`` and still be unmeasured -- a listing is an intention. :meth:`covers`
    requires the matching state to be :attr:`EvidenceState.VALIDATED` for the same
    reason :meth:`ModelCapability.can_score` does.
    """

    name: str
    formats: tuple[str, ...] = ()
    formats_state: EvidenceState = EvidenceState.UNKNOWN
    subtypes: tuple[PESubtype, ...] = ()
    subtypes_state: EvidenceState = EvidenceState.UNKNOWN
    #: Where this axis was read from, so a reader can tell a recorded fact from a
    #: policy default. Rendered by the UI and the report.
    source: str = ""
    #: True when the formats were resolved from the feature contract rather than
    #: read out of a list the artifact recorded. Kept as a flag because a list of
    #: formats and the fact that nobody wrote them down look identical otherwise,
    #: and "APK, PDF, PE" next to a bare "not recorded" is ambiguous text.
    derived_formats: bool = False

    @property
    def covers_pe(self) -> bool:
        return any(f.lower() == "pe" for f in self.formats)

    def covers_format(self, file_type: str) -> bool:
        """Whether this axis claims ``file_type``, with evidence behind the claim."""
        return self.formats_state is EvidenceState.VALIDATED and any(
            f.lower() == file_type.lower() for f in self.formats
        )

    def covers_subtype(self, subtype: PESubtype) -> bool:
        return self.subtypes_state is EvidenceState.VALIDATED and subtype in self.subtypes

    @property
    def validated(self) -> bool:
        return (
            self.formats_state is EvidenceState.VALIDATED
            or self.subtypes_state is EvidenceState.VALIDATED
        )

    def describe(self) -> dict[str, Any]:
        return {
            "axis": self.name,
            "formats": list(self.formats),
            "formats_state": self.formats_state.value,
            "subtypes": [s.value for s in self.subtypes],
            "subtypes_state": self.subtypes_state.value,
            "source": self.source,
            "derived_formats": self.derived_formats,
        }


#: An axis that records nothing. Shared and immutable rather than rebuilt per
#: capability so ``is`` comparisons in callers mean something.
UNKNOWN_AXIS = CapabilityAxis(name="unknown")

#: Contracts that name exactly one format, so that format is their own capability
#: record. ``universal`` is absent deliberately: it names no format, and its
#: formats come from the compatibility policy.
_SINGLE_FORMAT_CONTRACTS = frozenset({"pe", "apk", "pdf"})


def _permitted_formats_for(contract: str) -> tuple[str, ...]:
    """Formats the compatibility policy permits ``contract`` to score.

    Read from the compatibility matrix rather than restated here, because that
    matrix is the existing tested policy record for the ``universal`` contract and
    APK/PDF routing must keep working through it. It is a *policy* answer: it says
    which formats an operator agreed this contract may handle. It says nothing
    about whether the artifact was measured on each one, which is what
    ``evaluated_formats`` is for and why all three historical production models
    report that axis as unknown.
    """
    from malguard.ml.compatibility import get_compatibility

    record = get_compatibility(contract)
    if record:
        return record.supported_file_types
    # No compatibility row: a single-format contract names its own format. This is
    # the model's own declaration read back, not a policy default -- see
    # :attr:`ModelCapability.declared_formats`.
    return (contract,) if contract in _SINGLE_FORMAT_CONTRACTS else ()


def _format_list(
    sidecar: Mapping[str, Any], prov: Mapping[str, Any], keys: tuple[str, ...]
) -> tuple[str, ...]:
    """Read a format list from a sidecar, top level or under provenance.

    Normalised lowercase and de-duplicated. An absent key yields the empty tuple,
    which the caller maps to :attr:`EvidenceState.UNKNOWN` -- so a sidecar that
    records no format coverage reports unknown coverage rather than every format.
    """
    raw: Any = None
    for key in keys:
        if sidecar.get(key) is not None:
            raw = sidecar[key]
            break
        if prov.get(key) is not None:
            raw = prov[key]
            break
    if raw is None:
        return ()
    if isinstance(raw, str):
        items: Iterable[Any] = [p for p in raw.replace(";", ",").split(",")]
    else:
        items = list(raw)
    return tuple(sorted({str(i).strip().lower() for i in items if str(i).strip()}))


# Keys that point at a record a reader could check outside the sidecar. An artifact
# digest is deliberately absent: it binds bytes to the sidecar, but says nothing
# about which population was measured. A bare metrics table is not enough either;
# one of its entries must name the record the number came from.
_EVIDENCE_KEYS = frozenset({
    "evidence",
    "evidence_ref",
    "evidence_reference",
    "evaluation_evidence",
    "evaluation_record",
    "evaluation_report",
    "training_record_sha256",
    "paired_evaluation_sha256",
    "split_manifest_digest",
    "dataset_digest",
    "dataset_manifest_digest",
    "metrics_digest",
})


def _reference_text(value: Any) -> str | None:
    """Return a non-empty reference from a string or a path-bearing mapping."""
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, Mapping):
        for key in ("path", "evidence", "reference", "ref", "digest", "sha256"):
            found = _reference_text(value.get(key))
            if found:
                return found
    return None


def _has_independent_evidence(
    sidecar: Mapping[str, Any], prov: Mapping[str, Any]
) -> bool:
    """Whether the sidecar names a checkable evidence record or digest."""
    for source in (sidecar, prov):
        for key in _EVIDENCE_KEYS:
            if _reference_text(source.get(key)):
                return True
    metrics = prov.get("metrics")
    if isinstance(metrics, Mapping):
        for entry in metrics.values():
            if isinstance(entry, Mapping) and _reference_text(entry.get("evidence")):
                return True
    return False


def _claim_state(values: Any, *, evidence: bool) -> EvidenceState:
    """A recorded list is validated by evidence, otherwise merely unvalidated."""
    if not values:
        return EvidenceState.UNKNOWN
    return EvidenceState.VALIDATED if evidence else EvidenceState.UNVALIDATED


class InvalidActivationMetadata(ValueError):
    """Raised when activation metadata is invalid or malformed."""

    def __init__(self, field: str, value: Any, reason: str) -> None:
        self.field = field
        self.value = value
        self.reason = reason
        super().__init__(
            f"Invalid activation metadata for field '{field}': {reason} "
            f"(got {type(value).__name__} = {value!r})"
        )


def parse_is_active(sidecar: Mapping[str, Any]) -> bool:
    """Parse the activation flag from sidecar metadata with strict boolean validation.

    Only actual JSON boolean values are accepted. Missing field defaults to False
    (fail-closed). Explicit null, strings, numbers, arrays, and objects are
    rejected to prevent silent coercion bugs (e.g., bool("false") == True).

    Args:
        sidecar: The model sidecar metadata mapping.

    Returns:
        True if the model is explicitly active, False otherwise.

    Raises:
        InvalidActivationMetadata: If the activation field is present but invalid.
    """
    value = sidecar.get("is_active")

    # Missing field: fail-closed default to inactive
    if "is_active" not in sidecar:
        return False

    # Explicit null is invalid metadata
    if value is None:
        raise InvalidActivationMetadata(
            "is_active", None,
            "explicit null is not a valid activation state; use true or false"
        )

    # Strict boolean check: only actual bool instances are valid
    if not isinstance(value, bool):
        raise InvalidActivationMetadata(
            "is_active", value,
            f"must be a JSON boolean (true/false), not {type(value).__name__}"
        )

    return value


def _normalize_experimental_flag(sidecar: Mapping[str, Any]) -> bool:
    """Normalize the experimental flag from sidecar metadata.

    Reads both "experimental" and "experimental_candidate" fields.
    Both fields must be actual boolean values; strings, numbers, or other types
    are rejected to avoid silent coercion bugs (e.g., bool("false") == True).
    If both fields are present and disagree, a ValueError is raised.

    Args:
        sidecar: The model sidecar metadata mapping.

    Returns:
        True if the model is experimental, False otherwise.
    """
    exp_val = sidecar.get("experimental")
    exp_cand_val = sidecar.get("experimental_candidate")
    has_exp = isinstance(exp_val, bool)
    has_cand = isinstance(exp_cand_val, bool)
    if has_exp and has_cand:
        if exp_val != exp_cand_val:
            raise ValueError(
                f"Conflicting experimental metadata: "
                f"experimental={exp_val}, experimental_candidate={exp_cand_val}"
            )
        return bool(exp_val)
    elif has_exp:
        return bool(exp_val)
    elif has_cand:
        return bool(exp_cand_val)
    else:
        return False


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
    """The single capability contract: what a model may be asked, and on what evidence.

    ``supported_format`` is the *contract* label (``pe``, ``universal``, ...) and
    is deliberately kept apart from the evidence states. A model can be
    contract-bound to PE and still have no validated PE subtype, which is exactly
    the historical situation this module makes legible.

    The three axes
    --------------
    :attr:`trained_on`, :attr:`evaluated_on` and :attr:`supported_for_inference`
    are the contract's spine, and they are separate fields for one reason: they
    are not interchangeable. Training on a population does not measure it;
    measuring it does not license serving it; and a model that lists a population
    it never trained on has an aspiration, not a capability. Each axis carries its
    own evidence state, so "we checked and it failed" and "we never checked" stay
    distinguishable all the way to the UI.

    :attr:`supported_for_inference` is never declared on its own. It is derived
    here from the contract's policy record (:attr:`permitted_formats`) and, for PE,
    from the validated subtype set -- so there is no path by which a wider serving
    claim can be introduced without the evidence that would justify it.

    Identity and provenance fields
    -----------------------------
    ``name``/``version``/``schema_id``/``artifact_sha256``/``limitations`` let a
    capability describe the artifact it belongs to without a second lookup, which
    is what lets the UI and the PDF report render the same facts from one source.
    """

    supported_format: str
    supported_subtypes: tuple[PESubtype, ...] = ()
    supported_subtypes_state: EvidenceState = EvidenceState.UNKNOWN
    training_datasets: tuple[str, ...] = ()
    training_datasets_state: EvidenceState = EvidenceState.UNKNOWN
    evaluation_subtypes: tuple[PESubtype, ...] = ()
    evaluation_subtypes_state: EvidenceState = EvidenceState.UNKNOWN
    evaluation_provenance: EvaluationProvenance = field(default=UNKNOWN_PROVENANCE)

    # -- identity (Sprint 6) -------------------------------------------------
    name: str = ""
    version: str = ""
    #: The feature-schema *contract* id -- the identifier the runtime compares a
    #: vector against. Kept separate from :attr:`schema_id`, which is the registry's
    #: digest of the feature *name list*; conflating the two produced a sidecar
    #: whose ``schema_id`` matched neither the contract nor the digest a reader
    #: would compute from the names, which is worse than recording neither.
    schema_id: str | None = None
    contract_schema_id: str | None = None
    #: Which kind of digest :attr:`schema_id` is, so a report never prints a bare
    #: id whose meaning the reader has to guess.
    schema_id_kind: str = "unrecorded"
    #: The corpus this model was fitted on, as the artifact records it.
    dataset_identity: str | None = None
    artifact_sha256: str | None = None
    #: Whether the sidecar's artifact digest still matches the file beside it.
    artifact_state: str = "unverified"

    # -- format-level policy (Sprint 6) -------------------------------------
    #: Formats the *compatibility policy* permits this feature contract to score.
    #: This is an explicit positive declaration (the compatibility matrix), not an
    #: inferred default, which is why it may drive routing where a subtype claim
    #: may not. What it does *not* imply is that the model was measured per format;
    #: :attr:`evaluated_formats_state` is where that would have to be recorded.
    permitted_formats: tuple[str, ...] = ()
    permitted_formats_source: str = ""
    evaluated_formats: tuple[str, ...] = ()
    evaluated_formats_state: EvidenceState = EvidenceState.UNKNOWN
    #: A hand-maintained ``evaluation_formats`` list, kept separate from the derived
    #: :attr:`evaluated_on` formats so a declaration and a measurement can be told
    #: apart. A declaration is a claim; the per-format metrics table is evidence.
    declared_evaluated_formats: tuple[str, ...] = ()
    trained_formats: tuple[str, ...] = ()
    trained_formats_state: EvidenceState = EvidenceState.UNKNOWN
    #: The sidecar's structured ``provenance.metrics`` table, kept so
    #: :attr:`per_format_metrics` can read evidence classes off it. Stored rather
    #: than computed because the whole point of that property is that a *table*
    #: exists to be read, and a capability record assembled in memory by a test has
    #: no sidecar to read it from.
    metrics_table: Mapping[str, Any] = field(default_factory=dict)

    # -- deployment status (Sprint 6) ---------------------------------------
    is_active: bool = False
    experimental: bool = False
    #: Known limitations, recorded rather than inferred. Sourced from the
    #: sidecar's own ``defects`` block, which is where every historical artifact in
    #: this repository already states what is wrong with its published numbers.
    limitations: tuple[str, ...] = ()

    # -- the three axes -----------------------------------------------------
    @property
    def declared_formats(self) -> tuple[str, ...]:
        """The formats this model was fitted on, as far as its own file records.

        The compatibility policy record is the answer for the ``universal``
        contract, which has no other one. For a single-format contract there is no
        policy entry to read -- ``MODEL_COMPATIBILITY`` has no ``pe`` row -- and
        inventing one would be an invention. So a model bound to the ``pe`` contract
        by name is taken at its word about *which format* it was fitted on, and its
        format axis names that one. What remains unproven is the *subtype* coverage,
        which is a separate axis with a separate state and is the part that routing
        actually gates on.
        """
        if self.permitted_formats:
            return self.permitted_formats
        contract = (self.supported_format or "").strip().lower()
        return (contract,) if contract in _SINGLE_FORMAT_CONTRACTS else ()

    @property
    def trained_on(self) -> CapabilityAxis:
        """The population the model was fitted on."""
        formats = self.trained_formats or self.declared_formats
        if self.trained_formats:
            formats_state = self.trained_formats_state
        elif self.supported_subtypes:
            formats_state = self.supported_subtypes_state
        else:
            formats_state = EvidenceState.UNKNOWN
        return CapabilityAxis(
            name=AXIS_TRAINED,
            formats=formats,
            derived_formats=not self.trained_formats,
            formats_state=formats_state,
            subtypes=self.supported_subtypes,
            subtypes_state=(
                EvidenceState.VALIDATED
                if self.training_datasets_state is EvidenceState.VALIDATED
                else EvidenceState.UNKNOWN
            ),
            source="sidecar supported_pe_subtypes + training_datasets",
        )

    @property
    def evaluated_on(self) -> CapabilityAxis:
        """The population a recorded measurement was taken on.

        The format half is *derived* from :attr:`per_format_metrics` rather than
        declared, because a per-format metric key is a measurement and a declared
        list of formats is not. A sidecar that records ``apk_test_auc_roc`` has
        demonstrated a per-format APK evaluation; a sidecar that lists ``apk`` in a
        field called ``evaluation_formats`` has demonstrated only that someone wrote
        the word down. An explicit ``evaluation_formats`` key still wins when
        present -- a hand-maintained declaration is better than none -- but absent
        one, the metrics table is the evidence.
        """
        declared = self.declared_evaluated_formats or self.evaluated_formats
        derived = tuple(sorted({fmt for fmt, _metric, _cls in self.per_format_metrics}))
        formats = declared or derived
        if declared:
            formats_state = self.evaluated_formats_state
        elif derived:
            formats_state = EvidenceState.VALIDATED
        else:
            formats_state = EvidenceState.UNKNOWN
        return CapabilityAxis(
            name=AXIS_EVALUATED,
            formats=formats,
            formats_state=formats_state,
            subtypes=self.evaluation_subtypes,
            subtypes_state=self.evaluation_subtypes_state,
            source=(
                "sidecar evaluation_formats"
                if declared
                else "per-format metrics keys in provenance.metrics"
                if formats
                else "no per-format metric is recorded"
            ),
        )

    @property
    def supported_for_inference(self) -> CapabilityAxis:
        """The population routing may hand this model.

        Derived, never declared. Formats come from the compatibility policy record;
        subtypes come from the validated supported set. Both carry an explicit
        source string, because the format half is a *policy* claim and the subtype
        half is an *evidence* claim -- which is exactly the distinction the
        historical sidecars blur.
        """
        return CapabilityAxis(
            name=AXIS_SUPPORTED,
            formats=self.declared_formats,
            derived_formats=not self.permitted_formats,
            formats_state=(
                EvidenceState.VALIDATED
                if self.declared_formats
                else EvidenceState.UNKNOWN
            ),
            subtypes=self.supported_subtypes,
            subtypes_state=self.supported_subtypes_state,
            source=self.permitted_formats_source or "feature-contract label",
        )

    @property
    def label(self) -> str:
        """``name vversion``, the identifier refusal and UI messages quote."""
        if not self.name and not self.version:
            return ""
        return f"{self.name} v{self.version}".strip()

    @property
    def is_experimental(self) -> bool:
        return bool(self.experimental or not self.is_active)

    # -- questions routing asks ---------------------------------------------
    @property
    def provenance_metrics(self) -> Mapping[str, Any]:
        """The sidecar's structured metrics table, or an empty mapping."""
        return self.metrics_table

    @property
    def per_format_metrics(self) -> tuple[tuple[str, str, str], ...]:
        """``(format, metric, evidence_class)`` for every per-format metric recorded.

        Read from ``provenance.metrics`` keys shaped ``<format>_test_<metric>``.
        ``xgboost v1.0`` is the only shipped artifact that records these, and it
        records real ones: ``pdf_test_accuracy``, ``apk_test_auc_roc`` and friends,
        each with ``evidence_class: "A"`` and a pointer to the in-repo evidence
        file. The other two production models record a single *pooled* number and
        say so in ``split_description``; they record nothing per format, and so
        their ``evaluated_on.formats`` axis stays unknown.

        This is the only per-format evidence read from a sidecar, and it is
        deliberately read from the **structured metrics table**, not from the
        ``split_description`` prose. That sentence -- "per-format reproduction
        covers pdf and apk only" -- is written from the point of view of the
        reproduction *harness*, which was only ever extended to pdf and apk, and it
        says nothing about which model it scored. Parsing it would have credited
        all three models with an evaluation only the harness supports, which is
        the failure this sprint exists to stop.
        """
        metrics = self.provenance_metrics
        out: list[tuple[str, str, str]] = []
        for key, entry in sorted(metrics.items()):
            if not isinstance(entry, dict):
                continue
            for fmt in self.permitted_formats:
                prefix = f"{fmt}_test_"
                if key.startswith(prefix) and len(key) > len(prefix):
                    out.append((
                        fmt,
                        key[len(prefix):],
                        str(entry.get("evidence_class") or "?"),
                    ))
                    break
        return tuple(out)

    @property
    def is_pe_scoped(self) -> bool:
        """Whether this capability statement is about PE subtypes at all."""
        return self.supported_format.lower() == "pe"

    def can_score_format(self, file_type: str) -> bool:
        """Whether this model may be handed a file of ``file_type`` at all.

        A format-level question, deliberately separate from :meth:`can_score`, which
        asks the subtype question for PE. APK and PDF have no meaningful subtype, so
        for them the format-level capability *is* the whole of their claim; inventing
        a one-member taxonomy would add shape without information.

        PE is the exception, and it is the exception the brief's rule is about. For
        ``"pe"`` the format claim is not read from the compatibility policy at all,
        because the compatibility matrix has no entry for the PE contract and adding
        one would have been an invention. Instead a PE-scoped model's format claim
        *is* its subtype declaration: a model bound to the PE contract by name, with
        validated subtypes measured, has said what format it was fitted on. The
        narrowing that matters then happens in :meth:`can_score`, per subtype.

        Note what this does **not** do. It does not make a ``universal``-contract
        model eligible for PE. Such a model's ``supported_for_inference.formats``
        contains ``"pe"`` -- that is what the compatibility policy permits -- but it
        is not PE-scoped, so :meth:`can_score` refuses every subtype and the router
        abstains. That is the difference between "may be handed a PE" (a policy
        question) and "has been shown to cover this PE" (an evidence question), and
        the PE path is only ever allowed to answer the second.
        """
        if (file_type or "").lower() == "pe":
            return self.is_pe_scoped
        return self.supported_for_inference.covers_format(file_type)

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
        cls,
        sidecar: Mapping[str, Any],
        *,
        provenance_key: str = "provenance",
        permitted_formats: Iterable[str] | None = None,
        artifact_state: str = "unverified",
    ) -> "ModelCapability":
        """Read a capability record out of a shipped sidecar, without inventing.

        Everything absent becomes :data:`EvidenceState.UNKNOWN`. In particular a
        sidecar with ``target_analyzer: "universal"`` and no subtype keys yields
        ``supported_subtypes=()`` with state ``UNKNOWN`` -- which
        :meth:`can_score` reads as "scores nothing", the correct reading of an
        artifact that never measured PE subtypes.

        A list that is present but carries no independently checkable evidence
        reference or digest becomes :data:`EvidenceState.UNVALIDATED`, never
        ``VALIDATED``. The digest of the model artifact alone is not such evidence:
        it binds bytes to the sidecar, not a measurement to a population.

        ``permitted_formats`` is the one thing this method will accept from a caller
        rather than read, and it is deliberately *policy* rather than evidence: the
        compatibility matrix states which formats a feature contract may hand to a
        model, which is a deployment decision someone made explicitly. It carries no
        claim that the model was measured per format, and the axes keep the two apart
        so a report cannot print one as the other.
        """
        prov = dict(sidecar.get(provenance_key) or {})
        has_evidence = _has_independent_evidence(sidecar, prov)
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

        contract = str(sidecar.get("target_analyzer") or "")
        if permitted_formats is None:
            permitted_formats = _permitted_formats_for(contract)
        permitted = tuple(
            sorted({str(f).lower() for f in permitted_formats if str(f).strip()})
        )

        trained_formats = _format_list(sidecar, prov, ("trained_formats", "training_formats"))
        metrics_table = dict(prov.get("metrics") or {})
        schema_id = prov.get("schema_id")
        contract_id = (
            prov.get("contract_schema_id")
            or prov.get("feature_contract_id")
            or prov.get("schema_contract_id")
        )
        if schema_id and contract_id and schema_id == contract_id:
            kind = "contract digest of the feature name list"
        elif contract_id:
            kind = (
                "feature-schema contract id (order-sensitive; folds in the schema "
                "version and the required/optional split)"
            )
        elif schema_id:
            kind = "digest of the feature name list, not a schema contract id"
        else:
            kind = "unrecorded"

        # For PE-scoped models (those with PE subtypes), the supported format
        # is "pe" regardless of the contract label. The contract label
        # (e.g., "win64") is for schema binding only.
        if subtypes:
            supported_format = "pe"
        else:
            supported_format = contract

        training_datasets = tuple(prov.get("training_datasets") or ())
        declared_evaluated = _format_list(sidecar, prov, ("evaluation_formats",))
        return cls(
            supported_format=supported_format,
            supported_subtypes=subtypes,
            supported_subtypes_state=_claim_state(subtypes, evidence=has_evidence),
            training_datasets=training_datasets,
            training_datasets_state=_claim_state(
                training_datasets, evidence=has_evidence
            ),
            permitted_formats=permitted,
            permitted_formats_source=(
                f"compatibility policy for contract {contract!r}"
                if permitted
                else "no compatibility record for this contract"
            ),
            trained_formats=trained_formats,
            trained_formats_state=_claim_state(trained_formats, evidence=has_evidence),
            metrics_table=metrics_table,
            declared_evaluated_formats=declared_evaluated,
            evaluated_formats_state=_claim_state(
                declared_evaluated, evidence=has_evidence
            ),
            name=str(sidecar.get("name") or ""),
            version=str(sidecar.get("version") or ""),
            schema_id=schema_id,
            contract_schema_id=contract_id,
            schema_id_kind=kind,
            dataset_identity=prov.get("dataset") or prov.get("dataset_manifest"),
            artifact_sha256=prov.get("artifact_sha256"),
            artifact_state=artifact_state,
            is_active=parse_is_active(sidecar),
            # Check both "experimental" and "experimental_candidate" fields.
            # Some sidecars (e.g., ELF v0.2.0) only have "experimental_candidate".
            # Both fields must be actual boolean values; strings, numbers, or
            # other types are rejected to avoid silent coercion bugs (e.g.,
            # bool("false") == True in Python). If both fields are present and
            # disagree, treat the metadata as invalid and raise an error.
            experimental=_normalize_experimental_flag(sidecar),
            limitations=tuple(str(d) for d in (prov.get("defects") or ())),
            evaluation_subtypes=evaluated,
            evaluation_subtypes_state=_claim_state(evaluated, evidence=has_evidence),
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
            "model": self.label or None,
            "name": self.name or None,
            "version": self.version or None,
            "contract": self.supported_format or None,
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
            # The three axes, kept as three. A consumer that collapses them into
            # one "capability" string is the defect this contract exists to stop,
            # so the serialised form does not offer one field to collapse them into.
            "axes": {
                AXIS_TRAINED: self.trained_on.describe(),
                AXIS_EVALUATED: self.evaluated_on.describe(),
                AXIS_SUPPORTED: self.supported_for_inference.describe(),
            },
            "schema_id": self.schema_id,
            "schema_id_kind": self.schema_id_kind,
            "contract_schema_id": self.contract_schema_id,
            "dataset_identity": self.dataset_identity,
            "artifact_sha256": self.artifact_sha256,
            "artifact_state": self.artifact_state,
            "is_active": self.is_active,
            "experimental": self.experimental,
            "is_experimental": self.is_experimental,
            "limitations": list(self.limitations),
            "per_format_metrics": [
                {"format": f, "metric": m, "evidence_class": c}
                for f, m, c in self.per_format_metrics
            ],
            "deployment_status": self.deployment_status(),
            "coverage_scope": self.coverage_scope(),
        }

    def coverage_scope(self) -> str:
        """One sentence stating what this model's evidence actually covers.

        Deliberately phrased as a *restriction*. The failure this guards against is
        a reader taking "pe" or "universal" as blanket coverage, so the sentence
        names the measured population and, where the measured population is smaller
        than the served one, says so.
        """
        evaluated = self.evaluated_on
        supported = self.supported_for_inference
        measured_subtypes = self._names(evaluated.subtypes)
        measured_formats = list(evaluated.formats)
        permitted = list(supported.formats)
        unmeasured = [f for f in permitted if f not in measured_formats]
        if measured_subtypes and measured_formats:
            return (
                f"measured on {', '.join(measured_formats)} and PE subtypes "
                f"{', '.join(measured_subtypes)}; may be served for "
                f"{', '.join(supported.formats)} with a PE subtype restricted to "
                f"{', '.join(self._names(supported.subtypes)) or 'none'}"
            )
        if measured_subtypes:
            return (
                f"measured on PE subtypes {', '.join(measured_subtypes)} only; no "
                "per-format measurement is recorded for "
                f"{', '.join(supported.formats) or 'any format'}"
            )
        if measured_formats:
            tail = (
                f"; {', '.join(unmeasured)} permitted but not measured per format"
                if unmeasured
                else ""
            )
            return (
                f"measured on formats {', '.join(measured_formats)} only; no PE "
                f"subtype measurement is recorded{tail}"
            )
        return (
            "no per-format or per-subtype measurement is recorded for this model; "
            f"its served population ({', '.join(permitted) or 'none'}) comes from the "
            "feature-contract policy record alone"
        )

    def deployment_status(self) -> str:
        """How this model stands relative to production, in one short phrase.

        Used by the UI and the report so both cannot disagree about whether a
        capability is experimental. An inactive model is experimental whether or not
        its sidecar says so, because a model that is not serving is not production
        evidence of anything.
        """
        if self.is_active and not self.experimental:
            return "active"
        if self.experimental and not self.is_active:
            return "experimental - not production-active"
        if not self.is_active:
            return "registered - not active"
        return "active (flagged experimental)"


__all__ = [
    "CapabilityAxis",
    "EvidenceState",
    "EvaluationProvenance",
    "ModelCapability",
    "AXIS_TRAINED",
    "AXIS_EVALUATED",
    "AXIS_SUPPORTED",
    "UNKNOWN_PROVENANCE",
    "UNKNOWN_AXIS",
]

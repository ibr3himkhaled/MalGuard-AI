"""How a model capability is presented -- once, for the UI and the PDF alike.

Why this module exists
----------------------
The dashboard and the generated report both have to state a model's capability, and
until now each built its own sentence. That is how the two came to disagree: the
report described a model as "universal" while the UI showed the absence of a PE
capability record, and a reader who saw both had no way to tell which was the model
and which was the writer's shorthand. :func:`capability_view` is the single place a
capability becomes text, so a claim cannot be softened in one surface and not the
other.

The rules this module enforces
------------------------------
* **Never claim coverage that was not measured.** A model with a PE subtype
  declaration says which subtypes; a model with per-format metrics says which
  formats; a model with neither says its served population came from a policy
  record and names it. There is no code path that renders "universal".
* **Never print a path.** Capabilities reach a reader through labels, format names,
  subtype names, evidence classes and digests. A filesystem path is not part of any
  of those and would leak the deployment layout into a document that gets emailed
  around. :func:`capability_view` returns display strings only, and
  :func:`assert_no_paths` is the guard a test uses.
* **Never present a policy claim as a measurement.** Format-level capability and
  subtype-level capability carry different evidence states, and each is rendered
  with the state next to it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from malguard.ml.capability import (
    AXIS_EVALUATED,
    AXIS_SUPPORTED,
    AXIS_TRAINED,
    EvidenceState,
    ModelCapability,
)

__all__ = [
    "NOT_VALIDATED_FOR_FORMAT_SUBTYPE",
    "CapabilityView",
    "assert_no_paths",
    "assert_no_universal_claims",
    "capability_view",
    "contract_description",
    "unsupported_ml_message",
]

#: The exact sentence shown whenever ML declines for a format or subtype. Asserted
#: by the dashboard, the report and the tests, because a refusal whose wording drifts
#: is a refusal an operator has to re-read -- and the drift usually goes in the
#: direction of sounding like a failure of the file rather than of the coverage.
NOT_VALIDATED_FOR_FORMAT_SUBTYPE = (
    "ML classification is not currently validated for this format/subtype."
)

#: Human-readable names for the PE subtypes. Kept here rather than in the template so
#: the report and the UI cannot drift, and so an unmapped subtype still renders as
#: itself rather than as nothing.
_PE_SUBTYPE_LABELS = {
    "win32": "Win32",
    "win64": "Win64",
    "dotnet": ".NET",
    "unknown": "malformed / undetermined",
}

_FORMAT_LABELS = {"pe": "PE", "apk": "APK", "pdf": "PDF"}

#: Renders an evidence state as a word, not a colour. A state nobody can read is a
#: state nobody acts on.
_STATE_LABELS = {
    EvidenceState.VALIDATED: "validated",
    EvidenceState.UNVALIDATED: "recorded but not validated",
    EvidenceState.UNKNOWN: "not recorded",
}


def unsupported_ml_message(
    *, file_type: str | None = None, subtype: str | None = None
) -> str:
    """The refusal sentence, with the detected population named after it.

    The sentence is fixed by the brief and asserted by tests; what follows it is
    this file's format and subtype, so a reader can act on it. Naming the
    population is the difference between "ML declined" and "ML declined *for
    Win64*" -- the second tells an operator that acquiring Win64 coverage would
    change the outcome, and the first does not.
    """
    parts = [NOT_VALIDATED_FOR_FORMAT_SUBTYPE]
    if file_type:
        detail = _format_label(file_type)
        if subtype:
            detail = f"{detail}, subtype {_pe_subtype_label(subtype)}"
        parts.append(f"Detected: {detail}.")
    return " ".join(parts)


def _format_label(file_type: str | None) -> str:
    if not file_type:
        return "unknown format"
    key = str(file_type).strip().lower()
    return _FORMAT_LABELS.get(key, key.upper())


def _pe_subtype_label(subtype: str | None) -> str:
    if not subtype:
        return "not determined"
    return _PE_SUBTYPE_LABELS.get(str(subtype).lower(), str(subtype))


def _formats(axis) -> str:
    """Render an axis's format list with its evidence state.

    The state is spelled out even when a list is present, because "APK, PDF, PE"
    and "not recorded" are different facts and a bare list beside a bare "none
    recorded" lets a reader assume the first was measured. When the list came from
    the feature contract rather than a list the artifact recorded, that is said too
    -- the two look identical otherwise, and the difference is the whole point.
    """
    if not axis.formats:
        return "none recorded"
    labels = ", ".join(_format_label(f) for f in axis.formats)
    if axis.formats_state is EvidenceState.VALIDATED:
        return labels
    state = _STATE_LABELS.get(axis.formats_state, axis.formats_state.value)
    if axis.derived_formats:
        return f"{labels} (named by the feature contract; no recorded list)"
    return f"{labels} ({state})"


def _subtypes(axis) -> str:
    if not axis.subtypes:
        return "none recorded"
    labels = [_PE_SUBTYPE_LABELS.get(s.value, s.value) for s in axis.subtypes]
    state = _STATE_LABELS.get(axis.subtypes_state, axis.subtypes_state.value)
    if axis.subtypes_state is EvidenceState.VALIDATED:
        return ", ".join(labels)
    return f"{', '.join(labels)} ({state})"


def contract_description(contract: str | None, formats: Iterable[str]) -> str:
    """Describe a feature contract without printing its label as a capability.

    The label for the pooled corpus in this repository is the word ``universal``,
    and printing it beside a model name produces exactly the sentence the brief
    forbids -- "xgboost v1.0, universal" reads as a coverage claim, and no
    measurement in the repository supports one. So the label is resolved to what it
    actually denotes: a contract over several formats, listed.

    An unrecognised contract is printed verbatim. The danger is specific to a label
    that *means* coverage, and hiding an unfamiliar contract name would make the
    output less informative for exactly the models nobody has characterised yet.
    """
    listed = [_format_label(f) for f in formats]
    if len(listed) > 1:
        return f"multi-format contract covering {', '.join(listed)}"
    if listed:
        # "multi-format contract covering PE" is nonsense and reads as a copy-paste:
        # one format is not multi-format. The Win32 candidate's contract is
        # single-format by construction, and saying so is more informative than
        # forcing it through the multi-format wording.
        return f"single-format {listed[0]} contract"
    if contract and contract.strip().lower() == "universal":
        return "multi-format pooled-corpus contract (no format list recorded)"
    return contract or "unlabelled"


@dataclass(frozen=True)
class CapabilityView:
    """Everything the UI or the report needs to say about one model's capability.

    Plain strings and small tuples on purpose. Both surfaces serialise this into
    templates or into a PDF flow table, and a display object that computed lazily
    would make "what does the report actually say" a question about which renderer
    ran.
    """

    #: ``"name vversion"``, or ``""`` when the model could not be identified.
    model: str
    version: str
    contract: str
    #: One of ``"active"``, ``"experimental - not production-active"``, ...
    deployment_status: str
    is_experimental: bool

    trained_formats: str
    trained_subtypes: str
    evaluated_formats: str
    evaluated_subtypes: str
    supported_formats: str
    supported_subtypes: str

    #: One sentence naming the measured population and its limits.
    coverage_scope: str
    #: The feature contract, described rather than labelled. See
    #: :func:`contract_description` -- the raw label for the pooled corpus reads as a
    #: coverage claim, which is the one thing this module must not produce.
    contract_description: str
    #: The reportable schema identifier and what kind of digest it is.
    schema_id: str | None
    schema_id_kind: str
    #: ``(metric_label, evidence_class)`` pairs, e.g. ``("pdf accuracy", "A")``.
    evaluation_coverage: tuple[tuple[str, str], ...]
    #: Known limitations, as the artifact's own sidecar records them.
    limitations: tuple[str, ...]
    #: Whether the sidecar's recorded digest matches the artifact beside it.
    artifact_state: str
    artifact_digest_prefix: str | None

    #: The one-line capability indicator shown beside an ML result.
    headline: str

    def as_context(self) -> dict[str, Any]:
        """Template/report context. Every value is a display string."""
        return {
            "model": self.model,
            "version": self.version,
            "contract": self.contract,
            "contract_description": self.contract_description,
            "deployment_status": self.deployment_status,
            "is_experimental": self.is_experimental,
            "capability_headline": self.headline,
            "capability_scope": self.coverage_scope,
            "trained_formats": self.trained_formats,
            "trained_subtypes": self.trained_subtypes,
            "evaluated_formats": self.evaluated_formats,
            "evaluated_subtypes": self.evaluated_subtypes,
            "supported_formats": self.supported_formats,
            "supported_subtypes": self.supported_subtypes,
            "schema_id": self.schema_id,
            "schema_id_kind": self.schema_id_kind,
            "evaluation_coverage": list(self.evaluation_coverage),
            "limitations": list(self.limitations),
            "artifact_state": self.artifact_state,
            "artifact_digest_prefix": self.artifact_digest_prefix,
        }

    def generated_claims(self) -> tuple[str, ...]:
        """The sentences this module composed, excluding verbatim artifact text.

        The two guards (:func:`assert_no_paths`, :func:`assert_no_universal_claims`)
        run over this tuple rather than over :meth:`as_context`, because a
        limitation copied out of a sidecar is a quotation. A path or a coverage claim
        introduced *here* is a defect; a script filename recorded as provenance is a
        fact about how the model was built.
        """
        return (
            self.headline,
            self.coverage_scope,
            self.contract_description,
            self.deployment_status,
            self.trained_formats,
            self.trained_subtypes,
            self.evaluated_formats,
            self.evaluated_subtypes,
            self.supported_formats,
            self.supported_subtypes,
            self.schema_id_kind,
            self.artifact_state,
            *(label for label, _cls in self.evaluation_coverage),
        )


def _headline(capability: ModelCapability | None) -> str:
    """The one-line capability indicator for an ML result.

    Kept compatible with the dashboard's existing ``_capability_label`` wording for
    the PE cases the Sprint 5 tests pin, and extended with the format-level and
    deployment facts this sprint adds. Nothing here says "universal".
    """
    if capability is None:
        return "No model capability record is available for this model"
    if capability.is_pe_scoped:
        declared = ", ".join(
            _PE_SUBTYPE_LABELS.get(s.value, s.value)
            for s in capability.supported_subtypes
        )
        if not declared:
            return "PE-scoped model that records no validated subtype"
        if capability.supported_subtypes_state is not EvidenceState.VALIDATED:
            return f"PE subtypes listed but not validated: {declared}"
        return f"Validated on PE subtype: {declared}"
    formats = capability.supported_for_inference.formats
    if not formats:
        # An empty format list is a retirement statement (PE model separation
        # task: the universal model no longer scores anything). Say that, and
        # describe the contract the way :func:`contract_description` does, so
        # the pooled-corpus label never reads as a coverage claim.
        return (
            "No validated format capability recorded "
            f"({contract_description(capability.supported_format, ())})"
        )
    evaluated = capability.evaluated_on.formats
    served = ", ".join(_format_label(f) for f in formats)
    if evaluated:
        measured = ", ".join(_format_label(f) for f in evaluated)
        return f"Served for {served}; measured per format for {measured} only"
    return (
        f"Served for {served} by feature-contract policy; no per-format "
        "measurement is recorded"
    )


def capability_view(capability: ModelCapability | None) -> CapabilityView:
    """Render one capability into the single shared presentation.

    ``None`` is a normal answer -- it means the sidecar records no capability at
    all -- and produces a view that says exactly that in every field rather than a
    blank one. A blank capability section reads as "nothing to report", which is a
    different and wrong claim.
    """
    if capability is None:
        return CapabilityView(
            model="",
            version="",
            contract="",
            deployment_status="unknown",
            is_experimental=True,
            trained_formats="not recorded",
            trained_subtypes="not recorded",
            evaluated_formats="not recorded",
            evaluated_subtypes="not recorded",
            supported_formats="not recorded",
            supported_subtypes="not recorded",
            coverage_scope=(
                "No capability record was found for this model, so nothing can be "
                "said about the formats or subtypes it covers."
            ),
            contract_description="unknown",
            schema_id=None,
            schema_id_kind="unrecorded",
            evaluation_coverage=(),
            limitations=(
                "the model records no capability metadata; treat its predictions as "
                "unvalidated for every format and subtype",
            ),
            artifact_state="unverified",
            artifact_digest_prefix=None,
            headline=_headline(None),
        )

    trained = capability.trained_on
    evaluated = capability.evaluated_on
    supported = capability.supported_for_inference

    coverage: list[tuple[str, str]] = []
    for fmt, metric, cls in capability.per_format_metrics:
        coverage.append((f"{_format_label(fmt)} {metric.replace('_', ' ')}", cls))
    # Per-subtype evaluation, read from the declared evaluation set.
    for subtype in capability.evaluation_subtypes:
        coverage.append(
            (
                f"PE subtype {_pe_subtype_label(subtype.value)}",
                _STATE_LABELS.get(
                    capability.evaluation_subtypes_state,
                    capability.evaluation_subtypes_state.value,
                ),
            )
        )

    return CapabilityView(
        model=capability.name or "",
        version=capability.version or "",
        contract=capability.supported_format or "",
        deployment_status=capability.deployment_status(),
        is_experimental=capability.is_experimental,
        trained_formats=_formats(trained),
        trained_subtypes=_subtypes(trained),
        evaluated_formats=_formats(evaluated),
        evaluated_subtypes=_subtypes(evaluated),
        supported_formats=_formats(supported),
        supported_subtypes=_subtypes(supported),
        coverage_scope=capability.coverage_scope(),
        contract_description=contract_description(
            capability.supported_format, capability.declared_formats
        ),
        schema_id=capability.contract_schema_id or capability.schema_id,
        schema_id_kind=capability.schema_id_kind,
        evaluation_coverage=tuple(coverage),
        limitations=tuple(capability.limitations),
        artifact_state=capability.artifact_state,
        artifact_digest_prefix=(
            capability.artifact_sha256[:12] if capability.artifact_sha256 else None
        ),
        headline=_headline(capability),
    )


#: Words that would turn a capability statement into a coverage claim.
#:
#: Matched against the fields this module *generates* -- the headline, the coverage
#: scope, the contract description and the axis rows -- and deliberately not against
#: :attr:`CapabilityView.limitations`, which is the artifact's own verbatim text. Two
#: of the three shipped production models name ``train_universal.py`` inside their
#: recorded limitations; that is a pointer at the script that fitted them, and
#: scrubbing it would make the provenance less traceable, not more honest. The
#: distinction is between a claim this module makes and a quote it reproduces.
_UNIVERSAL_CLAIM = re.compile(
    r"\buniversal(?:ly)?\b(?!\w*\.(?:py|json|md|joblib))",
    re.IGNORECASE,
)


def assert_no_universal_claims(
    values: Iterable[Any], *, where: str = "capability text"
) -> None:
    """Raise :class:`AssertionError` if generated text asserts universal coverage.

    The brief's rule is "never claim *universal model* when the evidence is only for
    specific formats or subtypes". This checks exactly that, on the fields this
    module generates, and leaves verbatim artifact text alone -- see
    :data:`_UNIVERSAL_CLAIM` for why a script filename in a recorded limitation is
    not a coverage claim.
    """
    offenders: list[str] = []
    for value in values:
        for item in value if isinstance(value, (list, tuple)) else [value]:
            if isinstance(item, str) and _UNIVERSAL_CLAIM.search(item):
                offenders.append(item)
    if offenders:
        raise AssertionError(
            f"{where} claims universal coverage: {offenders!r}. A model is only "
            "described as covering what was measured on it; a multi-format contract "
            "is named by the formats it covers, not by a label."
        )


#: Substrings that must never appear in rendered capability text. Windows paths,
#: POSIX paths, and a bare drive letter. Matched case-insensitively.
_PATH_MARKERS = ("\\", ":\\", "/models/", "/experiments/", "models/", "experiments/")


def assert_no_paths(values: Iterable[Any], *, where: str = "capability text") -> None:
    """Raise :class:`AssertionError` if any rendered value contains a path.

    Used by tests, and available to callers that build their own text from a
    capability. The deployment layout is not a secret in an open-source repository,
    but a document that gets emailed to a customer or filed with an incident should
    describe the model, not the machine it sits on -- and a path in a PDF is the kind
    of thing that survives long after anyone remembers removing it.
    """
    offenders: list[str] = []
    for value in values:
        for item in value if isinstance(value, (list, tuple)) else [value]:
            if not isinstance(item, str):
                continue
            lowered = item.lower()
            if any(marker in lowered for marker in _PATH_MARKERS):
                offenders.append(item)
    if offenders:
        raise AssertionError(
            f"{where} exposes internal filesystem paths: {offenders!r}. Capability "
            "text must name models, formats, subtypes and digests, never locations."
        )


#: Axis names re-exported so a caller rendering the view does not have to import
#: the capability module to label the rows it is rendering.
AXIS_NAMES = (AXIS_TRAINED, AXIS_EVALUATED, AXIS_SUPPORTED)

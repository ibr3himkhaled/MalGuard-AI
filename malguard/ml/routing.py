"""The one routing decision: which model, if any, may answer this file.

Scope
-----
Every ML request in MalGuard passes through :func:`route`. Format and subtype are
*inputs* to the decision, not branches that decide it. A PE Win32 file, an APK, a
PDF, a script and a malformed PE all arrive at the same function and leave it as
one of the outcomes below, so there is no path where a caller can reach a model
without having been told what that model's capability was.

The outcomes
------------
``PREDICT``
    A model whose validated capability covers the detected format and, for PE, the
    detected subtype.
``UNSUPPORTED_SUBTYPE``
    The file's format is understood and, for PE, the subtype is a real one that no
    eligible model was validated on. Win64 today. Static analysis stands; ML abstains.
``UNSUPPORTED_FORMAT``
    The format is real and no model claims it -- a script, an archive.
``INCONCLUSIVE_SUBTYPE``
    The subtype could not be determined: a malformed or truncated PE, an
    unrecognised machine code, a missing signal. Abstain, and say why.
``NO_CAPABILITY``
    Nothing in the registry carries a capability record at all. Abstain.

The last four are kept distinct because they lead to different follow-up actions, and
collapsing them is how a missing-model gap gets filed as a broken input.

Determinism
-----------
:func:`route` is a pure function of ``(file_type, subtype, capabilities)``. Given the
same three, it returns the same :class:`RoutingDecision` -- same model, same reasons,
same order. :func:`select` documents the tie-break explicitly and forbids the three
things that are not a rule: ranking on a metric, ordering by filename, and inheriting
directory iteration order.

Selection rule, in order
------------------------
#. **Capability.** Only a model whose validated coverage includes the request is
   eligible. Nothing below this line can rescue an ineligible model.
#. **Deployment.** An active model wins over an inactive one. This is first among the
   tie-breaks because it encodes an operator decision: if someone activated a model,
   that choice outranks a version number or a coverage preference. Putting it first is
   also what makes the three production models -- two of which are inactive -- resolve
   to the one serving traffic, which is exactly the behaviour that existed before this
   router existed and which APK/PDF routing depends on.
#. **Evaluated evidence.** Among eligible models, prefer one whose evaluated coverage
   also includes the request. Serving a model you did not measure is a worse outcome
   than serving one you did, and both are legal -- so this is a preference, not a gate.
#. **Production before experimental.** A production-registered model wins over an
   experimental one at equal evidence. This is deployment policy, stated once, here.
#. **Semantic version.** Higher version wins. Compared as ``(major, minor, patch)``
   numerically via a small parser, so ``0.10.0`` beats ``0.9.0`` -- which a string
   comparison gets backwards, and which would otherwise make model choice depend on
   how someone formatted a version string.
#. **Model name.** Lexicographic, ascending. The last resort, and it exists only so
   that two genuinely equal models resolve the same way forever rather than depending
   on enumeration order. A tie here means two models are interchangeable as far as
   the evidence goes, which the decision reports.

None of these is a metric. Ranking on ``auc_roc`` would mean comparing models whose
metrics were produced under different protocols -- the incumbent's operating point is
an untuned ``0.5`` while the Win32 candidate's was chosen on validation -- so the
"best" model would change every time a new one was trained.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.pe_subtypes import (
    PESubtype,
    SubtypeDetection,
    SubtypeRoutingError,
    detect_pe_subtype,
)

__all__ = [
    "RoutingDecision",
    "RoutingOutcome",
    "ModelCandidate",
    "compare_candidates",
    "route",
    "select",
    "version_key",
]

_VERSION_PART = re.compile(r"\d+")


class RoutingOutcome(str, Enum):
    """Why the ML layer will or will not answer."""

    PREDICT = "predict"
    UNSUPPORTED_SUBTYPE = "unsupported_subtype"
    UNSUPPORTED_FORMAT = "unsupported_format"
    INCONCLUSIVE_SUBTYPE = "inconclusive_subtype"
    NO_CAPABILITY = "no_capability"

    @property
    def may_predict(self) -> bool:
        return self is RoutingOutcome.PREDICT


@dataclass(frozen=True)
class ModelCandidate:
    """A model considered for this request, with the facts selection ranks on.

    Wraps the capability rather than replacing it. Every selection input is a field
    here, so the reason a model won or lost is readable from the candidate itself
    rather than inferred from the order it happened to arrive in.
    """

    label: str
    capability: ModelCapability
    #: ``"production"`` or ``"experimental"``. Deployment policy input to selection,
    #: never a substitute for capability -- an experimental model with no validated
    #: coverage loses to nothing, because it was never in the running.
    registry_kind: str = "production"
    #: True when the registry marks this model active for its contract.
    is_active: bool = False

    @property
    def name(self) -> str:
        """The model's own name, with the version stripped off the label.

        A label is ``"<name> v<version>"``. When the capability record carries the
        name it is authoritative; otherwise the label is split, and a label with no
        version component is treated as all name.
        """
        if self.capability.name:
            return self.capability.name
        head, sep, _tail = self.label.partition(" v")
        return head if sep else self.label

    @property
    def version(self) -> str:
        """The model's version, or ``""`` when no version is recorded.

        Deliberately *not* the whole label as a fallback. Doing that would let a
        label like ``"a"`` -- which has no version at all -- sort as version
        ``"a"``, inventing a version in order to rank on it, and would make model
        choice depend on a name. An unversioned model has no version and must fall
        through to the name clause.
        """
        if self.capability.version:
            return self.capability.version
        _head, sep, tail = self.label.rpartition(" v")
        if sep and version_key(tail)[0]:
            return tail
        return ""

    @property
    def registry_rank(self) -> int:
        return 0 if self.registry_kind == "production" else 1

    def covers(self, file_type: str, subtype: PESubtype | None) -> bool:
        """Whether this model is eligible, and why not in one string.

        Format and subtype are checked separately and for different reasons. A format
        claim comes from the compatibility policy; a PE subtype claim requires
        *validated* evidence, because a subtype listing without a measurement is an
        intention (see :meth:`ModelCapability.can_score`).
        """
        fmt = (file_type or "").lower()
        if not self.capability.can_score_format(fmt):
            return False
        if fmt == FileFormat.PE.value.lower():
            if subtype is None or subtype is PESubtype.UNKNOWN:
                return False
            if not self.capability.can_score(subtype):
                return False
        return True

    def evaluated_for(self, file_type: str, subtype: PESubtype | None) -> bool:
        """Whether a measurement backs this exact request."""
        fmt = (file_type or "").lower()
        evaluated = self.capability.evaluated_on
        if not evaluated.covers_format(fmt):
            return False
        if fmt == FileFormat.PE.value.lower():
            return bool(subtype) and evaluated.covers_subtype(subtype)  # type: ignore[arg-type]
        return True

    def skip_reason(self, file_type: str, subtype: PESubtype | None) -> str:
        """One sentence naming why this model was not eligible."""
        fmt = (file_type or "").lower()
        cap = self.capability
        if not cap.can_score_format(fmt):
            permitted = ", ".join(cap.supported_for_inference.formats) or "no format"
            if fmt == FileFormat.PE.value.lower():
                # The compatibility record for the universal contract no longer
                # declares pe (PE model separation task), so this reason names
                # both the format policy and the absent subtype declaration: a
                # contract-level 'universal' label is not evidence for any of
                # them, and the two questions have to be reported separately.
                return (
                    f"{self.label} may not score 'pe': its feature contract permits "
                    f"{permitted}, and it declares no validated PE subtype"
                )
            return (
                f"{self.label} may not score '{fmt}': its feature contract permits "
                f"{permitted}"
            )
        if fmt == FileFormat.PE.value.lower():
            if subtype is None or subtype is PESubtype.UNKNOWN:
                return (
                    f"{self.label} does not cover an undetermined PE subtype; "
                    "scoring a file whose subtype is unknown would attribute a "
                    "measurement to a population nothing was measured on"
                )
            if cap.supported_subtypes_state is not EvidenceState.VALIDATED:
                return (
                    f"{self.label} records no validated PE subtypes "
                    f"(state={cap.supported_subtypes_state.value}); an undeclared "
                    "capability is an unmeasured one, not a permissive one"
                )
            declared = ", ".join(sorted(s.value for s in cap.supported_subtypes))
            return f"{self.label} is validated for {declared}, not '{subtype.value}'"
        return f"{self.label} was not eligible for '{fmt}'"


@dataclass(frozen=True)
class RoutingDecision:
    """The result of the one routing decision. Never carries a probability."""

    outcome: RoutingOutcome
    file_type: str
    subtype: PESubtype | None
    #: Set only for :attr:`RoutingOutcome.PREDICT`.
    candidate: ModelCandidate | None = None
    reasons: tuple[str, ...] = ()
    detection: SubtypeDetection | None = None
    considered: tuple[str, ...] = ()
    #: Every candidate that was eligible, in the order the selection rule ranked
    #: them. Populated for ``PREDICT``; the winner is ``considered[0]``. Exposed so a
    #: reader can see that a second eligible model existed instead of inferring it.
    eligible: tuple[str, ...] = ()
    #: OOXML only: the package structure that selected the dedicated Word/Excel
    #: contract (``docx``/``docm``/``xlsx``/``xlsm``). ``None`` for every other
    #: format and for an OOXML request whose structure was not determined.
    structural_subtype: str | None = None

    @property
    def may_predict(self) -> bool:
        return self.outcome is RoutingOutcome.PREDICT and self.candidate is not None

    @property
    def model_label(self) -> str | None:
        return self.candidate.label if self.candidate else None

    @property
    def headline(self) -> str:
        """The one-line summary, used for user-facing refusal text."""
        return self.reasons[0] if self.reasons else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "file_type": self.file_type,
            "subtype": self.subtype.value if self.subtype else None,
            "structural_subtype": self.structural_subtype,
            "model": self.model_label,
            "may_predict": self.may_predict,
            "reasons": list(self.reasons),
            "detection": self.detection.describe() if self.detection else None,
            "considered_models": list(self.considered),
            "eligible_models": list(self.eligible),
            "selection_rule": SELECTION_RULE,
            "ml_scope_note": (
                "this decision governs the ML layer only. Static-analysis findings "
                "are unaffected and must still be reported."
            ),
        }


#: Recorded in every serialised decision so a reader can tell which rule chose the
#: model without re-deriving it.
SELECTION_RULE = (
    "capability, then deployment (active before inactive), then evaluated evidence, "
    "then production-before-experimental, then highest semantic version, then model "
    "name; never by metric, filename or directory order"
)


def version_key(version: str) -> tuple[tuple[int, ...], str]:
    """Sortable key for a version string, numerically per component.

    ``0.10.0`` must sort above ``0.9.0``. A plain string comparison says otherwise,
    which would make model choice depend on a formatting decision. Non-numeric
    trailing text (a ``-rc1``, say) is kept as a secondary key so ``1.0.0-rc1`` and
    ``1.0.0`` still order deterministically rather than raising.
    """
    parts = tuple(int(p) for p in _VERSION_PART.findall(version or ""))
    return parts, version or ""


def compare_candidates(
    a: ModelCandidate,
    b: ModelCandidate,
    *,
    file_type: str = "",
    subtype: PESubtype | None = None,
) -> int:
    """Total order over candidates: negative when ``a`` should be preferred.

    Each comparison implements exactly one clause of the documented selection rule,
    in the rule's order, and returns as soon as it decides. Written as an explicit
    comparator rather than a sort key because two of the clauses are *descending*
    (highest version wins, best-evaluated first) and expressing both directions in a
    single tuple key is where "which version is newer" quietly flips.

    ``file_type``/``subtype`` are needed only for the evaluated-evidence clause, which
    compares two candidates against *this* request. A comparison of two models with no
    request in hand falls back to the deployment and version clauses alone.

    Exposed as a function so the rule can be tested property by property, rather than
    only through the outcome of a full route.
    """
    # Clause 2: prefer the model a production deployment actually serves. Checked
    # before version because the whole point is that an operator's activation
    # decision outranks a version number -- otherwise registering v1.1.0 of a
    # shadowed family would silently take over from the model serving traffic.
    if a.is_active != b.is_active:
        return -1 if a.is_active else 1
    # Clause 2b: prefer a model that was measured on this exact population.
    if file_type:
        ae = a.evaluated_for(file_type, subtype)
        be = b.evaluated_for(file_type, subtype)
        if ae != be:
            return -1 if ae else 1
    # Clause 3: production before experimental.
    if a.registry_rank != b.registry_rank:
        return -1 if a.registry_rank < b.registry_rank else 1
    # Clause 4: highest semantic version.
    ka, kb = version_key(a.version), version_key(b.version)
    if ka != kb:
        return -1 if ka > kb else 1
    # Clause 5: last resort, so genuinely equal models resolve identically forever.
    if a.name != b.name:
        return -1 if a.name < b.name else 1
    if a.label != b.label:
        return -1 if a.label < b.label else 1
    return 0


def select(
    candidates: Sequence[ModelCandidate], file_type: str, subtype: PESubtype | None
) -> tuple[list[ModelCandidate], list[tuple[str, str]]]:
    """Eligible candidates in ranked order, plus every ineligibility reason.

    Returned as a pair rather than a single winner so the caller can report the full
    audit trail. A decision that shows only the winner cannot be audited by someone
    who disagrees with it.

    The order of the returned list is the rule's order, and it does not depend on the
    order ``candidates`` arrived in -- ``sort`` with an explicit comparator is stable,
    so two models the comparator calls equal keep their input order, and every
    remaining tie is broken by the comparator's final name/label clauses.
    """
    eligible: list[ModelCandidate] = []
    skipped: list[tuple[str, str]] = []
    for candidate in candidates:
        if candidate.covers(file_type, subtype):
            eligible.append(candidate)
        else:
            skipped.append((candidate.label, candidate.skip_reason(file_type, subtype)))

    ranked = sorted(
        eligible,
        key=functools.cmp_to_key(
            lambda a, b: compare_candidates(a, b, file_type=file_type, subtype=subtype)
        ),
    )  # type: ignore[arg-type]
    return ranked, skipped


def route(
    file_type: str,
    candidates: Sequence[ModelCandidate],
    *,
    features: Mapping[str, Any] | None = None,
    detection: SubtypeDetection | None = None,
    structural_subtype: str | None = None,
) -> RoutingDecision:
    """Decide whether the ML layer may score this file, and with which model.

    ``features`` is required for PE, because a PE subtype cannot be determined
    without them. For every other format it is not consulted, with one exception:
    OOXML packages carry a structural subtype (WordprocessingML vs
    SpreadsheetML, macro-free vs macro-enabled) that selects exactly one
    dedicated contract. When that subtype is not supplied, an OOXML request is
    *inconclusive* rather than allowed to pick a Word/Excel candidate by version
    or name -- the generic ``ooxml`` label is a container, not a population.
    """
    fmt = (file_type or "").lower()
    considered = tuple(c.label for c in candidates)

    if fmt == FileFormat.PE.value.lower():
        return _route_pe(fmt, candidates, features=features, detection=detection,
                         considered=considered)
    if fmt == "ooxml":
        return _route_ooxml(
            fmt, candidates, structural_subtype=structural_subtype,
            considered=considered,
        )
    return _route_format_level(fmt, candidates, considered=considered)


def _route_ooxml(
    fmt: str,
    candidates: Sequence[ModelCandidate],
    *,
    structural_subtype: str | None,
    considered: tuple[str, ...],
) -> RoutingDecision:
    """One structural subtype, one dedicated Word/Excel candidate, one route.

    The generic ``ooxml`` format is shared by five distinct populations
    (WordprocessingML, macro-enabled WordprocessingML, SpreadsheetML,
    macro-enabled SpreadsheetML and PresentationML). Treating the container as
    the selection key would let two Office models compete for the same upload,
    which is exactly the shared-model defect this dispatcher removes.
    """
    from malguard.ml.ooxml_document_schema import SUBTYPE_BY_TARGET, TARGET_BY_SUBTYPE

    capable = [
        candidate
        for candidate in candidates
        if candidate.capability.can_score_format(fmt) and candidate.is_active
    ]
    subtype = (structural_subtype or "").strip().lower()

    if not capable:
        return RoutingDecision(
            outcome=RoutingOutcome.UNSUPPORTED_FORMAT,
            file_type=fmt,
            subtype=None,
            reasons=(f"no registered model may score '{fmt}' files",),
            considered=considered,
            structural_subtype=subtype or None,
        )

    if subtype not in TARGET_BY_SUBTYPE:
        return RoutingDecision(
            outcome=RoutingOutcome.INCONCLUSIVE_SUBTYPE,
            file_type=fmt,
            subtype=None,
            reasons=(
                "the OOXML structural subtype was not determined, so no "
                "Word/Excel contract can be shown to cover this package",
                "the 'ooxml' container label alone is not a model population; "
                "scoring it with a Word or Excel candidate would attribute a "
                "measurement to a format that was never selected",
            ),
            considered=considered,
            structural_subtype=subtype or None,
        )

    target = TARGET_BY_SUBTYPE[subtype]
    eligible: list[ModelCandidate] = []
    reasons: list[str] = []
    for candidate in capable:
        contract = candidate.capability.supported_format
        if contract != target:
            other = SUBTYPE_BY_TARGET.get(contract)
            if other:
                reasons.append(
                    f"{candidate.label} is the dedicated {other} contract, not "
                    f"the {subtype} contract; it cannot answer this package"
                )
            else:
                reasons.append(
                    f"{candidate.label} does not declare the {subtype} structural "
                    "subtype"
                )
            continue
        if not candidate.covers(fmt, None):
            reasons.append(candidate.skip_reason(fmt, None))
            continue
        eligible.append(candidate)

    if not eligible:
        reasons.insert(
            0,
            f"no registered model may score OOXML packages whose structure is "
            f"'{subtype}'",
        )
        return RoutingDecision(
            outcome=RoutingOutcome.UNSUPPORTED_SUBTYPE,
            file_type=fmt,
            subtype=None,
            reasons=tuple(reasons),
            considered=considered,
            structural_subtype=subtype,
        )

    ranked = sorted(
        eligible,
        key=functools.cmp_to_key(
            lambda a, b: compare_candidates(a, b, file_type=fmt, subtype=None)
        ),
    )  # type: ignore[arg-type]
    winner = ranked[0]
    if len(ranked) > 1:
        reasons.append(
            f"{len(ranked)} models claim the {subtype} contract "
            f"({', '.join(c.label for c in ranked)}); {winner.label} was chosen "
            f"by the documented rule: {SELECTION_RULE}"
        )
    return RoutingDecision(
        outcome=RoutingOutcome.PREDICT,
        file_type=fmt,
        subtype=None,
        candidate=winner,
        reasons=tuple(reasons),
        considered=considered,
        eligible=tuple(c.label for c in ranked),
        structural_subtype=subtype,
    )


def _route_pe(
    fmt: str,
    candidates: Sequence[ModelCandidate],
    *,
    features: Mapping[str, Any] | None,
    detection: SubtypeDetection | None,
    considered: tuple[str, ...],
) -> RoutingDecision:
    if detection is None:
        if features is None:
            raise SubtypeRoutingError(
                "a PE request must carry either extracted features or a subtype "
                "detection; without one, no model can be shown to cover the file"
            )
        detection = detect_pe_subtype(features)

    if detection.subtype is PESubtype.UNKNOWN:
        # An inconclusive detection is not a coverage gap. Reporting it as
        # "unsupported subtype" would send an operator to acquire training data for
        # a subtype that was never identified.
        return RoutingDecision(
            outcome=RoutingOutcome.INCONCLUSIVE_SUBTYPE,
            file_type=fmt,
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

    ranked, skipped = select(candidates, fmt, detection.subtype)
    reasons = [reason for _, reason in skipped]

    if ranked:
        winner = ranked[0]
        if len(ranked) > 1:
            reasons.append(
                f"{len(ranked)} models are eligible "
                f"({', '.join(c.label for c in ranked)}); {winner.label} was chosen "
                f"by the documented rule: {SELECTION_RULE}"
            )
        else:
            reasons.append(
                f"selected {winner.label} by the documented rule: {SELECTION_RULE}"
            )
        return RoutingDecision(
            outcome=RoutingOutcome.PREDICT,
            file_type=fmt,
            subtype=detection.subtype,
            candidate=winner,
            reasons=tuple(reasons),
            detection=detection,
            considered=considered,
            eligible=tuple(c.label for c in ranked),
        )

    pe_scoped = [c for c in candidates if c.capability.is_pe_scoped]
    reasons.insert(
        0,
        (
            "no model in the registry carries a PE capability record at all, so "
            "there is nothing that could be shown to cover this file"
            if not pe_scoped
            else f"no registered model declares a validated capability for "
                 f"'{detection.subtype.value}'"
        ),
    )
    if pe_scoped:
        # The gap is missing model coverage for a subtype that *was* identified, so
        # acquiring training data for it could close the gap. A caller must be able
        # to tell that apart from an unreadable input without re-deriving anything.
        reasons.append(
            "this is a recognised PE subtype rather than an inconclusive "
            "detection: the gap is missing model coverage, which acquiring "
            "training data for this subtype could close"
        )
    return RoutingDecision(
        outcome=(
            RoutingOutcome.NO_CAPABILITY
            if not pe_scoped
            else RoutingOutcome.UNSUPPORTED_SUBTYPE
        ),
        file_type=fmt,
        subtype=detection.subtype,
        reasons=tuple(reasons),
        detection=detection,
        considered=considered,
    )


def _route_format_level(
    fmt: str, candidates: Sequence[ModelCandidate], *, considered: tuple[str, ...]
) -> RoutingDecision:
    """Route a non-PE format: APK, PDF, script, archive, anything else."""
    ranked, skipped = select(candidates, fmt, None)
    reasons = [reason for _, reason in skipped]

    if ranked:
        winner = ranked[0]
        if len(ranked) > 1:
            reasons.append(
                f"{len(ranked)} models are eligible "
                f"({', '.join(c.label for c in ranked)}); {winner.label} was chosen "
                f"by the documented rule: {SELECTION_RULE}"
            )
        return RoutingDecision(
            outcome=RoutingOutcome.PREDICT,
            file_type=fmt,
            subtype=None,
            candidate=winner,
            reasons=tuple(reasons),
            considered=considered,
            eligible=tuple(c.label for c in ranked),
        )

    reasons.insert(
        0,
        f"no registered model may score '{fmt}' files",
    )
    return RoutingDecision(
        outcome=RoutingOutcome.UNSUPPORTED_FORMAT,
        file_type=fmt,
        subtype=None,
        reasons=tuple(reasons),
        considered=considered,
    )


# Imported late to keep this module's import graph shallow: ``compatibility`` is the
# policy record, and reading it here rather than at module scope means a caller can
# substitute a compatibility matrix without importing the router first.
from malguard.ml.compatibility import FileFormat  # noqa: E402

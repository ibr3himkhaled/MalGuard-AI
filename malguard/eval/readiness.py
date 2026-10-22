"""Dataset-readiness gate for authorized real-data evaluations (M9.3).

This module sits **upstream** of the benchmark manifest:
`malguard.eval.manifest` validates *end-to-end verdict benchmark* cases, this
module validates the *dataset-side readiness claims* a case must carry before
it may enter any authorized real-data evaluation at all. It was added because
the M9.2 authorization audit found the missing prerequisites could not be
expressed or enforced anywhere (authorization reference, structural-validity
evidence, parent linkage for derivatives, split roles); it deliberately
composes with the existing manifest instead of replacing it —
:func:`to_labeled_case` hands an eligible case to the existing bench semantics
and there is no second benchmark implementation here.

**Governance status:** the readiness contract this module enforces is
*proposed* (see
`docs/evaluation/DATASET_READINESS_CONTRACT.md`, version ``1.0.0``). It is
governance-neutral plumbing: it never grants authorization, never labels
anything, and never infers the fields the contract forbids inferring. A
record that lacks required evidence fails closed — a missing authorization
reference is not implicit permission, a file signature is not proof of
structural validity, and a source file's label never propagates to a
corrupted derivative.

Fail-closed properties pinned by tests
(:mod:`tests.unit.test_eval.test_readiness_validation`):

* duplicate ``case_id`` is refused (the manifest layer rejects duplicates too;
  upstream cases repeat the rule so bad metadata cannot reach it);
* a real (non-synthetic) case without an ``authorization_ref`` or an
  ``origin_source`` is refused;
* a labeled case without ``label_basis`` + ``label_provenance`` is refused;
* a derived case without ``parent_case_id`` / ``transformation`` is refused;
  a derived case that claims a ground-truth label on any basis other than an
  explicit post-transform relabeling is refused (labels are not inherited);
  a derived case whose split role contradicts its parent's (when the parent
  is present) is refused (variants stay with their source family's split);
* a case claiming structural validity — or any analytic structural state —
  without recorded structural evidence is refused; parsing a signature is
  what the *detector* does, so it counts as no structural evidence anywhere
  downstream;
* an unlabeled case may not carry a supervised-metrics purpose;
* an excluded/unresolved case must carry a reason, so accounting can never
  silently drop it (the benchmark layer keeps refused/failed/unresolved
  visible; this layer requires the same honesty upstream);
* an unknown readiness version is refused.
"""

from __future__ import annotations

from dataclasses import dataclass

from malguard.eval.manifest import LabeledCase

READINESS_CONTRACT_VERSION = "1.0.0"

#: Roles a case may hold. The lifecycle rules live in
#: `docs/evaluation/PRE_EVALUATION_PLAN.md`; a case's role is declared by the
#: dataset owner, never derived.
SPLIT_ROLES = ("development", "policy_development", "final_evaluation")

#: What a case claims about its structure. ``signature_only`` means the case
#: carries a family signature and nothing more is claimed; the four analytic
#: states require recorded evidence (:const:`_EVIDENCE_REQUIRED`).
STRUCTURAL_STATES = (
    "unknown",
    "empty",
    "signature_only",
    "truncated",
    "structurally_malformed",
    "parseable_but_incomplete",
    "structurally_valid",
    "pre_extraction_refusal",
)

#: Which analytic structural states must carry ``structural_evidence``.
#: Note ``signature_only`` is deliberately absent: a signature is what a
#: detector matches, not what a validator parses, so claiming it needs no
#: evidence while claiming *any* analytic state does.
_EVIDENCE_REQUIRED = (
    "truncated",
    "structurally_malformed",
    "parseable_but_incomplete",
    "structurally_valid",
)

#: How a ground-truth label may be held. There is no ``inherited`` entry:
#: a derivative's source label is never transferable
#: (`docs/evaluation/LABELING_AND_DERIVATIVE_POLICY.md`, rule D4).
LABEL_BASES = (
    "measured_independent",
    "authorized_dataset_label",
    "relabeled_after_transform",
    "none_declared",
)

GROUND_TRUTH_STATES = ("malicious", "benign", "unlabeled")

#: What the case may be used for. ``supervised_metrics`` additionally
#: requires a ground-truth label; unlabeled or characterization-only cases
#: stay out of every quality metric by construction.
PURPOSES = (
    "supervised_metrics",
    "robustness_characterization_only",
    "excluded_from_metrics",
)

#: Why the case is in or out of the accounting — never silent.
RESOLUTIONS = ("included", "excluded", "unresolved")


@dataclass(frozen=True)
class DatasetCase:
    """One evaluation case's readiness metadata (see the contract document).

    Only ``case_id``/``file_format`` have conventional defaults-safety; the
    governance-bearing fields default to their *weakest* state
    (``structural_status="unknown"``, ``ground_truth="unlabeled"``,
    ``resolution="unresolved"``) so that a case which merely omits the truth
    is recorded as "nothing was established", never as a plausible claim.
    """

    case_id: str
    file_format: str
    #: in-repo/generated/malformed-variant cases are synthetic; a real case
    #: must carry authorization and origin (see validate rules below).
    synthetic: bool = False
    raw_sample_available: bool = False
    structural_status: str = "unknown"
    structural_evidence: str = ""
    origin_source: str = ""
    authorization_ref: str = ""
    ground_truth: str = "unlabeled"
    label_basis: str = "none_declared"
    label_provenance: str = ""
    derived: bool = False
    parent_case_id: str = ""
    transformation: str = ""
    split_role: str = ""
    purpose: str = "robustness_characterization_only"
    resolution: str = "unresolved"
    resolution_reason: str = ""
    analysis_ref: str = ""
    evaluator_version: str = ""
    protocol_version: str = ""


def validate_dataset_case(case: DatasetCase) -> None:
    """Refuse a single case whose readiness claims do not hold. Fail-closed."""
    if not case.case_id or not case.case_id.strip():
        raise ValueError("a readiness case requires a non-empty 'case_id'")
    if not case.file_format or not case.file_format.strip():
        raise ValueError(f"{case.case_id}: missing 'file_format'")
    if case.structural_status not in STRUCTURAL_STATES:
        raise ValueError(
            f"{case.case_id}: structural_status {case.structural_status!r} "
            f"is not one of {STRUCTURAL_STATES}"
        )
    if case.structural_status in _EVIDENCE_REQUIRED and not case.structural_evidence.strip():
        raise ValueError(
            f"{case.case_id}: a case claiming an analytic structural state "
            f"({case.structural_status!r}) must record 'structural_evidence' "
            "naming the validator or rule that established it; a matched file "
            "signature is detection evidence only, never structural evidence"
        )
    if not case.synthetic:
        if not case.authorization_ref.strip():
            raise ValueError(
                f"{case.case_id}: a non-synthetic case requires an "
                "'authorization_ref'; a missing authorization reference is "
                "not implicit permission"
            )
        if not case.origin_source.strip():
            raise ValueError(
                f"{case.case_id}: a non-synthetic case requires an "
                "'origin_source' identifying the authorized dataset"
            )
    if case.ground_truth not in GROUND_TRUTH_STATES:
        raise ValueError(
            f"{case.case_id}: ground_truth {case.ground_truth!r} is not one of "
            f"{GROUND_TRUTH_STATES}"
        )
    if case.ground_truth != "unlabeled":
        if case.label_basis not in LABEL_BASES or case.label_basis == "none_declared":
            raise ValueError(
                f"{case.case_id}: a labeled case needs a label_basis from "
                f"{LABEL_BASES}, not {case.label_basis!r}"
            )
        if not case.label_provenance.strip():
            raise ValueError(
                f"{case.case_id}: a labeled case must name its "
                "'label_provenance' (who measured/assigned it and how)"
            )
    if case.derived:
        if not case.parent_case_id.strip():
            raise ValueError(
                f"{case.case_id}: a derived case requires 'parent_case_id'"
            )
        if not case.transformation.strip():
            raise ValueError(
                f"{case.case_id}: a derived case must record its "
                "'transformation' history"
            )
        if case.ground_truth != "unlabeled" and case.label_basis != "relabeled_after_transform":
            raise ValueError(
                f"{case.case_id}: a derived case claiming ground truth must "
                "have been explicitly relabeled after its transformation "
                f"(label_basis 'relabeled_after_transform'), not "
                f"{case.label_basis!r}; a source file's label never "
                "propagates to a corrupted derivative"
            )
    if case.purpose not in PURPOSES:
        raise ValueError(f"{case.case_id}: purpose {case.purpose!r} is not one of {PURPOSES}")
    if case.purpose == "supervised_metrics" and case.ground_truth == "unlabeled":
        raise ValueError(
            f"{case.case_id}: an unlabeled case cannot carry purpose "
            "'supervised_metrics'; no supervised metric may consume it"
        )
    if case.resolution not in RESOLUTIONS:
        raise ValueError(
            f"{case.case_id}: resolution {case.resolution!r} is not one of {RESOLUTIONS}"
        )
    if case.resolution in ("excluded", "unresolved") and not case.resolution_reason.strip():
        raise ValueError(
            f"{case.case_id}: an {case.resolution} case must carry a "
            "'resolution_reason'; the accounting never drops a case silently"
        )
    if case.split_role and case.split_role not in SPLIT_ROLES:
        raise ValueError(
            f"{case.case_id}: split_role {case.split_role!r} is not one of {SPLIT_ROLES}"
        )
    if case.split_role == "" and not case.synthetic:
        raise ValueError(
            f"{case.case_id}: a real case must declare its split_role "
            f"(one of {SPLIT_ROLES}) before it may enter an evaluation"
        )


def validate_readiness(
    cases: list[DatasetCase], readiness_version: str = READINESS_CONTRACT_VERSION
) -> list[DatasetCase]:
    """Validate a readiness record set, refusing the whole set on any defect.

    Also enforces the family-level rules a single record cannot see:

    * ``case_id`` uniqueness across the set;
    * a derived case whose parent is present must hold the parent's
      ``split_role`` (related variants stay in their source family's split
      unless a protocol-approved alternative exists).
    """
    if readiness_version != READINESS_CONTRACT_VERSION:
        raise ValueError(
            f"readiness_version must be {READINESS_CONTRACT_VERSION!r} (got "
            f"{readiness_version!r}); a bump requires updating this module "
            "and its tests on purpose"
        )
    if not cases:
        raise ValueError("a readiness record set carries at least one case")
    seen: dict[str, DatasetCase] = {}
    for case in cases:
        if case.case_id in seen:
            raise ValueError(f"duplicate 'case_id' {case.case_id!r} in the readiness set")
        seen[case.case_id] = case
        validate_dataset_case(case)
    for case in cases:
        if case.derived and case.parent_case_id in seen:
            parent = seen[case.parent_case_id]
            if case.split_role and case.split_role != parent.split_role:
                raise ValueError(
                    f"{case.case_id}: derived case declares split_role "
                    f"{case.split_role!r} but its parent {case.parent_case_id!r} "
                    f"holds {parent.split_role!r}; related variants stay with "
                    "their source family's split"
                )
    return cases


def to_labeled_case(case: DatasetCase) -> LabeledCase:
    """Hand an eligible case to the existing benchmark-manifest semantics.

    The bridge, not a second framework: the bench layer's honesty rules
    (four-state verdicts, label vocabulary, synthetic declaration,
    ``label_evidence`` provenance) remain the single downstream contract.
    A case is eligible only when it is resolved ``included``, carries a
    defensible ground-truth label, and points at a captured analysis record;
    everything else must be represented upstream in the readiness accounting.
    """
    if case.resolution != "included":
        raise ValueError(
            f"{case.case_id}: only a resolution 'included' case may enter the "
            "benchmark layer; excluded/unresolved cases stay in upstream "
            "accounting"
        )
    if case.ground_truth not in ("malicious", "benign"):
        raise ValueError(
            f"{case.case_id}: the benchmark layer requires a measured "
            "malicious/benign label; unlabeled cases never contribute to "
            "supervised metrics"
        )
    if not case.analysis_ref.strip():
        raise ValueError(
            f"{case.case_id}: entering the benchmark layer requires an "
            "'analysis_ref' pointing at the captured verdict record"
        )
    return LabeledCase(
        case_id=case.case_id,
        analysis_ref=case.analysis_ref,
        label=case.ground_truth,
        synthetic=case.synthetic,
        label_evidence=case.label_provenance,
    )

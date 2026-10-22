"""Readiness-gate validation tests (M9.3 WS-E).

``malguard/eval/readiness.py`` is the upstream gate for authorized real-data
evaluations. These tests pin its fail-closed behavior with synthetic metadata
only — no restricted dataset, no real sample content, no permissions claimed.
The governance counterpart (what the fields mean and who supplies them) is
``docs/evaluation/DATASET_READINESS_CONTRACT.md``.
"""

from __future__ import annotations

import pytest

from malguard.eval.manifest import LabeledCase
from malguard.eval.readiness import (
    READINESS_CONTRACT_VERSION,
    DatasetCase,
    to_labeled_case,
    validate_dataset_case,
    validate_readiness,
)


def real_case(case_id: str = "ember2024-pdf-row-0042", **overrides) -> DatasetCase:
    """A minimally complete *authorized* real single-file case."""
    base = dict(
        case_id=case_id,
        file_format="pdf",
        synthetic=False,
        raw_sample_available=True,
        structural_status="structurally_valid",
        structural_evidence="parser-based structural check per format protocol",
        origin_source="ember2024_apk v1.0 (authorized split source)",
        authorization_ref="docs/evaluation/PROTOCOL_AMENDMENT_PLACEHOLDER",
        ground_truth="benign",
        label_basis="authorized_dataset_label",
        label_provenance="official split label for the named dataset row",
        split_role="final_evaluation",
        purpose="supervised_metrics",
        resolution="included",
        analysis_ref="captured/row-0042.json",
    )
    base.update(overrides)
    return DatasetCase(**base)


# ------------------------------------------------------------ happy paths


def test_an_authorized_real_case_with_full_readiness_is_accepted() -> None:
    cases = validate_readiness([real_case()])
    assert len(cases) == 1
    validate_dataset_case(cases[0])


def test_related_derivatives_stay_with_their_parents_split() -> None:
    parent = real_case("parent-1")
    child = DatasetCase(
        case_id="parent-1-mz-truncated",
        file_format="pdf",
        synthetic=False,
        structural_status="truncated",
        structural_evidence="parser-based structural check truncated the body",
        origin_source="derived in-evaluation, authorized source",
        authorization_ref="amendment",
        derived=True,
        parent_case_id="parent-1",
        transformation="truncated body at 64 bytes; no label inheritance",
        split_role="final_evaluation",  # same family split
        purpose="robustness_characterization_only",
        resolution="included",  # enters accounting, not supervised metrics
    )
    cases = validate_readiness([parent, child])
    assert cases[1].parent_case_id == "parent-1"


# --------------------------------------------------- missing authorization


def test_a_missing_authorization_reference_is_refused_not_implicit() -> None:
    with pytest.raises(ValueError, match="authorization_ref"):
        validate_readiness(
            [real_case(authorization_ref="")]
        )


def test_missing_label_provenance_is_refused() -> None:
    with pytest.raises(ValueError, match="label_provenance"):
        validate_readiness([real_case(label_provenance="")])


def test_a_derived_case_without_parent_or_transformation_is_refused() -> None:
    with pytest.raises(ValueError, match="parent_case_id"):
        validate_readiness([real_case(derived=True, parent_case_id="")])
    with pytest.raises(ValueError, match="transformation"):
        validate_readiness(
            [real_case(derived=True, parent_case_id="parent-1")]
        )


def test_duplicate_case_ids_are_refused_upstream() -> None:
    with pytest.raises(ValueError, match="duplicate 'case_id'"):
        validate_readiness([real_case("dup-1"), real_case("dup-1")])


def test_an_unknown_readiness_version_is_refused() -> None:
    with pytest.raises(ValueError, match="readiness_version"):
        validate_readiness(
            [real_case()], readiness_version="9.9.9"
        )
    assert READINESS_CONTRACT_VERSION == "1.0.0"


def test_contradictory_split_declarations_across_a_family_are_refused() -> None:
    parent = real_case("parent-2", split_role="policy_development")
    child = DatasetCase(
        case_id="parent-2-mz-truncated",
        file_format="pdf",
        synthetic=False,
        structural_status="truncated",
        structural_evidence="parser found the header truncated mid-body",
        origin_source="derived",
        authorization_ref="amendment",
        derived=True,
        parent_case_id="parent-2",
        transformation="truncated body",
        split_role="final_evaluation",  # contradicts the parent's role
        purpose="supervised_metrics",
        ground_truth="malicious",
        label_basis="relabeled_after_transform",
        label_provenance="independent relabeling per the derivative protocol",
        resolution="included",
        analysis_ref="captured/child.json",
    )
    with pytest.raises(ValueError, match="split_role.*parent"):
        validate_readiness([parent, child])


# ----------------------------------- structural validity is never inferred


def test_a_signature_match_alone_never_counts_as_structural_validity() -> None:
    """The whole point of the structural/label separation: a case that only
    matched a family signature must either declare ``signature_only`` (no
    evidence needed — nothing analytic is claimed) or record real structural
    evidence; claiming ``structurally_valid`` with the detector's verdict as
    the "evidence" is refused."""
    with pytest.raises(ValueError, match="structural_evidence"):
        validate_readiness(
            [real_case(structural_status="structurally_valid", structural_evidence="")]
        )
    # declaring only what detection established is honest and accepted:
    only_signature = real_case(
        case_id="sig-only",
        structural_status="signature_only",
        structural_evidence="",  # nothing more is claimed
    )
    validate_readiness([only_signature])


def test_labeled_cases_require_a_declared_label_basis() -> None:
    with pytest.raises(ValueError, match="label_basis"):
        validate_readiness(
            [real_case(label_basis="none_declared")]
        )


def test_a_derivative_cannot_inherit_its_source_label() -> None:
    """The M9.2 labeling barrier, pinned: a corrupted derivative keeps its
    source's label only on paper nobody may write — the gate refuses any
    ground-truth claim that is not an explicit post-transform relabeling."""
    inherited = real_case(
        case_id="parent-1-mz-truncated",
        derived=True,
        parent_case_id="parent-1",
        transformation="truncated body",
        ground_truth="benign",  # parent's class, taken over
        label_basis="authorized_dataset_label",  # i.e. inherited
        resolution="unresolved",
        resolution_reason="label inheritance is not permitted",
    )
    with pytest.raises(ValueError, match="never propagates|relabeled_after_transform"):
        validate_readiness([real_case("parent-1"), inherited])


def test_unlabeled_cases_cannot_carry_a_supervised_purpose() -> None:
    with pytest.raises(ValueError, match="supervised_metrics"):
        validate_readiness(
            [
                real_case(
                    ground_truth="unlabeled",
                    label_basis="none_declared",
                    label_provenance="",
                    purpose="supervised_metrics",
                    resolution="excluded",
                    resolution_reason="unlabeled case excluded from metrics",
                )
            ]
        )


def test_excluded_and_unresolved_cases_must_carry_a_reason() -> None:
    with pytest.raises(ValueError, match="resolution_reason"):
        validate_readiness([real_case(resolution="excluded", resolution_reason="")])
    with pytest.raises(ValueError, match="resolution_reason"):
        validate_readiness([real_case(resolution="unresolved", resolution_reason="")])
    resolved = validate_readiness(
        [
            real_case(
                resolution="unresolved",
                resolution_reason="inference refused by the model path",
                analysis_ref="",  # no captured record exists
            )
        ]
    )
    assert resolved[0].resolution == "unresolved"


def test_the_readiness_gate_never_infers_the_governance_fields() -> None:
    """A malformed record must be refused with its truth missing, never
    defaulted into a plausible-looking authorization, label or validity."""
    with pytest.raises(ValueError, match="authorization_ref"):
        validate_dataset_case(
            DatasetCase(case_id="bare", file_format="pdf", synthetic=False)
        )
    bare = DatasetCase(case_id="synthetic-bare", file_format="pdf", synthetic=True)
    with pytest.raises(ValueError, match="resolution_reason"):
        # even a barely-initialized synthetic case cannot dodge the accounting:
        # 'unresolved' requires a stated reason (default would have nothing).
        validate_dataset_case(bare)
    explained = DatasetCase(
        case_id="synthetic-bare",
        file_format="pdf",
        synthetic=True,
        resolution="unresolved",
        resolution_reason="nothing was established yet",
    )
    validate_dataset_case(explained)
    assert explained.ground_truth == "unlabeled"
    assert explained.structural_status == "unknown"
    assert explained.authorization_ref == ""  # syntheses need none; nothing invented
    assert explained.resolution == "unresolved"


# --------------------------------------------------- the bridge to the bench


def test_eligible_cases_bridge_into_the_existing_manifest_semantics() -> None:
    """The composition property: an eligible readiness case converts into the
    bench layer's ``LabeledCase`` unchanged — no second framework is created;
    downstream honesty rules stay single-sourced in ``malguard.eval.manifest``."""
    labeled = to_labeled_case(real_case())
    assert isinstance(labeled, LabeledCase)
    assert labeled.label == "benign"
    assert labeled.synthetic is False
    assert labeled.label_evidence == "official split label for the named dataset row"


def test_ineligible_cases_refuse_at_the_bridge() -> None:
    with pytest.raises(ValueError, match="included"):
        to_labeled_case(
            real_case(resolution="unresolved", resolution_reason="refused by gate")
        )
    with pytest.raises(ValueError, match="unlabeled"):
        to_labeled_case(
            real_case(
                ground_truth="unlabeled",
                label_basis="none_declared",
                label_provenance="",
                purpose="robustness_characterization_only",
                resolution="included",
                analysis_ref="captured/orphan.json",
            )
        )
    with pytest.raises(ValueError, match="analysis_ref"):
        to_labeled_case(real_case(analysis_ref=""))

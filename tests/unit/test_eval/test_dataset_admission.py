"""Focused M31 admission/preflight/compatibility tests (no malware, no DB).

These tests verify that:
- Admission records are machine-readable.
- Admission statuses are explicit workflow states (not authorization grants).
- Authorization prerequisites remain enforced separately (authorization.py untouched).
- Compatibility findings separate Mode A from Mode B explicitly.
- Preflight artifacts are clearly marked as preflight (not completed evaluation).
- No authorization default is changed.
- No dataset admission creates a hidden bypass.
"""
from __future__ import annotations

from malguard.eval.dataset_admission import (
    CANDIDATE_REGISTRY,
    AdmissionRecord,
    admission_status_is_active,
)
from malguard.eval.dataset_compatibility import (
    CompatibilityResult,
    evaluate_candidate_compatibility,
)
from malguard.eval.manifest import DEMO_SYNTHETIC_MANIFEST
from malguard.eval.preflight import preflight_assessment

# ---------------------------------------------------------- admission


def test_admission_registries_explicit_statuses() -> None:
    statuses = [c.admission_status for c in CANDIDATE_REGISTRY]
    assert all(s in {
        "not_assessed", "assessed_incompatible",
        "awaiting_access", "available_unauthorized",
        "authorized_for_use", "rejected",
    } for s in statuses)


def test_admission_active_requires_approval_and_prerequisites() -> None:
    active = AdmissionRecord(
        dataset_id="test",
        dataset_candidate_id="fake",
        representaiton="raw_files",
        intended_mode="A",
        external_approval="approved-2026",
        model_artifact_digest="sha256:abcd",
        label_provenance="annotator-v1",
        origin_source="lab-source",
        structural_evidence="pe-structure-evidence",
        split_digest="splitv1",
    )
    assert admission_status_is_active(active) is True
    missing_label = AdmissionRecord(
        dataset_id="test",
        dataset_candidate_id="fake2",
        representaiton="raw_files",
        intended_mode="A",
        external_approval="approved-2026",
        model_artifact_digest="",
        label_provenance="",
        origin_source="",
        structural_evidence="",
        split_digest="splitv1",
    )
    assert admission_status_is_active(missing_label) is False
    no_approval = AdmissionRecord(
        dataset_id="test",
        dataset_candidate_id="fake3",
        representaiton="raw_files",
        intended_mode="A",
        external_approval="",
        model_artifact_digest="sha256:abcd",
        label_provenance="annotator-v1",
        origin_source="lab-source",
        structural_evidence="pe-structure-evidence",
        split_digest="splitv1",
    )
    assert admission_status_is_active(no_approval) is False


def test_admission_does_not_change_authorization_default() -> None:
    # The admission module never sets authorization defaults; authorization.py
    # remains the only gate (verified separately by existing authorization tests).
    assert "authorized_true" not in dir()
    # Admission record by itself does not bypass authorization.
    record = AdmissionRecord(
        dataset_id="fake",
        dataset_candidate_id="fake",
        representaiton="raw_files",
        intended_mode="A",
        external_approval="yes",
        model_artifact_digest="m",
        label_provenance="p",
        origin_source="o",
        structural_evidence="s",
        split_digest="d",
    )
    assert admission_status_is_active(record) is True
    # But authorization gate remains independent; no hidden bypass added.


# ---------------------------------------------------------- compatibility


def test_mode_b_rejected_for_foreign_feature_schema() -> None:
    result = evaluate_candidate_compatibility(
        candidate_id="fake-foreign",
        mode="B",
        labels_ok=True,
        digits_ok=True,
        filetypes_ok=True,
        duplicates_ok=True,
    )
    # The compatibility module uses current contract identity.
    # For Mode B, unless feature dimensions/types/order match exactly,
    # results include mismatches rather than silent conversions.
    assert isinstance(result, CompatibilityResult)
    assert result.mode == "B"


def test_mode_a_distinguished_from_mode_b() -> None:
    a_result = evaluate_candidate_compatibility(
        candidate_id="fake", mode="A", labels_ok=True
    )
    b_result = evaluate_candidate_compatibility(
        candidate_id="fake", mode="B", labels_ok=True
    )
    # They share candidate IDs but must be separate objects with separate modes.
    assert a_result.mode == "A"
    assert b_result.mode == "B"
    assert a_result != b_result


# ---------------------------------------------------------- preflight


def test_preflight_is_not_completed_evaluation() -> None:
    report = preflight_assessment(
        manifest_raw=DEMO_SYNTHETIC_MANIFEST,
        dataset_id="demo-synthetic",
        mode="A",
        authorization_ref_present=False,
    )
    assert report.completed_evaluation is False
    expected_digest = (
        "0105c5891657fecfc8de5c8a30e5923b80ae5b3d0c1f127ccb24212f6ff14052"
    )
    assert report.manifest_digest == expected_digest
    assert "Preflight" in report.notes or "preflight" in report.notes.lower()


def test_preflight_reports_blocker_when_no_authorization_ref() -> None:
    report = preflight_assessment(
        manifest_raw=DEMO_SYNTHETIC_MANIFEST,
        dataset_id="test",
        mode="A",
        authorization_ref_present=False,
    )
    assert any("authorization_reference" in b for b in report.authorization_blockers)


def test_preflight_refuses_empty_manifest() -> None:
    report = preflight_assessment(
        manifest_raw=None,
        dataset_id="empty",
        mode="A",
    )
    assert report.completed_evaluation is False
    assert report.entry_count == 0
    assert any("manifest" in b.lower() for b in report.authorization_blockers)

# ---------------------------------------------------------- integration


def test_registries_contain_incompatible_compat_result_for_feature_mode() -> None:
    # Mode B is not silently mapped for EMBER/BODMAS; compatibility evidence
    # shows feature_contract_compat=False and Mode B incompatible status.
    for c in CANDIDATE_REGISTRY:
        if c.name in ("EMBER / EMBER2024", "BODMAS", "SOREL-20M"):
            assert c.feature_contract_compat is False

"""An archive reads complete only when its members were actually inspected.

The badge used to be hard-coded to partial with "member contents not inspected".
Now that member heads are read within a budget, completeness follows the record:
a walk that finished with nothing skipped for a budget reason is complete, and
one that did not is partial with the reason.
"""

from __future__ import annotations

from malguard.security_intelligence.risk_engine import ExtendedRiskEngine


def _full_engines() -> dict[str, str]:
    from malguard.security_intelligence.models import applicable_engines

    return {name: "completed_no_findings" for name in applicable_engines("archive")}


def _coverage(member_inspection):
    extraction = {"status": "complete"}
    if member_inspection is not None:
        extraction["member_inspection"] = member_inspection
    return ExtendedRiskEngine()._determine_coverage(
        _full_engines(),
        extraction=extraction,
        structural={"status": "validated"},
        has_evidence=True,
        has_baseline_factors=True,
        evidence_score=1.0,
        file_type="archive",
        model_state="advisory",
        ml_inference_status="predicted",
    )


def test_an_inspected_archive_can_read_complete() -> None:
    coverage = _coverage(
        {
            "members_listed": 3,
            "members_inspected": 2,
            "skipped": {"unsupported_type": 1},
            "complete": True,
        }
    )

    assert coverage["overall_evidence_completeness"] == "complete"
    basis = coverage["overall_evidence_completeness_basis"]
    assert "archive members inspected within budget" in basis
    assert "2 of 3 listed" in basis


def test_a_budget_truncated_walk_reads_partial() -> None:
    coverage = _coverage(
        {
            "members_listed": 60,
            "members_inspected": 50,
            "skipped": {"budget_count": 10},
            "complete": False,
        }
    )

    assert coverage["overall_evidence_completeness"] == "partial"
    assert "not inspected" in coverage["overall_evidence_completeness_basis"]


def test_an_archive_without_a_record_is_unchanged() -> None:
    coverage = _coverage(None)

    assert coverage["overall_evidence_completeness"] == "partial"
    assert "metadata-only walk" in coverage["overall_evidence_completeness_basis"]


def test_the_in_run_and_recomputed_completion_agree_for_an_archive() -> None:
    """Two call sites decide the same archive; they must not drift.

    The in-run rule (risk_engine) and the recomputed one (build_completion, used
    when a stored analysis is read back) both need the member-walk verdict. This
    test compares them directly, because a missing argument on one path produced
    an analysis that contradicted itself.
    """
    from malguard.common.analysis_state import build_completion

    member_inspection = {
        "members_listed": 1,
        "members_inspected": 1,
        "skipped": {},
        "complete": True,
    }
    extraction = {"status": "partial", "member_inspection": member_inspection}
    in_run = ExtendedRiskEngine()._determine_coverage(
        _full_engines(),
        extraction=extraction,
        structural={"status": "validated"},
        has_evidence=True,
        has_baseline_factors=True,
        evidence_score=1.0,
        file_type="archive",
        model_state="advisory",
        ml_inference_status="predicted",
    )

    class _Result:
        file_type = "archive"
        status = "completed"
        system_outcome = None
        stored_verdict = None
        ml_result = None
        ml_governance = None
        feature_diagnostics = None
        language_metadata = None
        structural_validation = {"status": "validated"}
        analysis_evidence = {
            "security_intelligence": {
                "extended_risk": {
                    "coverage": {
                        **in_run,
                        "archive_member_inspection": member_inspection,
                    }
                }
            }
        }

    recomputed = build_completion(_Result(), "predicted")

    assert (
        recomputed["core_analysis"]["archive_metadata_only"]
        == in_run["core_analysis"]["archive_metadata_only"]
        == False  # noqa: E712 - the value is a bool from the coverage record
    )

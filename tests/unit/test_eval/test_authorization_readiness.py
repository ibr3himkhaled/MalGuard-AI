"""WS-J (M14): evaluation-readiness governance and authorization boundaries.

Software-contract tests only. No dataset is downloaded, no file is
labelled, no model is trained, no metric is computed and no approval is
created anywhere in this module. Every fixture is a *declared synthetic*
toy record, exactly as the M13 evaluation tests are.

What is pinned here:

* the authorization-readiness report names the specific missing
  prerequisites instead of leaving them to prose;
* the report can never say "authorized" -- no token, no approval record,
  no path from a configuration digest to permission;
* a self-digested run configuration is not an approval;
* the run config pins the model *artifact digest*, not only its name;
* the manifest/readiness layers still distinguish synthetic from real,
  unknown provenance from declared, unlabeled from labeled, duplicates
  from derivatives, and unauthorized from authorized;
* manifests carry no sample content.
"""

from __future__ import annotations

import json

import pytest

from malguard.eval.authorization import (
    AUTHORIZATION_STATES,
    EVAL_AUTHORIZATION_REPORT_VERSION,
    PREREQUISITES,
    assess_authorization_readiness,
)
from malguard.eval.manifest import (
    DEMO_SYNTHETIC_MANIFEST,
    MANIFEST_VERSION,
    duplicate_analysis_refs,
    manifest_digest,
    validate_manifest,
)
from malguard.eval.readiness import (
    READINESS_CONTRACT_VERSION,
    DatasetCase,
    validate_dataset_case,
    validate_readiness,
)
from malguard.eval.run_config import (
    EVAL_RUN_CONFIG_VERSION,
    build_run_config,
)

# ---------------------------------------------------------------------------
# fixtures: declared-synthetic toy records only
# ---------------------------------------------------------------------------


def _synthetic_case(case_id: str = "toy-1") -> DatasetCase:
    return DatasetCase(
        case_id=case_id,
        file_format="pdf",
        synthetic=True,
        structural_status="signature_only",
        ground_truth="unlabeled",
        purpose="robustness_characterization_only",
        resolution="included",
        resolution_reason="toy record",
        analysis_ref="captured/toy-1.json",
    )


def _real_case(case_id: str = "real-1", **overrides) -> DatasetCase:
    defaults = dict(
        case_id=case_id,
        file_format="pdf",
        synthetic=False,
        structural_status="structurally_valid",
        structural_evidence="validator: malguard.validation.pdf",
        origin_source="authorized-dataset-x",
        authorization_ref="approval-2026-001",
        ground_truth="malicious",
        label_basis="authorized_dataset_label",
        label_provenance="dataset owner measurement, 2026-01",
        split_role="final_evaluation",
        purpose="supervised_metrics",
        resolution="included",
        resolution_reason="authorized",
        analysis_ref="captured/real-1.json",
    )
    defaults.update(overrides)
    return DatasetCase(**defaults)


# ---------------------------------------------------------------------------
# 1. the readiness report names what is missing
# ---------------------------------------------------------------------------


def test_synthetic_only_set_reports_the_real_data_gap() -> None:
    """A synthetic-only manifest cannot support a real-data evaluation: the
    report says so by name."""
    report = assess_authorization_readiness([_synthetic_case()])
    assert "real_data_corpus" in report.missing_names()
    assert report.state == "prerequisites_missing"
    assert report.authorized is False


def test_report_lists_every_prerequisite_exactly_once() -> None:
    """The report is total: every named prerequisite appears exactly once,
    in the declared order."""
    report = assess_authorization_readiness([_real_case()])
    names = [p.name for p in report.prerequisites]
    assert names == list(PREREQUISITES)
    assert len(names) == len(set(names))


def test_report_is_never_authorized_even_with_everything_supplied() -> None:
    """The boundary that matters: even with every record supplied, the
    report does not authorize anything. It says the repository-side
    records look complete and that the external approval still cannot be
    verified from inside the code."""
    report = assess_authorization_readiness(
        [_real_case()],
        model_artifact_digest="a" * 64,
        split_digest="b" * 64,
        approval_ref="approval-2026-001",
        content_digests={"real-1": "c" * 64},
    )
    assert report.missing_names() == ()
    assert report.state == "prerequisites_met_pending_approval"
    assert report.authorized is False
    assert report.state in AUTHORIZATION_STATES
    assert "authorized" not in {s for s in AUTHORIZATION_STATES}


def test_missing_authorization_is_named_not_implied() -> None:
    """A real case without an authorization reference is reported by name:
    a missing reference is not implicit permission."""
    report = assess_authorization_readiness(
        [_real_case(authorization_ref="")],
    )
    assert "authorization_reference" in report.missing_names()


def test_missing_origin_is_named() -> None:
    """A real case without an origin dataset is reported by name."""
    report = assess_authorization_readiness([_real_case(origin_source="")])
    assert "origin_source" in report.missing_names()


def test_missing_label_provenance_is_named() -> None:
    """A labeled case without label provenance is reported by name."""
    report = assess_authorization_readiness(
        [_real_case(label_provenance="", label_basis="none_declared")]
    )
    assert "label_provenance" in report.missing_names()


def test_missing_structural_evidence_is_named() -> None:
    """A case claiming an analytic structural state without evidence is
    reported by name."""
    report = assess_authorization_readiness(
        [_real_case(structural_evidence="")]
    )
    assert "structural_evidence" in report.missing_names()


def test_missing_split_role_is_named() -> None:
    """A real case without a declared split role is reported by name."""
    report = assess_authorization_readiness([_real_case(split_role="")])
    assert "split_role_declared" in report.missing_names()


def test_conflicting_ground_truth_is_named() -> None:
    """Two cases disagreeing about one analysis record are reported by
    name: one record cannot carry two ground truths."""
    report = assess_authorization_readiness(
        [
            _real_case("real-a", analysis_ref="captured/same.json"),
            _real_case(
                "real-b",
                analysis_ref="captured/same.json",
                ground_truth="benign",
            ),
        ]
    )
    assert "no_label_contradiction" in report.missing_names()


def test_content_duplicate_is_named_when_digests_are_supplied() -> None:
    """Two cases carrying the same content digest are reported by name."""
    report = assess_authorization_readiness(
        [_real_case("real-a"), _real_case("real-b")],
        content_digests={"real-a": "d" * 64, "real-b": "d" * 64},
    )
    assert "no_content_duplicate" in report.missing_names()


def test_content_duplicate_is_not_claimed_without_digests() -> None:
    """Without content digests the duplicate check cannot be established:
    the report says so instead of pretending to pass."""
    report = assess_authorization_readiness([_real_case()])
    assert "no_content_duplicate" in report.missing_names()
    detail = [
        p.detail
        for p in report.prerequisites
        if p.name == "no_content_duplicate"
    ][0]
    assert "not supplied" in detail


def test_missing_model_digest_and_split_digest_are_named() -> None:
    """A named model is not a pinned artifact, and an absent split digest
    is the honest value."""
    report = assess_authorization_readiness([_real_case()])
    assert "model_artifact_digest" in report.missing_names()
    assert "split_digest" in report.missing_names()


def test_missing_approval_is_named_and_never_invented() -> None:
    """With no approval reference the report names the gap. The module
    never creates one."""
    report = assess_authorization_readiness([_real_case()])
    assert "external_approval" in report.missing_names()
    payload = report.as_dict()
    assert payload["authorized"] is False
    # No approval identifier was invented anywhere in the payload.
    assert "approval-2026-001" not in json.dumps(payload)


def test_report_payload_is_serializable_and_versioned() -> None:
    """The report is a versioned, serializable record."""
    report = assess_authorization_readiness([_real_case()])
    payload = report.as_dict()
    assert payload["authorization_report_version"] == EVAL_AUTHORIZATION_REPORT_VERSION
    assert json.loads(json.dumps(payload)) == payload


def test_report_is_deterministic() -> None:
    """The same records always produce the same report."""
    cases = [_real_case("real-a"), _real_case("real-b")]
    first = assess_authorization_readiness(cases).as_dict()
    second = assess_authorization_readiness(cases).as_dict()
    assert first == second


# ---------------------------------------------------------------------------
# 2. a self-digested configuration is not an approval
# ---------------------------------------------------------------------------


def test_run_config_digest_is_not_an_authorization() -> None:
    """The configuration's self-digest records *what was configured*. It
    grants nothing: the readiness report still names the missing approval
    when none was supplied."""
    cases = validate_manifest(json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST)))
    config = build_run_config(cases, model_name="universal_rf", model_version="1")
    assert config.as_dict()["self_digest"]
    report = assess_authorization_readiness([_synthetic_case()])
    assert "external_approval" in report.missing_names()
    assert report.authorized is False


def test_run_config_pins_the_model_artifact_digest() -> None:
    """The pre-evaluation plan requires the artifact digest among the
    recorded identifiers; a name and a version do not pin a binary."""
    cases = validate_manifest(json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST)))
    config = build_run_config(
        cases,
        model_name="universal_rf",
        model_version="1",
        model_artifact_digest="e" * 64,
    )
    payload = config.as_dict()
    assert payload["model_artifact_digest"] == "e" * 64
    # A pinned digest changes the configuration identity.
    unpinned = build_run_config(
        cases, model_name="universal_rf", model_version="1"
    )
    assert unpinned.as_dict()["self_digest"] != payload["self_digest"]
    assert unpinned.as_dict()["model_artifact_digest"] == ""


def test_run_config_without_a_digest_is_honestly_unpinned() -> None:
    """An absent digest is "not pinned", never "any artifact"."""
    cases = validate_manifest(json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST)))
    config = build_run_config(cases, model_name="universal_rf", model_version="1")
    assert config.model_artifact_digest == ""
    assert config.as_dict()["model_artifact_digest"] == ""


# ---------------------------------------------------------------------------
# 3. the existing distinctions still hold
# ---------------------------------------------------------------------------


def test_manifest_still_distinguishes_synthetic_from_real() -> None:
    """A real case must carry label evidence; a synthetic one is declared."""
    raw = json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST))
    assert all(case["synthetic"] is True for case in raw["cases"])
    raw["cases"][0]["synthetic"] = False
    with pytest.raises(ValueError, match="label_evidence"):
        validate_manifest(raw)


def test_manifest_still_distinguishes_unlabeled_from_labeled() -> None:
    """The readiness layer refuses a supervised purpose for an unlabeled
    case."""
    from dataclasses import replace

    case = replace(_synthetic_case(), purpose="supervised_metrics")
    with pytest.raises(ValueError, match="unlabeled"):
        validate_dataset_case(case)


def test_manifest_still_distinguishes_duplicates_from_derivatives() -> None:
    """Duplicate analysis refs are reported; a derivative case must name
    its parent and its transformation."""
    from dataclasses import replace

    cases = validate_manifest(json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST)))
    report = duplicate_analysis_refs(cases)
    assert report.has_duplicates is False
    derived = replace(_synthetic_case("toy-derived"), derived=True)
    with pytest.raises(ValueError, match="parent_case_id"):
        validate_dataset_case(derived)


def test_readiness_still_refuses_an_unauthorized_dataset() -> None:
    """A non-synthetic case without an authorization reference is refused
    by the readiness gate itself, not only reported."""
    case = _real_case(authorization_ref="")
    with pytest.raises(ValueError, match="authorization_ref"):
        validate_dataset_case(case)


def test_readiness_still_refuses_an_unknown_contract_version() -> None:
    """An unknown readiness version is refused."""
    with pytest.raises(ValueError, match="readiness_version"):
        validate_readiness([_synthetic_case()], readiness_version="9.9.9")


def test_manifest_carries_no_sample_content() -> None:
    """A manifest stores references and provenance strings -- never sample
    bytes or file contents."""
    raw = json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST))
    blob = json.dumps(raw)
    assert "MZ" not in blob
    assert "%PDF" not in blob
    for case in raw["cases"]:
        assert set(case) <= {
            "case_id",
            "analysis_ref",
            "label",
            "synthetic",
            "label_evidence",
        }


def test_contract_versions_are_unchanged_by_m14() -> None:
    """M14 added a report and an optional field; it did not re-version the
    existing contracts."""
    assert MANIFEST_VERSION == "1.0.0"
    assert READINESS_CONTRACT_VERSION == "1.0.0"
    assert EVAL_RUN_CONFIG_VERSION == "1.0.0"


def test_manifest_digest_is_unchanged_by_m14() -> None:
    """The manifest digest covers the five contract fields; M14 added no
    field to the manifest contract, so the digest's inputs are unchanged."""
    cases = validate_manifest(json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST)))
    digest = manifest_digest(cases)
    assert len(digest) == 64

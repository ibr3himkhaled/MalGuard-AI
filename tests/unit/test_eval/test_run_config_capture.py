"""M13 WS-G: evaluation-readiness utility regression tests (toy manifests).

Software-contract verification only:
* every case below is a *declared synthetic* toy manifest, never real data;
* no dataset is downloaded, no file labelled, no model retrained and no
  effectiveness metric computed anywhere in this module;
* digesting, duplicate/derivative reporting, explicit unknown-label refusal
  and run-config capture are exercised as pure record contracts.

A green module proves the utilities behave; it does NOT prove detection
effectiveness and is NOT an evaluation authorisation.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.eval.manifest import (
    DEMO_SYNTHETIC_MANIFEST,
    MANIFEST_VERSION,
    UnknownLabelError,
    duplicate_analysis_refs,
    manifest_digest,
    validate_manifest,
)
from malguard.eval.run_config import (
    EVAL_RUN_CONFIG_VERSION,
    build_run_config,
)


def _toy_raw() -> dict:
    return json.loads(json.dumps(DEMO_SYNTHETIC_MANIFEST))


def _toy_cases():
    return validate_manifest(_toy_raw())


def _case(case_id: str, analysis_ref: str, label: str) -> object:
    from malguard.eval.manifest import LabeledCase

    return LabeledCase(
        case_id=case_id,
        analysis_ref=analysis_ref,
        label=label,
        synthetic=True,
    )


# --------------------------------------------------------------------------
# Unknown-label handling is explicit and typed
# --------------------------------------------------------------------------


def test_unknown_label_raises_a_typed_error_naming_case_and_value() -> None:
    raw = _toy_raw()
    raw["cases"][0]["label"] = "suspicious"
    with pytest.raises(UnknownLabelError) as info:
        validate_manifest(raw)
    assert info.value.case_id == raw["cases"][0]["case_id"]
    assert info.value.label == "suspicious"
    # Backwards compatible: the explicit type is still a ValueError.
    assert isinstance(info.value, ValueError)


def test_unknown_label_refusal_is_case_first_not_position_based() -> None:
    raw = _toy_raw()
    offending = raw["cases"][2]["case_id"]
    raw["cases"][2]["label"] = "greyware"
    with pytest.raises(UnknownLabelError) as info:
        validate_manifest(raw)
    assert info.value.case_id == offending


# --------------------------------------------------------------------------
# Stable manifest digest
# --------------------------------------------------------------------------


def test_digest_is_stable_and_order_independent() -> None:
    cases = _toy_cases()
    first = manifest_digest(cases)
    reshuffled = list(reversed(cases))
    assert manifest_digest(reshuffled) == first
    second_call = manifest_digest(cases)
    assert first == second_call


def test_digest_changes_when_any_field_changes() -> None:
    cases = _toy_cases()
    baseline = manifest_digest(cases)
    changed_label = list(cases)
    replaced = cases[0]
    from malguard.eval.manifest import LabeledCase

    changed_label[0] = LabeledCase(
        case_id=replaced.case_id,
        analysis_ref=replaced.analysis_ref,
        label="benign" if replaced.label == "malicious" else "malicious",
        synthetic=replaced.synthetic,
        label_evidence=replaced.label_evidence,
    )
    assert manifest_digest(changed_label) != baseline


def test_digest_is_hex_and_covers_demo_manifest() -> None:
    digest = manifest_digest(_toy_cases())
    assert len(digest) == 64
    int(digest, 16)  # hex-decodable


# --------------------------------------------------------------------------
# Duplicate / derivative detection
# --------------------------------------------------------------------------


def test_unique_refs_report_no_duplicates() -> None:
    report = duplicate_analysis_refs(_toy_cases())
    assert report.has_duplicates is False
    assert report.groups == {}
    assert report.label_contradictions == {}


def test_agreeing_duplicate_refs_are_reported_not_refused() -> None:
    report = duplicate_analysis_refs(
        [
            _case("c1", "captured/a.json", "malicious"),
            _case("c4", "captured/a.json", "malicious"),
            _case("c2", "captured/a.json", "malicious"),
            _case("c3", "captured/b.json", "benign"),
        ]
    )
    assert report.has_duplicates
    assert report.groups == {"captured/a.json": ("c1", "c2", "c4")}
    assert report.label_contradictions == {}
    assert report.agreeable_case_count == 3


def test_disagreeing_duplicate_refs_are_a_contradiction() -> None:
    report = duplicate_analysis_refs(
        [
            _case("c1", "captured/a.json", "malicious"),
            _case("c2", "captured/a.json", "benign"),
        ]
    )
    assert "captured/a.json" in report.label_contradictions
    assert report.groups == {"captured/a.json": ("c1", "c2")}


# --------------------------------------------------------------------------
# Run-config capture
# --------------------------------------------------------------------------


def test_run_config_pins_manifest_model_and_counts() -> None:
    cases = _toy_cases()
    config = build_run_config(
        cases, model_name="universal_rf", model_version="1"
    )
    assert config.case_count == len(cases)
    assert config.manifest_digest == manifest_digest(cases)
    assert config.model_name == "universal_rf"
    assert config.model_version == "1"
    assert config.split_digest is None, "no authorised split exists"
    payload = config.as_dict()
    assert payload["run_config_version"] == EVAL_RUN_CONFIG_VERSION
    assert payload["label_counts"] == {
        "malicious": 2,
        "benign": 2,
    }
    assert payload["synthetic_case_count"] == len(cases)
    assert payload["self_digest"]
    assert payload["notes"] == ""


def test_run_config_digest_detects_configuration_drift() -> None:
    cases = _toy_cases()
    config = build_run_config(cases, model_name="universal_rf", model_version="1")
    other_model = build_run_config(
        cases, model_name="pe_contract_cnn", model_version="1"
    )
    assert other_model.as_dict()["self_digest"] != config.as_dict()["self_digest"]


def test_run_config_refuses_empty_manifest_and_unnamed_model() -> None:
    with pytest.raises(ValueError, match="zero cases"):
        build_run_config([], model_name="universal_rf", model_version="1")
    with pytest.raises(ValueError, match="model_name"):
        build_run_config(_toy_cases(), model_name="  ", model_version="1")
    with pytest.raises(ValueError, match="model_version"):
        build_run_config(_toy_cases(), model_name="universal_rf", model_version=" ")


def test_run_config_carries_duplicate_reality_report() -> None:
    cases = [
        _case("c1", "captured/a.json", "malicious"),
        _case("c2", "captured/a.json", "benign"),  # contradiction, reported
    ]
    config = build_run_config(cases, model_name="m", model_version="1")
    payload = config.as_dict()
    assert payload["duplicate_analysis_ref_count"] == 1
    assert payload["duplicate_label_contradictions"] == {
        "captured/a.json": ["c1", "c2"]
    }


def test_run_config_round_trip_is_deterministic(tmp_path: Path) -> None:
    cases = _toy_cases()
    config = build_run_config(
        cases,
        model_name="universal_rf",
        model_version="1",
        split_digest="e3b0c44298fc1c149afbf4c8996fb924",
        notes="toy-manifest contract test only",
    )
    path = tmp_path / "run_config.json"
    path.write_text(json.dumps(config.as_dict()), encoding="utf-8")
    reloaded = json.loads(path.read_text(encoding="utf-8"))
    assert reloaded == config.as_dict()


# --------------------------------------------------------------------------
# Readiness boundary: nothing here claims effectiveness
# --------------------------------------------------------------------------


def test_toys_are_declared_synthetic_so_no_real_claim_is_possible() -> None:
    for case in _toy_cases():
        assert case.synthetic is True
        # Synthetic cases carry no label_evidence by contract.
        assert case.label_evidence == ""
    assert _toy_raw()["manifest_version"] == MANIFEST_VERSION
